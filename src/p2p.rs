//! Transporte P2P real (Kademlia DHT + Gossipsub) usando libp2p.
//!
//! Habilitado com `cargo run --features network -- daemon`.
//!
//! Registros Kademlia:
//! - `<endereço>`         → HEAD do repositório (commit JSON assinado)
//! - `<endereço>#<hash>`  → commits do histórico
//! - `alias:<ns>:<alias>` → `AliasEnvelope` (registro mutável BEP-44 style)
//!
//! HEADs, objetos e aliases possuem validadores próprios antes do uso/publicação.
//!
//! Arquitetura: o `Swarm` vive em uma task de eventos em background
//! (o swarm precisa ser polulado continuamente para responder a conexões
//! de outros nós). Os comandos entram por um canal de comandos e os
//! eventos saem por um canal de eventos — `P2pNode` é a fachada.

use anyhow::{anyhow, bail, Context};
use libp2p::futures::StreamExt;
use libp2p::swarm::{NetworkBehaviour, Swarm, SwarmEvent};
use libp2p::{autonat, dcutr, gossipsub, identify, kad, noise, tcp, yamux, Multiaddr, PeerId};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

use crate::identity::RepoIdentity;
use crate::network::{
    alias_record_key, commit_record_key, object_record_key, validate_commit_record,
    validate_object_record, AliasEnvelope, AliasRegistry, GuardPolicy, HeadAnnouncement,
    DEFAULT_NAMESPACE,
};
use crate::repo::{Commit, PullRequest};

pub const ANNOUNCE_TOPIC: &str = "p2pgit/announce/v1";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const LISTEN_TIMEOUT: Duration = Duration::from_secs(10);
const GET_TIMEOUT: Duration = Duration::from_secs(20);
const PUT_TIMEOUT: Duration = Duration::from_secs(30);
/// Tentativas de `get_record` quando nenhum par responde (modo Client do par
/// recém-conectado — o identify pode ainda estar em andamento).
const GET_ATTEMPTS: u32 = 5;
/// A PR can carry a bounded graph; individual commit objects remain <= 2 MiB.
const MAX_RECORD_BYTES: usize = crate::provenance::MAX_PROOF_BYTES + 16 * 1024;
/// TTL dos registros (padrão do libp2p é 36 h — curto demais para commits).
const RECORD_TTL: Duration = Duration::from_secs(720 * 60 * 60);

#[derive(Debug)]
struct BehaviourError(String);

impl fmt::Display for BehaviourError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BehaviourError {}

#[derive(NetworkBehaviour)]
pub struct Behaviour {
    kademlia: kad::Behaviour<kad::store::MemoryStore>,
    gossipsub: gossipsub::Behaviour,
    /// Troca de endereços observados: sem ele o kad nunca confirma um
    /// endereço externo e fica em modo Client (ignora requests inbound).
    identify: identify::Behaviour,
    autonat: autonat::Behaviour,
    relay_client: libp2p::relay::client::Behaviour,
    dcutr: dcutr::Behaviour,
}

type SwarmEventOut = SwarmEvent<BehaviourEvent>;

/// Comandos enviados à task que detém o `Swarm`.
enum NodeCommand {
    Dial(Multiaddr, oneshot::Sender<Result<PeerId, String>>),
    StartPutRecord(
        String,
        Vec<u8>,
        oneshot::Sender<Result<kad::QueryId, String>>,
    ),
    StartGetRecord(String, oneshot::Sender<kad::QueryId>),
    FinishGetRecord(kad::QueryId),
    StartBootstrap(oneshot::Sender<Result<(), String>>),
    Subscribe(String, oneshot::Sender<Result<(), String>>),
    Publish(String, Vec<u8>, oneshot::Sender<Result<(), String>>),
}

/// Loop de eventos do swarm: consome eventos do swarm e comandos do nó.
async fn run_event_loop(
    mut swarm: Swarm<Behaviour>,
    listen_addrs: Arc<Mutex<Vec<Multiaddr>>>,
    mut cmds: mpsc::UnboundedReceiver<NodeCommand>,
    events: mpsc::UnboundedSender<SwarmEventOut>,
) {
    let label = *swarm.local_peer_id();
    loop {
        tokio::select! {
            ev = swarm.next() => match ev {
                Some(ev) => {
                    // Depuração da rede: `P2PGIT_DEBUG_EVENTS=1 <cmd>` imprime
                    // todos os eventos do swarm rotulados pelo PeerId local.
                    if std::env::var("P2PGIT_DEBUG_EVENTS").is_ok() {
                        eprintln!("[{label}]: {ev:?}");
                    }
                    // Identify: o endereço que o par observou para nós é um
                    // endereço externo confirmado — é o que tira o kad do modo
                    // Client (senão ele ignora todos os requests inbound).
                    if let SwarmEvent::Behaviour(BehaviourEvent::Identify(
                        identify::Event::Received { peer_id, info, .. },
                    )) = &ev
                    {
                        swarm.add_external_address(info.observed_addr.clone());
                        for addr in &info.listen_addrs {
                            swarm
                                .behaviour_mut()
                                .kademlia
                                .add_address(peer_id, addr.clone());
                        }
                    }
                    if let SwarmEvent::NewListenAddr { address, .. } = &ev {
                        if let Ok(mut addrs) = listen_addrs.lock() {
                            addrs.push(address.clone());
                        }
                    }
                    if let SwarmEvent::ExpiredListenAddr { address, .. } = &ev {
                        if let Ok(mut addrs) = listen_addrs.lock() {
                            remove_expired_listen_addr(&mut addrs, address);
                        }
                    }
                    if events.send(ev).is_err() {
                        break; // sem consumidores; encerra
                    }
                }
                None => break,
            },
            cmd = cmds.recv() => match cmd {
                Some(cmd) => handle_cmd(&mut swarm, cmd),
                None => break,
            },
        }
    }
}

fn remove_expired_listen_addr(addrs: &mut Vec<Multiaddr>, expired: &Multiaddr) {
    if let Some(index) = addrs.iter().position(|addr| addr == expired) {
        addrs.remove(index);
    }
}

fn handle_cmd(swarm: &mut Swarm<Behaviour>, cmd: NodeCommand) {
    match cmd {
        NodeCommand::Dial(addr, tx) => {
            let result = match extract_peer_id(&addr) {
                Some(peer_id) => {
                    swarm
                        .behaviour_mut()
                        .kademlia
                        .add_address(&peer_id, strip_p2p(&addr));
                    swarm
                        .dial(addr)
                        .map(|()| peer_id)
                        .map_err(|e| e.to_string())
                }
                None => Err(format!("endereço sem /p2p/<peer_id>: {addr}")),
            };
            let _ = tx.send(result);
        }
        NodeCommand::StartPutRecord(key, value, tx) => {
            let key_bytes = key.as_bytes().to_vec();
            let result = swarm
                .behaviour_mut()
                .kademlia
                .put_record(
                    kad::Record::new(kad::RecordKey::new(&key_bytes), value),
                    kad::Quorum::One,
                )
                .map_err(|e| e.to_string());
            let _ = tx.send(result);
        }
        NodeCommand::StartGetRecord(key, tx) => {
            let key_bytes = key.as_bytes().to_vec();
            let qid = swarm
                .behaviour_mut()
                .kademlia
                .get_record(kad::RecordKey::new(&key_bytes));
            let _ = tx.send(qid);
        }
        NodeCommand::FinishGetRecord(id) => {
            if let Some(mut query) = swarm.behaviour_mut().kademlia.query_mut(&id) {
                query.finish();
            }
        }
        NodeCommand::StartBootstrap(tx) => {
            let result = swarm
                .behaviour_mut()
                .kademlia
                .bootstrap()
                .map(|_| ())
                .map_err(|e| format!("{e:?}"));
            let _ = tx.send(result);
        }
        NodeCommand::Subscribe(topic, tx) => {
            let result = swarm
                .behaviour_mut()
                .gossipsub
                .subscribe(&gossipsub::IdentTopic::new(topic))
                .map(|_| ())
                .map_err(|e| e.to_string());
            let _ = tx.send(result);
        }
        NodeCommand::Publish(topic, data, tx) => {
            let result = swarm
                .behaviour_mut()
                .gossipsub
                .publish(gossipsub::IdentTopic::new(topic), data)
                .map(|_| ())
                .map_err(|e| e.to_string());
            let _ = tx.send(result);
        }
    }
}

/// Resultado de um `fetch_commit` bem-sucedido.
pub struct FetchedRepo {
    pub address: String,
    pub head: Commit,
    /// Complete reachable graph, excluding HEAD; order is not significant.
    pub chain: Vec<Commit>,
}

/// Nó libp2p reutilizável: sobe em background, conecta, publica/busca registros.
pub struct P2pNode {
    peer_id: PeerId,
    listen_addrs: Arc<Mutex<Vec<Multiaddr>>>,
    cmds: mpsc::UnboundedSender<NodeCommand>,
    events: mpsc::UnboundedReceiver<SwarmEventOut>,
}

// Keep previously received replicas if a response exceeds either budget.
fn retain_record_candidate(
    records: &mut Vec<Vec<u8>>,
    value: Vec<u8>,
    retained_bytes: &mut usize,
    max_record_bytes: usize,
    max_total_bytes: usize,
) -> bool {
    if records.contains(&value) {
        return true;
    }
    if value.len() > max_record_bytes
        || value.len() > max_total_bytes.saturating_sub(*retained_bytes)
    {
        return false;
    }
    *retained_bytes += value.len();
    records.push(value);
    true
}

/// A finished query is safe to use as a complete replica set only when
/// every contacted peer responded and no reply was dropped by our budget.
fn record_lookup_complete(successes: u32, failures: u32, pending: u32, truncated: bool) -> bool {
    successes > 0 && failures == 0 && pending == 0 && !truncated
}

impl P2pNode {
    pub async fn new(bootstrap: Vec<Multiaddr>, relays: Vec<Multiaddr>) -> anyhow::Result<Self> {
        let mut swarm = libp2p::SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )?
            .with_relay_client(noise::Config::new, yamux::Config::default)?
            .with_behaviour(|key, relay_client| {
                let peer_id = PeerId::from(key.public());

                let store_cfg = kad::store::MemoryStoreConfig {
                    max_value_bytes: MAX_RECORD_BYTES,
                    max_records: 100_000,
                    ..Default::default()
                };
                let store = kad::store::MemoryStore::with_config(peer_id, store_cfg);

                let mut cfg = kad::Config::default();
                cfg.set_max_packet_size(MAX_RECORD_BYTES);
                cfg.set_record_ttl(Some(RECORD_TTL));
                cfg.set_query_timeout(Duration::from_secs(60));
                let kademlia = kad::Behaviour::with_config(peer_id, store, cfg);

                let gossip_config = gossipsub::ConfigBuilder::default()
                    .max_transmit_size(MAX_RECORD_BYTES)
                    .build()
                    .map_err(|e| BehaviourError(format!("gossipsub config: {e}")))?;
                let gossipsub = gossipsub::Behaviour::new(
                    gossipsub::MessageAuthenticity::Signed(key.clone()),
                    gossip_config,
                )
                .map_err(|e| BehaviourError(format!("gossipsub: {e}")))?;

                let identify = identify::Behaviour::new(identify::Config::new(
                    "p2pgit/1.0".into(),
                    key.public(),
                ));

                let autonat = autonat::Behaviour::new(peer_id, autonat::Config::default());
                let dcutr = dcutr::Behaviour::new(peer_id);

                Ok(Behaviour {
                    kademlia,
                    gossipsub,
                    identify,
                    autonat,
                    relay_client,
                    dcutr,
                })
            })?
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build();

        swarm.listen_on("/ip4/0.0.0.0/tcp/0".parse()?)?;

        for relay in relays {
            let relay_peer = extract_peer_id(&relay)
                .ok_or_else(|| anyhow!("relay sem /p2p/<peer_id>: {relay}"))?;
            swarm
                .behaviour_mut()
                .kademlia
                .add_address(&relay_peer, strip_p2p(&relay));
            let circuit_addr = relay.with(libp2p::multiaddr::Protocol::P2pCircuit);
            swarm
                .listen_on(circuit_addr.clone())
                .with_context(|| format!("solicitando reserva no relay {circuit_addr}"))?;
        }

        let peer_id = *swarm.local_peer_id();
        let listen_addrs = Arc::new(Mutex::new(Vec::new()));
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();

        tokio::spawn(run_event_loop(swarm, listen_addrs.clone(), cmd_rx, ev_tx));

        let mut node = Self {
            peer_id,
            listen_addrs,
            cmds: cmd_tx,
            events: ev_rx,
        };
        node.wait_for_listen(LISTEN_TIMEOUT).await?;

        for addr in bootstrap {
            node.connect_bootstrap(addr).await?;
        }
        // Entra na tabela de roteamento o quanto antes (ignora "sem peers").
        let _ = node.start_kademlia_bootstrap().await;

        Ok(node)
    }

    pub const fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    pub fn listen_addrs(&self) -> Vec<Multiaddr> {
        self.listen_addrs
            .lock()
            .map(|a| a.clone())
            .unwrap_or_default()
    }

    /// Endereços de escuta completos com /p2p/<`peer_id`> (prontos para bootstrap).
    pub fn dialable_addrs(&self) -> Vec<Multiaddr> {
        let mut addrs = self.listen_addrs();
        for a in &mut addrs {
            let already_has_peer_id = matches!(
                a.iter().last(),
                Some(libp2p::multiaddr::Protocol::P2p(peer)) if peer == self.peer_id
            );
            if !already_has_peer_id {
                a.push(libp2p::multiaddr::Protocol::P2p(self.peer_id));
            }
        }
        addrs.sort_by_key(|addr| {
            addr.iter()
                .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit))
        });
        addrs
    }

    /// Consome o próximo evento do swarm encaminhado pela task de fundo.
    pub async fn next_event(&mut self) -> Option<SwarmEventOut> {
        self.events.recv().await
    }

    async fn wait_for_listen(&self, timeout: Duration) -> anyhow::Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            if !self.listen_addrs().is_empty() {
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("timeout aguardando endereço de escuta");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn send_command<T>(
        &self,
        build: impl FnOnce(oneshot::Sender<T>) -> NodeCommand,
    ) -> anyhow::Result<T> {
        let (tx, rx) = oneshot::channel();
        self.cmds
            .send(build(tx))
            .map_err(|_| anyhow::anyhow!("task de rede encerrada"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("task de rede não respondeu"))
    }

    /// Conecta a um bootstrap node: extrai o `PeerId`, adiciona na tabela do
    /// kad e aguarda a conexão + a troca de `identify`.
    ///
    /// O `identify` é obrigatório aqui: sem ele o par não confirma nosso
    /// endereço externo e continua em modo Client (ignora requests kad).
    pub async fn connect_bootstrap(&mut self, full_addr: Multiaddr) -> anyhow::Result<PeerId> {
        let peer_id = extract_peer_id(&full_addr)
            .ok_or_else(|| anyhow!("endereço de bootstrap sem /p2p/<peer_id>: {full_addr}"))?;

        let dialed = self
            .send_command(|tx| NodeCommand::Dial(full_addr.clone(), tx))
            .await?;
        dialed.map_err(|e| anyhow!("discando bootstrap {full_addr}: {e}"))?;

        let deadline = Instant::now() + CONNECT_TIMEOUT;
        let mut connected_at: Option<Instant> = None;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return match connected_at {
                    Some(_) => Ok(peer_id), // conectou; identify pode estar atrasado
                    None => bail!("timeout conectando ao bootstrap {full_addr}"),
                };
            }
            match tokio::time::timeout(remaining, self.events.recv()).await {
                Err(_) => {
                    return match connected_at {
                        Some(_) => Ok(peer_id),
                        None => bail!("timeout conectando ao bootstrap {full_addr}"),
                    }
                }
                Ok(None) => bail!("swarm encerrado"),
                Ok(Some(SwarmEvent::ConnectionEstablished { peer_id: p, .. })) if p == peer_id => {
                    connected_at.get_or_insert_with(Instant::now);
                }
                // Identify recebido do par: ambos os lados já trocaram chaves
                // e endereços observados — seguro para consultar a DHT.
                Ok(Some(SwarmEvent::Behaviour(BehaviourEvent::Identify(
                    identify::Event::Received { peer_id: p, .. },
                )))) if p == peer_id && connected_at.is_some() => {
                    return Ok(peer_id);
                }
                Ok(Some(_)) => {}
            }
        }
    }

    async fn start_kademlia_bootstrap(&self) -> anyhow::Result<()> {
        self.send_command(NodeCommand::StartBootstrap)
            .await?
            .map_err(|e| anyhow::anyhow!("bootstrap: {e}"))
    }

    /// Grava o registro no store local e replica para os peers mais próximos.
    ///
    /// O `put_record` do kad grava no store local ANTES de iniciar a query,
    /// então mesmo sem peers o registro fica servível localmente.
    pub async fn put_record(&mut self, key: &str, value: Vec<u8>) -> anyhow::Result<()> {
        anyhow::ensure!(
            value.len() <= MAX_RECORD_BYTES,
            "registro '{}' tem {} bytes (máx {})",
            key,
            value.len(),
            MAX_RECORD_BYTES
        );

        let qid = self
            .send_command(|tx| NodeCommand::StartPutRecord(key.to_string(), value, tx))
            .await?
            .map_err(|e| anyhow!("falha ao gravar registro '{key}': {e}"))?;

        let deadline = Instant::now() + PUT_TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(remaining, self.events.recv()).await {
                Err(_) => {
                    bail!(
                        "[DHT] registro '{key}' armazenado localmente; propagação não confirmada"
                    );
                }
                Ok(None) => bail!("swarm encerrado"),
                Ok(Some(SwarmEvent::Behaviour(BehaviourEvent::Kademlia(
                    kad::Event::OutboundQueryProgressed { id, result, .. },
                )))) if id == qid => match result {
                    kad::QueryResult::PutRecord(Ok(_)) => return Ok(()),
                    kad::QueryResult::PutRecord(Err(e)) => {
                        bail!(
                            "[DHT] registro '{key}' armazenado localmente; propagação falhou: {e}"
                        );
                    }
                    _ => {}
                },
                Ok(Some(_)) => {}
            }
        }
    }

    /// Busca um registro na DHT (store local primeiro, depois os peers).
    /// `Ok(None)` = registro inexistente; `Err` = timeout/erro de rede.
    ///
    /// Distingue "ninguém respondeu" de "registro ausente": se toda request
    /// falhou (par recém-conectado ainda em modo Client, por exemplo),
    /// refaz a query algumas vezes antes de desistir.
    pub async fn get_record(&mut self, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let mut attempts = 0u32;
        loop {
            attempts += 1;
            let qid = self
                .send_command(|tx| NodeCommand::StartGetRecord(key.to_string(), tx))
                .await?;

            let deadline = Instant::now() + GET_TIMEOUT;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                match tokio::time::timeout(remaining, self.events.recv()).await {
                    Err(_) => bail!("timeout buscando registro '{key}' na DHT"),
                    Ok(None) => bail!("swarm encerrado"),
                    Ok(Some(SwarmEvent::Behaviour(BehaviourEvent::Kademlia(
                        kad::Event::OutboundQueryProgressed {
                            id, result, stats, ..
                        },
                    )))) if id == qid => match result {
                        kad::QueryResult::GetRecord(Ok(kad::GetRecordOk::FoundRecord(r))) => {
                            // Limite imposto também no recebimento: um par hostil
                            // pode responder acima do teto que respeitamos no put.
                            anyhow::ensure!(
                                r.record.value.len() <= MAX_RECORD_BYTES,
                                "registro '{key}' recebido excede {MAX_RECORD_BYTES} bytes"
                            );
                            return Ok(Some(r.record.value));
                        }
                        kad::QueryResult::GetRecord(Ok(
                            kad::GetRecordOk::FinishedWithNoAdditionalRecord { .. },
                        )) => return Ok(None),
                        kad::QueryResult::GetRecord(Err(_)) => {
                            // Nenhuma resposta dos pares → tentar de novo.
                            if stats.num_successes() == 0 && attempts < GET_ATTEMPTS {
                                tokio::time::sleep(Duration::from_millis(300)).await;
                                break;
                            }
                            return Ok(None);
                        }
                        _ => {}
                    },
                    Ok(Some(_)) => {}
                }
            }
        }
    }

    /// O terceiro elemento só é verdadeiro quando houve resposta de pelo
    /// menos um par, sem falhas, pendências ou respostas descartadas. Uma
    /// consulta concluída com falhas ainda pode ter omitido raízes de pares
    /// que se recuperem antes da próxima escrita.
    async fn get_record_candidates(
        &mut self,
        key: &str,
    ) -> anyhow::Result<(Vec<Vec<u8>>, Vec<Vec<u8>>, bool)> {
        self.get_record_candidates_bounded(key, GET_TIMEOUT).await
    }

    /// Variante com orçamento de tempo explícito. P2: ao esgotar `budget`,
    /// devolve `Ok` com as réplicas JÁ RECEBIDAS (não descarta uma resposta
    /// válida só porque outras ainda estão em voo); `Err` só se NADA foi
    /// coletado. Quem chama pode validar as réplicas coletadas no prazo.
    async fn get_record_candidates_bounded(
        &mut self,
        key: &str,
        budget: Duration,
    ) -> anyhow::Result<(Vec<Vec<u8>>, Vec<Vec<u8>>, bool)> {
        let (remote, local, complete, _) = self
            .get_record_candidates_until(key, budget, |_| None::<()>)
            .await?;
        Ok((remote, local, complete))
    }

    /// A predicate may accept a record as soon as it arrives. Index lookups
    /// use the wrapper above and still collect every available replica.
    async fn get_record_candidates_until<T>(
        &mut self,
        key: &str,
        budget: Duration,
        mut accept: impl FnMut(&[u8]) -> Option<T>,
    ) -> anyhow::Result<(Vec<Vec<u8>>, Vec<Vec<u8>>, bool, Option<T>)> {
        let mut attempts = 0u32;
        // P2: UM deadline computado ANTES do loop de retry; o tempo restante é
        // compartilhado entre tentativas e os delays de retry (`sleep(300ms)`),
        // não reiniciado com `budget` completo a cada `GET_ATTEMPTS`. Total
        // limitado por `budget` (ex.: página `list-prs` de 30s).
        let deadline = Instant::now() + budget;
        loop {
            attempts += 1;
            // P2: `send_command` (oneshot da rede) também respeita o tempo
            // restante no MESMO deadline.
            let qid = match tokio::time::timeout(
                deadline.saturating_duration_since(Instant::now()),
                self.send_command(|tx| NodeCommand::StartGetRecord(key.to_string(), tx)),
            )
            .await
            {
                Ok(result) => result?,
                Err(_) => bail!("timeout iniciando consulta por '{key}' na DHT"),
            };
            let mut remote_records = Vec::new();
            let mut local_records = Vec::new();
            // Teto agregado de bytes retidos: cada réplica pode ter até
            // MAX_RECORD_BYTES e réplicas divergentes se multiplicam — sem
            // isto, um conjunto hostil de pares faria a leitura alocar
            // centenas de MB antes de qualquer parse/merge.
            let mut retained_bytes = 0_usize;
            let mut truncated = false;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                match tokio::time::timeout(remaining, self.events.recv()).await {
                    Err(_) if !remote_records.is_empty() || !local_records.is_empty() => {
                        // Parcial: a query não terminou — raízes não
                        // observadas podem existir e ser sobrescritas.
                        return Ok((remote_records, local_records, false, None));
                    }
                    Err(_) => bail!("timeout buscando registro '{key}' na DHT"),
                    Ok(None) => bail!("swarm encerrado"),
                    Ok(Some(SwarmEvent::Behaviour(BehaviourEvent::Kademlia(
                        kad::Event::OutboundQueryProgressed {
                            id, result, stats, ..
                        },
                    )))) if id == qid => match result {
                        kad::QueryResult::GetRecord(Ok(kad::GetRecordOk::FoundRecord(record))) => {
                            if record.record.value.len() <= MAX_RECORD_BYTES {
                                if let Some(value) = accept(&record.record.value) {
                                    // Stop the remaining query so fast page lookups do not
                                    // leave one slow Kademlia query running per PR.
                                    let _ = self.cmds.send(NodeCommand::FinishGetRecord(qid));
                                    return Ok((remote_records, local_records, false, Some(value)));
                                }
                            }
                            let records = if record.peer.is_some() {
                                &mut remote_records
                            } else {
                                &mut local_records
                            };
                            if !retain_record_candidate(
                                records,
                                record.record.value,
                                &mut retained_bytes,
                                MAX_RECORD_BYTES,
                                MAX_INDEX_ROOT_AGGREGATE_BYTES,
                            ) {
                                truncated = true;
                            }
                        }
                        kad::QueryResult::GetRecord(Ok(
                            kad::GetRecordOk::FinishedWithNoAdditionalRecord { .. },
                        )) => {
                            let complete = record_lookup_complete(
                                stats.num_successes(),
                                stats.num_failures(),
                                stats.num_pending(),
                                truncated,
                            );
                            return Ok((remote_records, local_records, complete, None));
                        }
                        kad::QueryResult::GetRecord(Err(error)) => {
                            // P2: retry só se há tempo restante no MESMO
                            // deadline; o delay é limitado ao tempo restante
                            // (não estende o total além de `budget`).
                            let retry_delay = Duration::from_millis(300)
                                .min(deadline.saturating_duration_since(Instant::now()));
                            if stats.num_successes() == 0
                                && attempts < GET_ATTEMPTS
                                && remote_records.is_empty()
                                && local_records.is_empty()
                                && !truncated
                                && !retry_delay.is_zero()
                            {
                                tokio::time::sleep(retry_delay).await;
                                break;
                            }
                            // `NotFound` com TODOS os pares respondendo e
                            // nenhuma requisição pendente é ausência
                            // conclusiva; qualquer outro desfecho deixa a
                            // consulta incompleta.
                            let complete = matches!(error, kad::GetRecordError::NotFound { .. })
                                && record_lookup_complete(
                                    stats.num_successes(),
                                    stats.num_failures(),
                                    stats.num_pending(),
                                    truncated,
                                )
                                && remote_records.is_empty()
                                && local_records.is_empty();
                            return Ok((remote_records, local_records, complete, None));
                        }
                        _ => {}
                    },
                    Ok(Some(_)) => {}
                }
            }
        }
    }

    /// Versão em lote de `get_record_candidates`: dispara TODAS as queries de
    /// uma vez e demultiplexa os eventos por `QueryId` num único loop, então
    /// os shards de um índice grande são buscados EM PARALELO — o tempo total
    /// deixa de ser a soma das latências de cada lookup. `deadline` limita o
    /// lote inteiro; chaves sem resposta até lá voltam com o que tiverem
    /// (parcial ou vazio), como no método unitário. O 4º elemento de cada
    /// resultado indica "ausência comprovada" (ver `proven_absent`) —
    /// distinto de "não conseguimos perguntar" (timeout/erro/par falho/
    /// resposta descartada por orçamento), que volta `false`.
    async fn get_record_candidates_batch(
        &mut self,
        keys: &[String],
        deadline: Instant,
    ) -> anyhow::Result<Vec<(String, Vec<Vec<u8>>, Vec<Vec<u8>>, bool)>> {
        struct Pending {
            key: String,
            remote: Vec<Vec<u8>>,
            local: Vec<Vec<u8>>,
            attempts: u32,
            bytes: usize,
            /// Alguma resposta deste shard foi DESCARTADA por orçamento de
            /// bytes: o registro existe, mas não pôde ser retido. Nesse caso
            /// a ausência NÃO está provada — a raiz deve ser tratada como
            /// incompleta, nunca como fabricada/expirada.
            overflowed: bool,
        }
        let mut pending: HashMap<kad::QueryId, Pending> = HashMap::new();
        // Registros de queries já encerradas ( Finished/erro sem retry ).
        // O bool = ausência comprovada (ver `proven_absent`; distinção
        // crucial p/ raízes shardadas fabricadas vs. degradadas).
        let mut finished: HashMap<String, (Vec<Vec<u8>>, Vec<Vec<u8>>, bool)> = HashMap::new();
        // Teto agregado de bytes retidos: uma raiz hostil pode anunciar 256
        // shards e servir valores de quase MAX_RECORD_BYTES cada — sem estes
        // limites um único lookup alocaria GiBs antes de qualquer validação.
        let mut total_bytes = 0_usize;
        // Emissão EM ONDAS: no máximo MAX_INDEX_FETCH_CONCURRENCY queries por
        // vez. Sem isso todas as chaves são disparadas antes de consumir um
        // único evento, e as respostas enfileiram no canal ilimitado do
        // swarm — centenas de registros grandes acumulados antes dos tetos
        // de bytes acima serem aplicados.
        let mut queue: std::collections::VecDeque<String> = keys.iter().cloned().collect();
        while !queue.is_empty() || !pending.is_empty() {
            while pending.len() < MAX_INDEX_FETCH_CONCURRENCY {
                let Some(key) = queue.pop_front() else {
                    break;
                };
                match self
                    .send_command(|tx| NodeCommand::StartGetRecord(key.clone(), tx))
                    .await
                {
                    Ok(qid) => {
                        pending.insert(
                            qid,
                            Pending {
                                key,
                                remote: Vec::new(),
                                local: Vec::new(),
                                attempts: 1,
                                bytes: 0,
                                overflowed: false,
                            },
                        );
                    }
                    Err(_) => {} // chave sem query: volta vazia no resultado
                }
            }
            if pending.is_empty() {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, self.events.recv()).await {
                Err(_) => break,
                Ok(None) => bail!("swarm encerrado"),
                Ok(Some(SwarmEvent::Behaviour(BehaviourEvent::Kademlia(
                    kad::Event::OutboundQueryProgressed {
                        id, result, stats, ..
                    },
                )))) => {
                    match result {
                        kad::QueryResult::GetRecord(Ok(kad::GetRecordOk::FoundRecord(record))) => {
                            let value = record.record.value;
                            if let Some(p) = pending.get_mut(&id) {
                                // O mesmo valor servido pela store local E por
                                // um par remoto conta UMA vez no orçamento —
                                // sem isso um índice grande confirmaria a
                                // própria publicação duas vezes e estouraria
                                // o teto, descartando as respostas remotas.
                                // A proveniência é mantida: o valor entra nas
                                // listas das fontes que o serviram.
                                let known = p.remote.contains(&value) || p.local.contains(&value);
                                // Descarta antes de reter: registro acima do teto
                                // por shard, estourando o teto por chave ou o
                                // agregado do lote nunca entra no cache — mas
                                // conta como evidência de que o shard EXISTE.
                                if !known
                                    && (value.len() > MAX_INDEX_SHARD_RECORD_BYTES
                                        || p.bytes + value.len() > MAX_INDEX_SHARD_KEY_BYTES
                                        || total_bytes + value.len() > MAX_INDEX_SHARD_TOTAL_BYTES)
                                {
                                    p.overflowed = true;
                                    continue;
                                }
                                let records = if record.peer.is_some() {
                                    &mut p.remote
                                } else {
                                    &mut p.local
                                };
                                if !records.contains(&value) {
                                    if !known {
                                        p.bytes += value.len();
                                        total_bytes += value.len();
                                    }
                                    records.push(value);
                                }
                            }
                        }
                        kad::QueryResult::GetRecord(Ok(
                            kad::GetRecordOk::FinishedWithNoAdditionalRecord { .. },
                        )) => {
                            if let Some(p) = pending.remove(&id) {
                                // A query completou; "sem registros" só é
                                // ausência COMPROVADA quando TODO par consultado
                                // respondeu (num_failures == 0 — uma falha
                                // indica par inalcançável que pode deter o
                                // shard) e nenhuma resposta foi descartada
                                // por orçamento de bytes.
                                let has_records = !p.remote.is_empty() || !p.local.is_empty();
                                finished.insert(
                                    p.key,
                                    (
                                        p.remote,
                                        p.local,
                                        proven_absent(&stats, p.overflowed, has_records),
                                    ),
                                );
                            }
                        }
                        kad::QueryResult::GetRecord(Err(error)) => {
                            // `NotFound` é a resposta de ausência do kad:
                            // a busca completou e nenhum par tinha o
                            // registro. Ainda assim só conta como ausência
                            // COMPROVADA se nenhum par falhou — ver
                            // `proven_absent`.
                            if matches!(error, kad::GetRecordError::NotFound { .. }) {
                                if let Some(p) = pending.remove(&id) {
                                    let has_records = !p.remote.is_empty() || !p.local.is_empty();
                                    finished.insert(
                                        p.key,
                                        (
                                            p.remote,
                                            p.local,
                                            proven_absent(&stats, p.overflowed, has_records),
                                        ),
                                    );
                                }
                                continue;
                            }
                            // reemite a query se nenhum par respondeu, como
                            // no método unitário; mantém registros parciais.
                            let retry = pending.get_mut(&id).and_then(|p| {
                                (stats.num_successes() == 0 && p.attempts < GET_ATTEMPTS).then(
                                    || {
                                        p.attempts += 1;
                                        (
                                            p.key.clone(),
                                            p.attempts,
                                            p.bytes,
                                            p.overflowed,
                                            std::mem::take(&mut p.remote),
                                            std::mem::take(&mut p.local),
                                        )
                                    },
                                )
                            });
                            match retry {
                                Some((key, attempts, bytes, overflowed, remote, local)) => {
                                    pending.remove(&id);
                                    if let Ok(new_qid) = self
                                        .send_command(|tx| {
                                            NodeCommand::StartGetRecord(key.clone(), tx)
                                        })
                                        .await
                                    {
                                        pending.insert(
                                            new_qid,
                                            Pending {
                                                key,
                                                remote,
                                                local,
                                                attempts,
                                                bytes,
                                                overflowed,
                                            },
                                        );
                                    }
                                }
                                None => {
                                    if let Some(p) = pending.remove(&id) {
                                        // Query falhou: vazio aqui NÃO prova
                                        // ausência — a chave fica
                                        // "inconclusiva".
                                        finished.insert(p.key, (p.remote, p.local, false));
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Ok(Some(_)) => {}
            }
        }
        // Agrega por chave: resultados completos + parciais do que sobrou
        // pendente no deadline (a ordem de entrada é preservada).
        let mut by_key = finished;
        for p in pending.into_values() {
            by_key.insert(p.key, (p.remote, p.local, false));
        }
        Ok(keys
            .iter()
            .map(|key| {
                let (remote, local, proven_absent) = by_key.remove(key).unwrap_or_default();
                (key.clone(), remote, local, proven_absent)
            })
            .collect())
    }

    /// Versão em lote de `put_record` para os shards do índice: dispara os
    /// puts com no máximo `MAX_INDEX_FETCH_CONCURRENCY` em voo e demultiplexa
    /// `OutboundQueryProgressed` por `QueryId` — o tempo total deixa de ser a
    /// soma das latências de propagação de cada shard. `deadline` limita o
    /// lote; retorna o conjunto de chaves cuja propagação foi CONFIRMADA.
    /// Na primeira falha para de emitir novas (as em voo terminam), e um
    /// deadline estourado também devolve o parcial — o chamador decide se o
    /// resultado é suficiente.
    async fn put_records_batch(
        &mut self,
        records: Vec<(String, Vec<u8>)>,
        deadline: Instant,
    ) -> HashSet<String> {
        struct PendingPut {
            key: String,
        }
        let mut pending: HashMap<kad::QueryId, PendingPut> = HashMap::new();
        let mut confirmed: HashSet<String> = HashSet::new();
        let mut failed = false;
        let mut queue: std::collections::VecDeque<(String, Vec<u8>)> = records.into();
        while !queue.is_empty() || !pending.is_empty() {
            while !failed && pending.len() < MAX_INDEX_FETCH_CONCURRENCY {
                let Some((key, value)) = queue.pop_front() else {
                    break;
                };
                match self
                    .send_command(|tx| NodeCommand::StartPutRecord(key.clone(), value, tx))
                    .await
                {
                    Ok(Ok(qid)) => {
                        pending.insert(qid, PendingPut { key });
                    }
                    // Falha imediata de envio: a chave não será confirmada.
                    _ => failed = true,
                }
            }
            if pending.is_empty() {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, self.events.recv()).await {
                Err(_) => break,
                Ok(None) => break,
                Ok(Some(SwarmEvent::Behaviour(BehaviourEvent::Kademlia(
                    kad::Event::OutboundQueryProgressed { id, result, .. },
                )))) => {
                    if let Some(p) = pending.remove(&id) {
                        match result {
                            kad::QueryResult::PutRecord(Ok(_)) => {
                                confirmed.insert(p.key);
                            }
                            kad::QueryResult::PutRecord(Err(_)) => failed = true,
                            _ => {}
                        }
                    }
                }
                Ok(Some(_)) => {}
            }
        }
        confirmed
    }

    pub async fn gossip_subscribe(&self, topic: &str) -> anyhow::Result<()> {
        self.send_command(|tx| NodeCommand::Subscribe(topic.to_string(), tx))
            .await?
            .map_err(|e| anyhow::anyhow!("subscribe '{topic}': {e}"))
    }

    pub async fn gossip_publish(&self, topic: &str, data: Vec<u8>) -> anyhow::Result<()> {
        self.send_command(|tx| NodeCommand::Publish(topic.to_string(), data, tx))
            .await?
            .map_err(|e| anyhow::anyhow!("publish '{topic}': {e}"))
    }
}

fn extract_peer_id(addr: &Multiaddr) -> Option<PeerId> {
    addr.iter()
        .filter_map(|p| match p {
            libp2p::multiaddr::Protocol::P2p(peer) => Some(peer),
            _ => None,
        })
        .last()
}

fn strip_p2p(addr: &Multiaddr) -> Multiaddr {
    let mut protocols: Vec<_> = addr.iter().collect();
    if matches!(protocols.last(), Some(libp2p::multiaddr::Protocol::P2p(_))) {
        protocols.pop();
    }
    let mut out = Multiaddr::empty();
    for proto in protocols {
        out.push(proto);
    }
    out
}

/// Bootstrap da CLI → Multiaddrs validados.
pub fn parse_bootstrap(list: &[String]) -> anyhow::Result<Vec<Multiaddr>> {
    list.iter()
        .map(|s| {
            s.parse::<Multiaddr>()
                .with_context(|| format!("endereço inválido: {s}"))
        })
        .collect()
}

/// Relay client addresses must identify a direct TCP endpoint and its peer.
/// Circuit addresses and relay-server endpoints are deliberately not accepted.
pub fn parse_relays(list: &[String]) -> anyhow::Result<Vec<Multiaddr>> {
    list.iter()
        .map(|s| {
            let addr = s
                .parse::<Multiaddr>()
                .with_context(|| format!("relay multiaddr inválido '{s}'"))?;
            let protocols: Vec<_> = addr.iter().collect();
            let valid_endpoint = match protocols.as_slice() {
                [
                    libp2p::multiaddr::Protocol::Ip4(ip),
                    libp2p::multiaddr::Protocol::Tcp(port),
                    libp2p::multiaddr::Protocol::P2p(_),
                ] => {
                    !ip.is_unspecified()
                        && !ip.is_multicast()
                        && *ip != std::net::Ipv4Addr::BROADCAST
                        && *port != 0
                }
                [
                    libp2p::multiaddr::Protocol::Ip6(ip),
                    libp2p::multiaddr::Protocol::Tcp(port),
                    libp2p::multiaddr::Protocol::P2p(_),
                ] => !ip.is_unspecified() && !ip.is_multicast() && *port != 0,
                _ => false,
            };
            anyhow::ensure!(
                valid_endpoint,
                "relay '{s}' deve ser um endpoint TCP direto no formato /ip4|ip6/<ip>/tcp/<porta>/p2p/<peer_id>"
            );
            Ok(addr)
        })
        .collect()
}

/// Bootstrap padrão: `~/.p2pgit/bootstrap.txt` (um multiaddr por linha).
pub fn default_bootstrap() -> Vec<String> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .unwrap_or_default();
    let path = std::path::PathBuf::from(home)
        .join(".p2pgit")
        .join("bootstrap.txt");
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect()
}

/// "meu-projeto.open.p2pgit" → ("meu-projeto", "open.p2pgit");
/// "meu-projeto" → ("meu-projeto", namespace padrão).
fn split_alias(target: &str) -> (String, String) {
    match target.split_once('.') {
        Some((name, ns)) => (name.to_string(), ns.to_string()),
        None => (target.to_string(), DEFAULT_NAMESPACE.to_string()),
    }
}

/// `true` se o alvo tem a forma de um endereço real (BASE32 de 35 bytes).
/// Alias também podem terminar em `.p2pgit`, então só o corpo de 56 chars
/// (35 bytes codificados em base32 sem padding) identifica um endereço.
fn looks_like_address(target: &str) -> bool {
    target
        .get(..target.len().saturating_sub(".p2pgit".len()))
        .is_some_and(|body| body.len() == 56 && body.bytes().all(|b| b.is_ascii_alphanumeric()))
        && target
            .get(target.len().saturating_sub(".p2pgit".len())..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".p2pgit"))
}

/// Resolve um endereço `.p2pgit` ou um alias BEP-44 para o endereço final.
///
/// Um endereço real é BASE32 de 35 bytes = 56 chars + ".p2pgit"; alias como
/// "meu-projeto.open.p2pgit" também terminam em `.p2pgit`, então o tamanho
/// do corpo é o que os distingue.
async fn resolve_address(node: &mut P2pNode, target: &str) -> anyhow::Result<String> {
    if looks_like_address(target) {
        // checksum/versão + forma canônica para chaves DHT
        return RepoIdentity::canonical_address(target);
    }
    let (alias, namespace) = split_alias(target);
    let key = alias_record_key(&namespace, &alias);
    let bytes = node
        .get_record(&key)
        .await?
        .ok_or_else(|| anyhow!("nenhum registro de alias '{key}' na DHT"))?;
    let envelope: AliasEnvelope = serde_json::from_slice(&bytes)
        .map_err(|e| anyhow!("registro de alias '{key}' corrompido: {e}"))?;
    anyhow::ensure!(
        envelope.is_valid(),
        "registro de alias '{key}' com assinatura inválida"
    );
    remember_alias_seq(&key, envelope.seq)?;
    crate::trust::accept_alias(&crate::trust::cache_path()?, &alias, &namespace, &envelope)?;
    println!("Alias '{key}' -> {}", envelope.record.target_address);
    RepoIdentity::canonical_address(&envelope.record.target_address)
}

/// Persiste `AliasEnvelope.seq` por chave e rejeita rollback.
fn remember_alias_seq(key: &str, seq: u64) -> anyhow::Result<()> {
    use fs2::FileExt;
    use std::fs::OpenOptions;

    let dir = std::path::Path::new(".p2pgit");
    // Sem estado local não há o que proteger — e não criamos diretório de
    // estado em diretório de trabalho arbitrário só por resolver um alias.
    if !dir.is_dir() {
        return Ok(());
    }
    crate::safe_path::ensure_no_symlink(dir)?;
    crate::fsutil::restrict_directory(dir)?;
    crate::safe_path::ensure_no_symlink(dir)?;
    let path = dir.join("alias-seq.json");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("alias-seq.lock"))?;
    lock.lock_exclusive()?;

    let mut seqs: std::collections::BTreeMap<String, u64> = match std::fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str(&raw)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::collections::BTreeMap::default()
        }
        Err(error) => return Err(error.into()),
    };
    if let Some(previous) = seqs.get(key) {
        anyhow::ensure!(seq >= *previous, "seq regressivo para alias '{key}'");
    }
    seqs.insert(key.to_string(), seq);
    crate::fsutil::atomic_write(&path, serde_json::to_vec_pretty(&seqs)?.as_slice())?;
    Ok(())
}

/// Resolve endereço/alias na DHT e baixa o HEAD + histórico disponível.
///
/// Cada registro passa por `validate_commit_record` (assinatura, sanitização,
/// ligação chave↔autor). O guard interativo pode abortar com `policy`.
pub async fn fetch_commit(
    target: &str,
    bootstrap: &[String],
    relays: &[String],
    policy: GuardPolicy,
) -> anyhow::Result<FetchedRepo> {
    let mut node = P2pNode::new(parse_bootstrap(bootstrap)?, parse_relays(relays)?).await?;
    let address = resolve_address(&mut node, target).await?;

    fetch_objects(&mut node, address, policy, &crate::trust::cache_path()?).await
}

async fn fetch_objects(
    node: &mut P2pNode,
    address: String,
    policy: GuardPolicy,
    trust_path: &std::path::Path,
) -> anyhow::Result<FetchedRepo> {
    // 2. HEAD sob `<endereço>`.
    let head_bytes = node
        .get_record(&address)
        .await?
        .ok_or_else(|| anyhow!("nenhum commit publicado sob {address}"))?;
    let (head, envelope) = crate::network::decode_head_record(&address, &head_bytes, policy)?;
    let mut chain = Vec::new();
    let mut visited = HashSet::from([head.compute_hash()]);
    let mut pending: Vec<String> = head.parents().cloned().collect();
    let mut total = head_bytes.len();
    while let Some(hash) = pending.pop() {
        if !visited.insert(hash.clone()) {
            continue;
        }
        anyhow::ensure!(
            visited.len() <= crate::provenance::MAX_OBJECTS,
            "Histórico excede limite de objetos"
        );
        let bytes = match node.get_record(&object_record_key(&hash)).await? {
            Some(bytes) => bytes,
            None => node
                .get_record(&commit_record_key(&address, Some(&hash)))
                .await?
                .ok_or_else(|| anyhow!("Histórico incompleto: objeto {hash} ausente"))?,
        };
        total += bytes.len();
        anyhow::ensure!(
            total <= crate::provenance::MAX_PROOF_BYTES,
            "Histórico excede 8 MiB"
        );
        let commit = validate_object_record(&hash, &bytes, policy)?;
        pending.extend(commit.parents().cloned());
        chain.push(commit);
    }
    crate::provenance::validate_graph(&head, &chain)?;
    crate::trust::accept_head(trust_path, &address, &head, envelope.as_ref())?;

    Ok(FetchedRepo {
        address,
        head,
        chain,
    })
}

/// Busca um commit **fixado por hash** de uma dependência `.p2pdeps`.
///
/// Resolve o endereço/alias na DHT e lê o registro `<endereço>#<hash>`.
/// `validate_commit_record` recusa qualquer coisa cujo hash não bata com o
/// fixado — é o que impede montar um commit adulterado no `mount_path`.
pub async fn fetch_pinned_commit(
    target: &str,
    pinned_hash: &str,
    bootstrap: &[String],
    relays: &[String],
    policy: GuardPolicy,
) -> anyhow::Result<(String, Commit)> {
    let mut node = P2pNode::new(parse_bootstrap(bootstrap)?, parse_relays(relays)?).await?;
    let address = resolve_address(&mut node, target).await?;
    let key = commit_record_key(&address, Some(pinned_hash));
    let bytes = node
        .get_record(&key)
        .await?
        .ok_or_else(|| anyhow!("nenhum registro '{key}' na DHT"))?;
    let commit = validate_commit_record(&key, &bytes, policy)?;
    Ok((address, commit))
}

/// Resolve apenas o endereço de um alvo (alias → endereço, DHT).
/// Usado por `add-dep` para gravar o endereço real no `.p2pdeps`.
pub async fn resolve_target_address(
    target: &str,
    bootstrap: &[String],
    relays: &[String],
) -> anyhow::Result<String> {
    let mut node = P2pNode::new(parse_bootstrap(bootstrap)?, parse_relays(relays)?).await?;
    resolve_address(&mut node, target).await
}

fn canonical_target_or_original(target: &str) -> String {
    RepoIdentity::canonical_address(target).unwrap_or_else(|_| target.to_string())
}

/// Tópico gossipsub dos PRs destinados a um endereço.
pub fn pr_topic(target: &str) -> String {
    format!("p2pgit/pr/{}/v2", canonical_target_or_original(target))
}

/// Chave do registro de um PR na DHT.
pub fn pr_record_key(target: &str, pr_id: &str) -> String {
    format!("pr:{}#{}", canonical_target_or_original(target), pr_id)
}

/// Chave do índice de PRs de um repositório (lista de `pr_id`s).
/// Kademlia não faz busca por prefixo — sem um índice, ninguém conseguiria
/// descobrir quais PRs existem para um endereço.
pub fn pr_index_key(target: &str) -> String {
    format!("{}#prs", canonical_target_or_original(target))
}

/// Índice ampliado em namespace separado do array legado de até 256 IDs.
fn pr_index_v2_key(target: &str) -> String {
    format!("{}#prs/v2", canonical_target_or_original(target))
}

const MAX_LEGACY_PR_INDEX_ENTRIES: usize = 256;

const PR_INDEX_ATTEMPTS: usize = 6;
/// Teto de IDs processados por `list_prs` numa chamada (trabalho limitado sob
/// índice não-confiável); NÃO apaga entradas armazenadas — só limita consultas.
const MAX_PR_LIST_ENTRIES: usize = 256;
/// Teto de TEMPO TOTAL por página buscando registros de PR (não só por
/// requisição): um índice não-confiável com IDs inexistentes/pares inativos
/// não pode prender `list-prs` por `limit * GET_TIMEOUT`. P1.
const MAX_PAGE_FETCH_DURATION: Duration = Duration::from_secs(30);

async fn pause_pr_index_retry(attempt: usize) {
    let delay_ms = 100_u64.saturating_mul(1_u64 << attempt.min(4));
    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
}

/// Faz o parse do índice de PRs vindo da DHT.
///
/// JSON inválido é tratado como envenenamento (erro explícito, nunca `default`,
/// que apagaria as entradas legítimas na próxima escrita). IDs com formato
/// inválido são descartados — `pr_id` é o hash completo de 64 hex do commit proposto.
fn parse_pr_index(bytes: &[u8]) -> anyhow::Result<Vec<String>> {
    let mut index: Vec<String> = serde_json::from_slice(bytes)
        .map_err(|e| anyhow!("índice de PRs corrompido na DHT: {e}"))?;
    let before = index.len();
    index.retain(|p| crate::repo::is_pr_id(p));
    index.sort_unstable();
    index.dedup();
    // Nunca truncar para caber no teto: descartar entradas silenciosamente
    // apagaria PRs legítimos. O índice acomoda todos os IDs válidos; IDs em
    // formato inválido são descartados acima.
    if index.len() != before {
        eprintln!("[pr] descartando IDs com formato inválido do índice de PRs");
    }
    Ok(index)
}

/// Mescla as cópias (réplicas) do índice de PRs vindas da DHT.
///
/// Uma réplica malformada (JSON inválido) é ignorada enquanto ao menos uma
/// cópia válida existir — um par corrupto ou malicioso não pode derrubar a
/// publicação quando há réplicas saudáveis. Erro só quando nenhuma cópia
/// utilizável está disponível (reter o erro evita apagar entradas legítimas
/// na próxima escrita); nenhuma réplica (`records` vazio) não é erro.
fn parse_pr_index_records(records: &[Vec<u8>]) -> anyhow::Result<Vec<String>> {
    let mut index = Vec::new();
    let mut usable_replicas = 0_usize;
    for record in records {
        match parse_pr_index(record) {
            Ok(parsed) => {
                usable_replicas += 1;
                index.extend(parsed);
            }
            Err(error) => {
                eprintln!("[pr] ignorando réplica malformada do índice de PRs: {error}");
            }
        }
    }
    anyhow::ensure!(
        records.is_empty() || usable_replicas > 0,
        "índice de PRs corrompido na DHT: nenhuma réplica válida entre {} cópia(s)",
        records.len()
    );
    index.sort_unstable();
    index.dedup();
    // União acima do teto NÃO é truncada nem é erro: descartar entradas
    // silenciosamente apagaria PRs legítimos. O índice acomoda todos os
    // `pr_id`s válidos; nada é removido por capacidade.
    Ok(index)
}

/// Confirmação de leitura: verdadeiro se ALGUMA réplica saudável contém todos
/// os `expected`. Réplicas malformadas são ignoradas enquanto houver ao menos
/// uma cópia válida; erro só quando nenhuma cópia utilizável está disponível.
#[allow(dead_code)]
fn has_complete_pr_index_record(records: &[Vec<u8>], expected: &[String]) -> anyhow::Result<bool> {
    let mut usable_replicas = 0_usize;
    for record in records {
        let index = match parse_pr_index(record) {
            Ok(index) => index,
            Err(error) => {
                eprintln!(
                    "[pr] ignorando réplica malformada na confirmação do índice de PRs: {error}"
                );
                continue;
            }
        };
        usable_replicas += 1;
        // Conjunto para consulta O(1): evita varredura quadrática num índice
        // grande/não-confiável. `index` já vem ordenado e deduplicado de
        // `parse_pr_index`; `expected` também. Checagem linear no total.
        let stored: std::collections::HashSet<&str> = index.iter().map(String::as_str).collect();
        if expected.iter().all(|id| stored.contains(id.as_str())) {
            return Ok(true);
        }
    }
    anyhow::ensure!(
        records.is_empty() || usable_replicas > 0,
        "índice de PRs corrompido na DHT: nenhuma réplica válida entre {} cópia(s)",
        records.len()
    );
    Ok(false)
}

/// Nº máximo de IDs por shard de índice (cada shard é um registro JSON
/// pequeno, longe de `MAX_RECORD_BYTES`).
const MAX_INDEX_SHARD_IDS: usize = 1000;
/// Teto por registro de shard retido na leitura em lote: ~15× o shard
/// legítimo típico e acima do maior shard do particionamento por prefixo
/// (~8000 ids ≈ 540KB).
const MAX_INDEX_SHARD_RECORD_BYTES: usize = 1024 * 1024;
/// Teto de bytes retidos por chave de shard (réplicas distintas somadas).
const MAX_INDEX_SHARD_KEY_BYTES: usize = 4 * 1024 * 1024;
/// Teto agregado de bytes retidos numa leitura de índice inteiro — um índice
/// legítimo tem ~8MB de shards; o folga cobre réplicas divergentes.
const MAX_INDEX_SHARD_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Teto agregado de bytes das réplicas da RAIZ do índice (único + shardado):
/// cada réplica pode chegar a `MAX_RECORD_BYTES` e réplicas divergentes se
/// multiplicam; sem teto, pares hostis esgotariam a memória antes do parse.
const MAX_INDEX_ROOT_AGGREGATE_BYTES: usize = MAX_INDEX_SHARD_TOTAL_BYTES;
/// Maior grupo de IDs por shard no particionamento por prefixo: grande o
/// bastante para que buckets típicos (~1000 ids) não se subdividam, pequeno o
/// bastante para caber folgado num registro.
const MAX_PREFIX_SHARD_IDS: usize = 8000;
/// Consultas/escritas de shard simultâneas nas operações em lote do índice:
/// limita o backlog de respostas grandes no canal de eventos do swarm
/// (backpressure) sem serializar a latência de cada uma.
const MAX_INDEX_FETCH_CONCURRENCY: usize = 16;
/// Teto de shards aceitos de um índice shardado anunciado pela raiz. Cada
/// shard acomoda até `MAX_INDEX_SHARD_IDS` IDs — 256 shards ≈ 256 mil PRs,
/// muito além do uso real — e limita o trabalho de leitura mesmo quando um
/// par não-confiável anuncia uma contagem arbitrária.
const MAX_PR_INDEX_SHARDS: usize = 256;
/// Bounds work across all root replicas, not just within one root.
const MAX_INDEX_ROOT_CANDIDATES: usize = 4096;
const MAX_INDEX_TOTAL_SHARD_KEYS: usize = 4096;

/// Teto de tempo TOTAL para ler o índice de PRs (raiz + todos os shards).
/// Cada consulta a shard pode levar até `GET_TIMEOUT`; sem um teto global,
/// uma raiz que anuncia muitos shards (ou pares lentos) prenderia a leitura
/// por muito mais que o limite de página de `list_prs_page`.
const MAX_INDEX_READ_DURATION: Duration = Duration::from_secs(60);
/// Teto de tempo TOTAL para uma FASE de puts de shard do índice (publicação
/// inicial e refresh pós-raiz de TTL), executada EM LOTE com concorrência
/// limitada: sequencial, `shards × latência` estouraria o teto em redes
/// saudáveis só um pouco lentas. Se mesmo em lote não completar, a
/// publicação falha e o retry repara — melhor que confirmar uma raiz cujos
/// shards não propagaram ou expiram antes dela.
const MAX_INDEX_SHARD_PUT_DURATION: Duration = Duration::from_secs(60);
/// Folga reservada para chave do registro + envelope do protocolo Kademlia ao
/// decidir se o índice cabe num único registro: o PACOTE inteiro (não só o
/// valor) precisa caber em `max_packet_size`.
const INDEX_PACKET_OVERHEAD: usize = 1024;
/// Máximo de combinações de shards divergentes testadas ao reconstruir uma
/// raiz versionada. Acima disso a candidata é rejeitada (fail-closed) em vez
/// de gastar tempo exponencial sob réplicas hostis.
const MAX_VERSIONED_SHARD_COMBINATIONS: usize = 128;

/// Raiz de um índice shardado versionado: `key` → `{"shards":N,"gen":"hex"}`.
/// `gen` é o SHA-256 do conteúdo ordenado do índice (verificação de
/// integridade) e `slot` nomeia o espaço de chaves `key#s/<slot>/N`.
/// Slots são inteiros pequenos; raízes antigas sem `slot` caem no slot `gen`
/// (comportamento original, uma geração por namespace).
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct PrIndexShardRoot {
    shards: usize,
    gen: String,
    #[serde(default)]
    slot: Option<String>,
}

/// Raiz de um índice shardado endereçado por CONTEÚDO: `key` → `{"n":N,"h":[..]}`.
/// Cada shard i é gravado em `key#s/<h_i>` onde `h_i` = SHA-256 dos bytes JSON
/// do shard — chaves imutáveis e auto-verificáveis: uma escrita nunca
/// sobrescreve shards referenciados por uma raiz viva, publicações
/// concorrentes usam namespaces disjuntos, e shards cujo conteúdo não mudou
/// são reutilizados (mesma chave, mesma escrita idempotente) em vez de gerar
/// uma nova geração de registros a cada publicação.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct PrIndexContentRoot {
    n: usize,
    h: Vec<String>,
}

/// Envelope de raízes independentes: mantém referências a shards temporariamente
/// indisponíveis enquanto anuncia uma candidata completa para novas publicações.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PrIndexRootBundle {
    #[serde(deserialize_with = "deserialize_bundle_roots")]
    roots: Vec<serde_json::Value>,
}

fn deserialize_bundle_roots<'de, D>(deserializer: D) -> Result<Vec<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct BoundedRoots;
    impl<'de> serde::de::Visitor<'de> for BoundedRoots {
        type Value = Vec<serde_json::Value>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "at most {MAX_INDEX_ROOT_CANDIDATES} index roots")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut roots = Vec::new();
            while let Some(root) = seq.next_element()? {
                if roots.len() == MAX_INDEX_ROOT_CANDIDATES {
                    return Err(serde::de::Error::custom(
                        "index root candidate budget exceeded",
                    ));
                }
                roots.push(root);
            }
            Ok(roots)
        }
    }
    deserializer.deserialize_seq(BoundedRoots)
}

fn encode_pr_index_root(root: &[u8], unresolved: &[Vec<u8>]) -> anyhow::Result<Vec<u8>> {
    if unresolved.is_empty() {
        return Ok(root.to_vec());
    }
    anyhow::ensure!(
        unresolved.len() < MAX_INDEX_ROOT_CANDIDATES,
        "index root candidate budget exceeded"
    );
    let mut roots = Vec::with_capacity(unresolved.len() + 1);
    roots.push(serde_json::from_slice(root)?);
    for previous in unresolved {
        roots.push(serde_json::from_slice(previous)?);
    }
    let encoded = serde_json::to_vec(&PrIndexRootBundle { roots })?;
    anyhow::ensure!(
        encoded.len() + INDEX_PACKET_OVERHEAD <= MAX_RECORD_BYTES,
        "raízes incompletas excedem a capacidade do registro de índice"
    );
    Ok(encoded)
}

/// Teto de tamanho da raiz content-addressed antes do parse: `n ≤ 256` hashes
/// de 64 hex cabem folgados; uma raiz maior é irrecuperável de qualquer forma
/// e recusá-la antes do `serde` evita alocar estruturas gigantes a partir de
/// um registro hostil.
const MAX_CONTENT_ROOT_BYTES: usize = MAX_PR_INDEX_SHARDS * 80 + 256;

/// Formato de uma raiz de índice de PRs.
enum PrIndexRoot {
    /// Registro único legado: `key` → array de ids (autocontido).
    Single,
    /// Índice shardado legado: `key` → nº de shards, shards em `key#s/N`.
    Shards { count: usize },
    /// Índice shardado versionado: shards em `key#s/<slot>/N`.
    VersionedShards {
        count: usize,
        generation: String,
        slot: String,
    },
    /// Índice shardado por conteúdo: shards em `key#s/<hash do conteúdo>`.
    ContentShards { hashes: Vec<String> },
}

/// Classifica uma raiz de índice. `None` = irreconhecível ou fora dos limites
/// que o leitor consegue consumir (contagem zero/acima do teto, geração
/// malformada).
fn classify_pr_index_root(root: &[u8]) -> Option<PrIndexRoot> {
    if serde_json::from_slice::<Vec<String>>(root).is_ok() {
        return Some(PrIndexRoot::Single);
    }
    if let Ok(count) = serde_json::from_slice::<usize>(root) {
        return (1..=MAX_PR_INDEX_SHARDS)
            .contains(&count)
            .then_some(PrIndexRoot::Shards { count });
    }
    if let Ok(parsed) = serde_json::from_slice::<PrIndexShardRoot>(root) {
        if !(1..=MAX_PR_INDEX_SHARDS).contains(&parsed.shards)
            || parsed.gen.len() != 64
            || !parsed.gen.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        // Raízes antigas sem `slot` usam a própria geração como namespace —
        // chaves `key#s/<gen>/N`, formato já publicado.
        let slot = parsed.slot.unwrap_or_else(|| parsed.gen.clone());
        // O slot é copiado para CADA chave de shard: um valor arbitrário
        // gigante transformaria uma raiz pequena em centenas de chaves
        // enormes. Aceita apenas o que os escritores produzem: inteiro
        // dentro do espaço de slots ou o formato de geração (64 hex).
        let valid_slot = slot.parse::<usize>().is_ok_and(|s| s < PR_INDEX_SLOT_COUNT)
            || (slot.len() == 64 && slot.bytes().all(|b| b.is_ascii_hexdigit()));
        if !valid_slot {
            return None;
        }
        return Some(PrIndexRoot::VersionedShards {
            count: parsed.shards,
            generation: parsed.gen,
            slot,
        });
    }
    if root.len() <= MAX_CONTENT_ROOT_BYTES {
        if let Ok(parsed) = serde_json::from_slice::<PrIndexContentRoot>(root) {
            let valid = (1..=MAX_PR_INDEX_SHARDS).contains(&parsed.n)
                && parsed.h.len() == parsed.n
                && parsed
                    .h
                    .iter()
                    .all(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
            if valid {
                // Hashes repetidos apontam para o MESMO shard: a busca em
                // lote já os deduplica, mas a reconstrução anexaria os IDs
                // do shard uma vez por referência — dedup aqui evita a
                // alocação multiplicada antes do merge final.
                let mut seen = std::collections::HashSet::new();
                let hashes: Vec<String> = parsed
                    .h
                    .into_iter()
                    .filter(|h| seen.insert(h.clone()))
                    .collect();
                return Some(PrIndexRoot::ContentShards { hashes });
            }
        }
    }
    None
}

/// "Ausência comprovada" de um shard na leitura em lote: nenhum registro foi
/// retido, a query completou com respostas de pares (`num_successes > 0`),
/// NENHUM par consultado falhou (`num_failures == 0` — uma falha indica par
/// inalcançável que pode deter o registro), NENHUMA requisição ficou
/// pendente (`num_pending == 0` — o kad pode encerrar com `NotFound`
/// enquanto pedidos ainda estão em voo, e um par lento pode deter o shard)
/// e nenhuma resposta foi descartada por orçamento de bytes (`overflowed` —
/// um registro grande demais É evidência de que o shard existe). P1: ainda
/// assim ausência DOS PARES CONSULTADOS não prova expiração (shard-holders
/// podem estar desconectados/fora da tabela; query com sucesso contra outros
/// pares reporta ausência) — a raiz afetada é tratada como incompleta E
/// inconclusiva: a publicação deve preservar a referência à raiz.
fn proven_absent(stats: &kad::QueryStats, overflowed: bool, has_records: bool) -> bool {
    !has_records
        && stats.num_successes() > 0
        && stats.num_failures() == 0
        && stats.num_pending() == 0
        && !overflowed
}

/// Chave de um shard do índice de PRs (formato legado, sem geração).
fn pr_index_shard_key(key: &str, shard: usize) -> String {
    format!("{key}#s/{shard}")
}

/// Chave versionada de um shard: `key#s/<slot>/N`. O slot isola cada versão
/// em voo, então shards de uma escrita interrompida nunca sobrescrevem os
/// ainda referenciados pela raiz vigente — e, por ser reutilizado
/// ciclicamente, limita o armazenamento retido entre gerações.
fn versioned_pr_index_shard_key(key: &str, slot: &str, shard: usize) -> String {
    format!("{key}#s/{slot}/{shard}")
}

/// Chave de um shard endereçado por conteúdo: `key#s/<sha256 do conteúdo>`.
/// Imutável — o mesmo conteúdo sempre mapeia para a mesma chave, então
/// reescritas idempotentes não criam registros novos e nenhuma raiz viva
/// pode ter seus shards sobrescritos.
fn content_pr_index_shard_key(key: &str, content_hash: &str) -> String {
    format!("{key}#s/{content_hash}")
}

/// Nº de slots de shard reutilizáveis por índice no formato versionado
/// `key#s/<slot>/N` (legado). Usado apenas para VALIDAR raízes antigas —
/// escritas novas usam chaves endereçadas por conteúdo.
const PR_INDEX_SLOT_COUNT: usize = 16;

/// Mescla as candidatas de índice (cada uma já ordenada/deduplicada) num
/// único índice ordenado/deduplicado.
fn merge_pr_index_candidates(candidates: Vec<Vec<String>>) -> Vec<String> {
    let mut index = Vec::new();
    for candidate in candidates {
        index.extend(candidate);
    }
    index.sort_unstable();
    index.dedup();
    index
}

/// Lê o índice para LISTAGEM: mescla as raízes UTILIZÁVEIS — registro único
/// (`key` → array legado) e/ou índices shardados (legado `key` → nº de shards
/// + `key#s/N`; versionado `key` → `{"shards","gen"}` + `key#s/<gen>/N`;
/// content-addressed `key` → `{"n","h"}` + `key#s/<hash>`) —
/// ordenado/deduplicado. Cada raiz shardada é uma candidata independente: só
/// contribui se TODOS os seus shards tiverem ao menos uma réplica válida e, no
/// caso versionado, se o conteúdo reconstruído conferir com a geração
/// anunciada. Uma raiz incompleta/corrompida é descartada sem invalidar raízes
/// saudáveis de outras réplicas, e nunca é mesclada parcialmente (o que
/// omitiria PRs). Erro só quando nenhuma raiz utilizável existe; nenhuma raiz
/// (`records` vazio) não é erro. O segundo elemento da tupla conta raízes
/// reconhecidas descartadas por incompletas.
async fn read_pr_index_merged(
    node: &mut P2pNode,
    key: &str,
) -> anyhow::Result<(Vec<String>, usize)> {
    let (candidates, incomplete_roots, _inconclusive_root) =
        read_pr_index_candidates(node, key, false, false).await?;
    Ok((merge_pr_index_candidates(candidates), incomplete_roots))
}

/// Mescla índices legados e v2. Se apenas uma consulta falhar, preserva os
/// resultados da outra e sinaliza que a listagem pode estar incompleta.
async fn read_all_pr_indexes(
    node: &mut P2pNode,
    target: &str,
) -> anyhow::Result<(Vec<String>, usize)> {
    let legacy = read_pr_index_merged(node, &pr_index_key(target)).await;
    let modern = read_pr_index_merged(node, &pr_index_v2_key(target)).await;
    match (legacy, modern) {
        (Ok((legacy, a)), Ok((modern, b))) => {
            Ok((merge_pr_index_candidates(vec![legacy, modern]), a + b))
        }
        (Ok((index, incomplete)), Err(error)) | (Err(error), Ok((index, incomplete))) => {
            if index.is_empty() {
                return Err(error).context("nenhum índice de PRs utilizável disponível");
            }
            eprintln!("[pr] uma versão do índice está indisponível: {error}");
            Ok((index, incomplete + 1))
        }
        (Err(legacy), Err(modern)) => {
            bail!("falha lendo índices de PRs legado ({legacy}) e v2 ({modern})")
        }
    }
}

/// Uma atualização legada é segura somente se todas as réplicas observadas
/// forem arrays legados completos e a consulta tiver terminado. Outros
/// formatos, inclusive raízes incompletas de versões intermediárias, são
/// deixados intactos e continuam legíveis pela consulta combinada.
async fn legacy_index_for_publication(
    node: &mut P2pNode,
    key: &str,
) -> anyhow::Result<Option<Vec<String>>> {
    let (remote, local, complete) = node.get_record_candidates(key).await?;
    if !complete {
        return Ok(None);
    }
    let mut index = Vec::new();
    for record in remote.into_iter().chain(local) {
        let Ok(raw) = serde_json::from_slice::<Vec<String>>(&record) else {
            return Ok(None);
        };
        // Um array sob a chave antiga que já ultrapasse o limite pode conter
        // dados de versões intermediárias; nunca substituí-lo por um truncado.
        if raw.len() > MAX_LEGACY_PR_INDEX_ENTRIES {
            return Ok(None);
        }
        index.extend(raw.into_iter().filter(|id| crate::repo::is_pr_id(id)));
    }
    index.sort_unstable();
    index.dedup();
    Ok(Some(index))
}

/// Para escrita, mescla candidatas completas e devolve as raízes incompletas
/// para que sejam incluídas no novo registro e recuperadas posteriormente.
/// Uma consulta incompleta da própria raiz continua impedindo a escrita.
async fn read_pr_index_for_write(
    node: &mut P2pNode,
    key: &str,
) -> anyhow::Result<(Vec<String>, Vec<Vec<u8>>)> {
    let (candidates, _incomplete_roots, inconclusive_root) =
        read_pr_index_candidates(node, key, true, false).await?;
    Ok((merge_pr_index_candidates(candidates), inconclusive_root))
}

/// Confirma que `updated` está contido em ALGUMA candidata remota completa do
/// índice. Não basta a cópia local do escritor (que pode divergir do que os
/// pares realmente servem) nem a união de réplicas distintas (que pode
/// "fechar" o conjunto sem que nenhum índice individual o contenha): cada
/// candidata é avaliada sozinha e apenas registros REMOTOS contam.
async fn remote_index_confirms(
    node: &mut P2pNode,
    key: &str,
    updated: &[String],
) -> anyhow::Result<bool> {
    let (candidates, _incomplete_roots, _inconclusive_root) =
        read_pr_index_candidates(node, key, false, true).await?;
    Ok(candidates.iter().any(|candidate| {
        let stored: HashSet<&str> = candidate.iter().map(String::as_str).collect();
        updated.iter().all(|id| stored.contains(id.as_str()))
    }))
}

enum CandidateSpec {
    Single(Vec<String>),
    Sharded {
        keys: Vec<String>,
        generation: Option<String>,
    },
    /// Shards endereçados por conteúdo: `keys[i]` deve conter um registro
    /// cujos bytes hasheiam para `hashes[i]` — verificação por shard,
    /// sem reconstrução global.
    ContentShards {
        keys: Vec<String>,
        hashes: Vec<String>,
    },
}

fn plan_pr_index_candidates(
    key: &str,
    roots: &[Vec<u8>],
    shard_key_budget: usize,
) -> anyhow::Result<(
    Vec<(Vec<u8>, CandidateSpec)>,
    Vec<String>,
    Vec<Vec<u8>>,
    bool,
)> {
    let mut specs: Vec<(Vec<u8>, CandidateSpec)> = Vec::new();
    let mut all_shard_keys: Vec<String> = Vec::new();
    let mut recognized_root = false;
    let mut budget_exceeded_roots = Vec::new();
    for root in roots {
        let Some(classified) = classify_pr_index_root(root) else {
            eprintln!("[pr] ignorando raiz de índice de PRs não reconhecida");
            continue;
        };
        recognized_root = true;
        let shard_count = match &classified {
            PrIndexRoot::Single => 0,
            PrIndexRoot::Shards { count } | PrIndexRoot::VersionedShards { count, .. } => *count,
            PrIndexRoot::ContentShards { hashes } => hashes.len(),
        };
        if shard_count > shard_key_budget.saturating_sub(all_shard_keys.len()) {
            budget_exceeded_roots.push(root.clone());
            continue;
        }
        match classified {
            // índice único (formato legado): `key` → array de ids.
            PrIndexRoot::Single => {
                specs.push((root.clone(), CandidateSpec::Single(parse_pr_index(root)?)))
            }
            PrIndexRoot::Shards { count } => {
                let keys: Vec<String> = (0..count)
                    .map(|shard| pr_index_shard_key(key, shard))
                    .collect();
                all_shard_keys.extend(keys.iter().cloned());
                specs.push((
                    root.clone(),
                    CandidateSpec::Sharded {
                        keys,
                        generation: None,
                    },
                ));
            }
            PrIndexRoot::VersionedShards {
                count,
                generation,
                slot,
            } => {
                let keys: Vec<String> = (0..count)
                    .map(|shard| versioned_pr_index_shard_key(key, &slot, shard))
                    .collect();
                all_shard_keys.extend(keys.iter().cloned());
                specs.push((
                    root.clone(),
                    CandidateSpec::Sharded {
                        keys,
                        generation: Some(generation),
                    },
                ));
            }
            PrIndexRoot::ContentShards { hashes } => {
                let keys: Vec<String> = hashes
                    .iter()
                    .map(|hash| content_pr_index_shard_key(key, hash))
                    .collect();
                all_shard_keys.extend(keys.iter().cloned());
                specs.push((root.clone(), CandidateSpec::ContentShards { keys, hashes }));
            }
        }
    }
    all_shard_keys.sort_unstable();
    all_shard_keys.dedup();

    Ok((
        specs,
        all_shard_keys,
        budget_exceeded_roots,
        recognized_root,
    ))
}

/// Expande réplicas independentemente, priorizando as raízes atuais de
/// todas elas antes das referências históricas. Uma réplica fora do limite ou
/// malformada não invalida as demais; raízes além do orçamento agregado são
/// omitidas e sinalizadas como leitura parcial. O terceiro retorno indica
/// que alguma raiz válida não coube e não pode ser perdida em uma escrita.
fn expand_pr_index_roots(root_records: &[Vec<u8>]) -> anyhow::Result<(Vec<Vec<u8>>, usize, bool)> {
    fn retain_root(
        root: Vec<u8>,
        expanded: &mut Vec<Vec<u8>>,
        seen: &mut HashSet<Vec<u8>>,
        rejected: &mut usize,
        omitted_valid_root: &mut bool,
    ) {
        if seen.contains(&root) {
            return;
        }
        if expanded.len() == MAX_INDEX_ROOT_CANDIDATES {
            *rejected += 1;
            *omitted_valid_root = true;
            return;
        }
        seen.insert(root.clone());
        expanded.push(root);
    }

    let mut expanded = Vec::new();
    let mut seen = HashSet::new();
    let mut bundles = Vec::new();
    let mut rejected = 0_usize;
    let mut omitted_valid_root = false;
    // Primeira passagem: reserva espaço para a raiz atual de cada réplica.
    // Guarda apenas referências aos bundles, sem reter todos os objetos JSON.
    for root in root_records {
        match serde_json::from_slice::<PrIndexRootBundle>(root) {
            Ok(bundle) => {
                match bundle.roots.first() {
                    Some(value) => {
                        let bytes = serde_json::to_vec(value)?;
                        if classify_pr_index_root(&bytes).is_some() {
                            retain_root(
                                bytes,
                                &mut expanded,
                                &mut seen,
                                &mut rejected,
                                &mut omitted_valid_root,
                            );
                        } else {
                            rejected += 1;
                        }
                    }
                    None => rejected += 1,
                }
                bundles.push(root.as_slice());
            }
            Err(_) if classify_pr_index_root(root).is_some() => {
                retain_root(
                    root.clone(),
                    &mut expanded,
                    &mut seen,
                    &mut rejected,
                    &mut omitted_valid_root,
                );
            }
            Err(_) => {
                // O deserializador interrompe bundles que excedem o limite.
                rejected += 1;
            }
        }
    }
    // Segunda passagem: tenta as referências históricas com o orçamento que
    // restou, mantendo em memória somente um bundle de cada vez.
    for root in bundles {
        let bundle: PrIndexRootBundle = serde_json::from_slice(root)?;
        for value in bundle.roots.into_iter().skip(1) {
            let bytes = serde_json::to_vec(&value)?;
            if classify_pr_index_root(&bytes).is_none() {
                rejected += 1;
                continue;
            }
            retain_root(
                bytes,
                &mut expanded,
                &mut seen,
                &mut rejected,
                &mut omitted_valid_root,
            );
        }
    }
    Ok((expanded, rejected, omitted_valid_root))
}

/// Lê as candidatas de índice utilizáveis. `for_write` torna fatal uma
/// consulta inconclusiva ou uma expansão que omita raízes válidas pelo limite
/// agregado. Raízes shardadas incompletas que couberam no orçamento são
/// preservadas para a próxima escrita (ver `read_pr_index_for_write`). `remote_only` ignora os registros do store
/// local — usado na confirmação de escrita, que precisa provar o que os
/// PARES servem. Retorna as candidatas utilizáveis e quantas raízes shardadas
/// reconhecidas foram descartadas por incompletas (a página pode omitir PRs
/// que só existiam nelas).
async fn read_pr_index_candidates(
    node: &mut P2pNode,
    key: &str,
    for_write: bool,
    remote_only: bool,
) -> anyhow::Result<(Vec<Vec<String>>, usize, Vec<Vec<u8>>)> {
    // Orçamento global de tempo para raiz + shards: estourado, as consultas
    // restantes falham e as candidatas afetadas ficam incompletas.
    let index_deadline = Instant::now() + MAX_INDEX_READ_DURATION;
    let lookup_complete;
    let root_records = match tokio::time::timeout(
        index_deadline.saturating_duration_since(Instant::now()),
        node.get_record_candidates(key),
    )
    .await
    {
        Ok(result) => {
            let (remote, local, complete) = result?;
            lookup_complete = complete;
            let mut records = remote;
            if !remote_only {
                records.extend(local);
            }
            records
        }
        Err(_) => bail!("timeout lendo a raiz do índice de PRs na DHT"),
    };
    if !lookup_complete {
        // A consulta da raiz não terminou de forma conclusiva: o conjunto de
        // réplicas pode estar incompleto e raízes não observadas podem anunciar PRs. Na escrita
        // isso é fatal — mesclar sobre uma visão parcial as tornaria
        // indescobríveis. Na listagem a página segue, mas é sinalizada como
        // parcial (pode omitir PRs de raízes não observadas).
        if for_write {
            bail!(
                "consulta da raiz do índice de PRs incompleta na DHT; \
                 publicação abortada para não perder PRs"
            );
        }
        eprintln!("[pr] consulta da raiz do índice de PRs incompleta; listagem parcial");
    }
    let mut root_records = root_records;
    // Raízes duplicadas (mesmo valor servido por vários pares) gerariam
    // candidatas idênticas e consultas repetidas de shard.
    root_records.sort_unstable();
    root_records.dedup();
    let (expanded_roots, rejected_roots, omitted_valid_root) =
        expand_pr_index_roots(&root_records)?;
    if for_write && omitted_valid_root {
        bail!(
            "índice de PRs excede o orçamento agregado de raízes válidas; \
               publicação abortada para não perder PRs"
        );
    }
    if rejected_roots > 0 {
        eprintln!("[pr] ignorando {rejected_roots} raiz(es) inválida(s) ou acima do orçamento");
    }

    // Bound the aggregate before allocating the per-root shard keys.
    let (specs, all_shard_keys, budget_exceeded_roots, recognized_root) =
        plan_pr_index_candidates(key, &expanded_roots, MAX_INDEX_TOTAL_SHARD_KEYS)?;

    // Fase 2: busca EM LOTE de todos os shards, dividindo o mesmo deadline —
    // o tempo total deixa de ser a soma das latências de cada lookup, então
    // um índice grande não depende de cada consulta ser rápida.
    let mut shard_cache: HashMap<String, Vec<Vec<u8>>> = HashMap::new();
    // Ausência nos pares consultados não prova expiração; usada apenas
    // para diagnóstico, mantendo a raiz correspondente para recuperação.
    let mut shard_absent: HashSet<String> = HashSet::new();
    let mut last_shard_error: Option<String> = None;
    if !all_shard_keys.is_empty() {
        match node
            .get_record_candidates_batch(&all_shard_keys, index_deadline)
            .await
        {
            Ok(fetched) => {
                for (shard_key, remote, local, proven_absent) in fetched {
                    if proven_absent {
                        shard_absent.insert(shard_key.clone());
                    }
                    let mut records = remote;
                    if !remote_only {
                        records.extend(local);
                    }
                    shard_cache.insert(shard_key, records);
                }
            }
            Err(error) => {
                eprintln!("[pr] falha ao ler shards do índice de PRs: {error}");
                last_shard_error = Some(error.to_string());
            }
        }
    }
    // Fase 3: avalia cada candidata com o cache já preenchido.
    let mut candidates: Vec<Vec<String>> = Vec::new();
    // Raízes shardadas reconhecidas mas incompletas: descartadas da
    // listagem, mas reportadas para que o chamador saiba que a página pode
    // omitir PRs que só existiam nelas. Uma consulta de raiz inconclusiva
    // também conta: raízes não observadas podem anunciar PRs.
    let mut incomplete_roots =
        usize::from(!lookup_complete) + rejected_roots + budget_exceeded_roots.len();
    // Roots skipped by the aggregate budget remain referenced on publication.
    let mut inconclusive_root = budget_exceeded_roots;
    for (root, spec) in specs {
        if let CandidateSpec::ContentShards { keys, hashes } = spec {
            // Cada posição i exige uma réplica cujos BYTES hasheiam para
            // hashes[i]: a chave já é o hash do conteúdo, então qualquer
            // registro divergente no mesmo slot é simplesmente ignorado.
            let mut index: Vec<String> = Vec::new();
            let mut usable = true;
            for (shard_key, expected) in keys.iter().zip(&hashes) {
                let records = shard_cache.get(shard_key).map(Vec::as_slice).unwrap_or(&[]);
                let shard = records.iter().find(|record| {
                    crate::repo::compute_sha256_hex(record) == *expected
                        && parse_pr_index(record).is_ok()
                });
                match shard.and_then(|record| parse_pr_index(record).ok()) {
                    Some(ids) => index.extend(ids),
                    None => {
                        usable = false;
                        break;
                    }
                }
            }
            if usable {
                // A ordem das chaves na raiz define a concatenação; ordenar
                // aqui blinda contra uma raiz que liste hashes fora de ordem.
                index.sort_unstable();
                index.dedup();
                candidates.push(index);
            } else {
                // Preserve a referência mesmo quando todos os shards estão
                // ausentes dos pares consultados.
                inconclusive_root.push(root);
                incomplete_roots += 1;
                if keys.iter().all(|key| shard_absent.contains(key)) {
                    eprintln!(
                        "[pr] ignorando raiz shardada com shards ausentes dos pares consultados"
                    );
                } else {
                    eprintln!("[pr] ignorando raiz shardada incompleta do índice de PRs");
                }
            }
            continue;
        }
        let (shard_keys, generation) = match spec {
            CandidateSpec::Single(index) => {
                candidates.push(index);
                continue;
            }
            CandidateSpec::Sharded { keys, generation } => (keys, generation),
            CandidateSpec::ContentShards { .. } => unreachable!(),
        };
        let is_versioned = generation.is_some();
        let mut candidate_records: Vec<Vec<u8>> = Vec::new();
        let mut usable = true;
        for shard_key in &shard_keys {
            let records = shard_cache.get(shard_key).map(Vec::as_slice).unwrap_or(&[]);
            // Todo shard anunciado precisa de ao menos uma réplica utilizável.
            if !records.iter().any(|record| parse_pr_index(record).is_ok()) {
                usable = false;
                break;
            }
            if !is_versioned {
                candidate_records.extend(records.iter().cloned());
            }
        }
        if usable {
            if let Some(generation) = &generation {
                // Raiz versionada: cada shard pode ter réplicas conflitantes.
                // Em vez de unir valores divergentes (o que quebraria a
                // verificação), procura-se a combinação que reconstrói
                // exatamente a geração anunciada.
                let mut shard_options: Vec<Vec<Vec<String>>> = Vec::with_capacity(shard_keys.len());
                for shard_key in &shard_keys {
                    let mut options: Vec<Vec<String>> = shard_cache[shard_key]
                        .iter()
                        .filter_map(|record| parse_pr_index(record).ok())
                        .collect();
                    options.sort_unstable();
                    options.dedup();
                    shard_options.push(options);
                }
                match reconstruct_versioned_index(&shard_options, generation) {
                    Some(candidate_index) => candidates.push(candidate_index),
                    None => {
                        eprintln!("[pr] ignorando índice shardado com geração divergente");
                        usable = false;
                    }
                }
            } else {
                match parse_pr_index_records(&candidate_records) {
                    Ok(candidate_index) => candidates.push(candidate_index),
                    Err(error) => {
                        eprintln!("[pr] candidata shardada ilegível do índice de PRs: {error}");
                        usable = false;
                    }
                }
            }
        }
        if !usable {
            // A raiz permanece recuperável quando os shards voltarem.
            inconclusive_root.push(root);
            incomplete_roots += 1;
            if shard_keys.iter().all(|key| shard_absent.contains(key)) {
                eprintln!("[pr] ignorando raiz shardada com shards ausentes dos pares consultados");
            } else {
                eprintln!("[pr] ignorando raiz shardada incompleta do índice de PRs");
            }
        }
    }
    // Se TODAS as raízes retornadas são irreconhecíveis, falha explícita: sem
    // isso um índice corrompido seria lido como vazio e a próxima publicação
    // o sobrescreveria com apenas o novo PR.
    anyhow::ensure!(
        root_records.is_empty() || recognized_root,
        "índice de PRs corrompido na DHT: nenhuma raiz válida entre {} registro(s)",
        root_records.len()
    );
    // A listagem falha quando não há candidata completa. A escrita pode
    // prosseguir preservando as raízes incompletas no novo registro.
    if candidates.is_empty() && !inconclusive_root.is_empty() && !for_write {
        let detail = last_shard_error
            .map(|error| format!("; última falha: {error}"))
            .unwrap_or_default();
        bail!(
            "índice de PRs incompleto na DHT: nenhuma raiz completa entre {} registro(s){detail}",
            root_records.len()
        );
    }

    Ok((candidates, incomplete_roots, inconclusive_root))
}

/// Reconstrói o índice de uma raiz versionada escolhendo, para cada shard, um
/// dos valores disponíveis, até que a serialização do resultado confira com a
/// geração anunciada. `shard_options[i]` = valores distintos e válidos do
/// shard `i`, na ordem dos shards. Retorna `None` se nenhuma combinação (dentro
/// do orçamento) reproduzir a geração — shard corrompido/substituído.
fn reconstruct_versioned_index(
    shard_options: &[Vec<Vec<String>>],
    generation: &str,
) -> Option<Vec<String>> {
    let n = shard_options.len();
    if n == 0 || shard_options.iter().any(|options| options.is_empty()) {
        return None;
    }
    // Enumeração iterativa das combinações (pos[i] = opção escolhida no shard i).
    let mut pos = vec![0_usize; n];
    let mut budget = MAX_VERSIONED_SHARD_COMBINATIONS;
    loop {
        if budget == 0 {
            return None;
        }
        budget -= 1;
        // Concatenação na ordem dos shards: cada shard é uma fatia contígua do
        // índice ordenado, então a concatenação reproduz `updated`.
        let mut flat: Vec<&str> = Vec::new();
        for (i, options) in shard_options.iter().enumerate() {
            flat.extend(options[pos[i]].iter().map(String::as_str));
        }
        let json = serde_json::to_vec(&flat).ok()?;
        if crate::repo::compute_sha256_hex(&json) == generation {
            return Some(flat.into_iter().map(str::to_string).collect());
        }
        // próxima combinação
        let mut i = n;
        loop {
            if i == 0 {
                return None;
            }
            i -= 1;
            pos[i] += 1;
            if pos[i] < shard_options[i].len() {
                break;
            }
            pos[i] = 0;
        }
    }
}

/// Particiona `updated` (ordenado/deduplicado) em shards com fronteiras
/// ANCORADAS EM VALOR — prefixos hex do `pr_id` — em vez de fatias por
/// posição. Com chunks fixos, inserir um ID desloca as fronteiras e muda o
/// conteúdo de ~metade dos shards, gerando ~`n/2` registros órfãos por
/// publicação; com prefixos, um ID novo só altera o shard do seu prefixo —
/// os demais mantêm conteúdo, chave e TTL. Se a distribuição de prefixos
/// produzir mais shards que o leitor aceita (concentração hostil), recai
/// para chunks fixos, que têm contagem deterministicamente limitada.
fn partition_pr_index_shards(updated: &[String]) -> Vec<Vec<String>> {
    let mut groups: Vec<Vec<String>> = Vec::new();
    let mut i = 0;
    while i < updated.len() {
        // Menor prefixo hex (≥2 chars) cujo grupo caiba no teto de IDs.
        // IDs ordenados ⇒ quem compartilha um prefixo é contíguo, então o
        // fim do grupo sai por busca binária sobre os bytes do prefixo —
        // sem reexaminar o sufixo a cada comprimento, o que tornaria a
        // partição quadrática para prefixos longos compartilhados.
        let mut len = 2;
        loop {
            let prefix = &updated[i].as_bytes()[..len];
            let end = updated.partition_point(|id| id.as_bytes()[..len] <= *prefix);
            if end - i <= MAX_PREFIX_SHARD_IDS || len == updated[i].len() {
                groups.push(updated[i..end].to_vec());
                i = end;
                break;
            }
            len += 1;
        }
    }
    if groups.len() > MAX_PR_INDEX_SHARDS {
        return updated
            .chunks(MAX_INDEX_SHARD_IDS)
            .map(<[String]>::to_vec)
            .collect();
    }
    groups
}

/// Escreve o índice. `updated` ordenado/dedup; NADA é apagado silenciosamente.
/// Se o JSON couber em `MAX_RECORD_BYTES`, grava UM registro (`key` → array,
/// compatível); senão SHARDA em registros `key#s/<sha256 do shard>` + `key` →
/// `{"n","h"}`, acomodando qualquer união em vez de `put_record` rejeitar um
/// registro grande demais. Chaves endereçadas por conteúdo são imutáveis:
/// shards inalterados são reutilizados (mesma chave, escrita idempotente —
/// sem acumular gerações no TTL), escritas concorrentes não se sobrescrevem,
/// e uma escrita interrompida nunca afeta shards referenciados por uma raiz
/// viva. A raiz só é publicada depois que TODOS os shards foram gravados.
#[cfg(test)]
async fn write_pr_index(node: &mut P2pNode, key: &str, updated: &[String]) -> anyhow::Result<()> {
    write_pr_index_preserving(node, key, updated, &[]).await
}

async fn write_pr_index_preserving(
    node: &mut P2pNode,
    key: &str,
    updated: &[String],
    unresolved: &[Vec<u8>],
) -> anyhow::Result<()> {
    let json = serde_json::to_vec(updated)?;
    // O pacote Kademlia carrega valor + chave + envelope: um valor colado no
    // teto ainda estouraria `max_packet_size`. Reserva-se folga para o
    // overhead; acima disso o índice vai para shards.
    if json.len() + INDEX_PACKET_OVERHEAD <= MAX_RECORD_BYTES {
        if let Ok(root) = encode_pr_index_root(&json, unresolved) {
            node.put_record(key, root).await?;
            return Ok(());
        }
    }
    // O leitor descarta registros acima de MAX_INDEX_SHARD_TOTAL_BYTES no
    // agregado: publicar um índice maior criaria uma raiz que ninguém
    // consegue consumir. Mesmo teto dos dois lados, com folga para réplicas
    // divergentes concorrendo pelo orçamento de bytes. ANTES de particionar:
    // um índice que já estoura o teto não precisa pagar o custo da
    // partição para ser rejeitado.
    anyhow::ensure!(
        json.len() <= MAX_INDEX_SHARD_TOTAL_BYTES * 3 / 4,
        "índice de PRs excede a capacidade máxima de armazenamento"
    );
    let groups = partition_pr_index_shards(updated);
    let shard_count = groups.len().max(1);
    // O leitor rejeita raízes acima de MAX_PR_INDEX_SHARDS: falhar ANTES de
    // gravar evita substituir um índice legível por um que ninguém consegue
    // consumir.
    anyhow::ensure!(
        shard_count <= MAX_PR_INDEX_SHARDS,
        "índice de PRs excede a capacidade máxima de {MAX_PR_INDEX_SHARDS} shards"
    );
    let mut hashes = Vec::with_capacity(shard_count);
    let mut shard_records: Vec<(String, Vec<u8>)> = Vec::with_capacity(shard_count);
    for group in &groups {
        let bytes = serde_json::to_vec(group)?;
        let hash = crate::repo::compute_sha256_hex(&bytes);
        hashes.push(hash.clone());
        shard_records.push((content_pr_index_shard_key(key, &hash), bytes));
    }
    let shard_total = shard_records.len();
    // shards primeiro; raiz ({"n","h"}) por último, somente se TODOS os
    // shards propagaram — nunca anunciar shards que não propagaram. EM LOTE
    // com concorrência limitada e deadline compartilhado: sequencial,
    // `shards × PUT_TIMEOUT` numa rede morta (ou `shards × latência` numa
    // rede só um pouco lenta) bloquearia a publicação por muito além do
    // razoável a cada retry.
    let mut last_error = None;
    let confirmed = node
        .put_records_batch(
            shard_records.clone(),
            Instant::now() + MAX_INDEX_SHARD_PUT_DURATION,
        )
        .await;
    if confirmed.len() != shard_total {
        last_error = Some(anyhow::anyhow!(
            "publicação dos shards do índice de PRs incompleta ({}/{shard_total})",
            confirmed.len()
        ));
    }
    if last_error.is_none() {
        let root = PrIndexContentRoot {
            n: shard_count,
            h: hashes,
        };
        let root = encode_pr_index_root(&serde_json::to_vec(&root)?, unresolved)?;
        if let Err(error) = node.put_record(key, root).await {
            last_error = Some(error);
        }
    }
    if last_error.is_none() {
        // TTL: todos os registros expiram juntos, mas os shards foram
        // escritos ANTES da raiz — sem refresh eles expirariam primeiro e
        // deixariam a raiz viva apontando para o vazio (índice
        // temporariamente ilegível e publicação bloqueada). Regravar os
        // shards depois da raiz alinha os vencimentos — refresh incompleto
        // não pode ser reportado como sucesso: os shards restantes expiram
        // antes da raiz e reabrem a janela de índice ilegível/publicação
        // bloqueada. Erro aqui faz `append_pr_index` tentar de novo — a
        // reescrita é idempotente (chaves por conteúdo) e repara os TTLs.
        let refresh_deadline = Instant::now() + MAX_INDEX_SHARD_PUT_DURATION;
        let confirmed = node
            .put_records_batch(shard_records, refresh_deadline)
            .await;
        anyhow::ensure!(
            confirmed.len() == shard_total,
            "refresh de TTL dos shards do índice de PRs incompleto \
             ({}/{shard_total}); repita a publicação para reparar",
            confirmed.len()
        );
    }
    last_error.map_or_else(|| Ok(()), Err)
}

/// Tenta adicionar `pr_id` ao índice do alvo mesclando as cópias local e remotas.
///
/// Kademlia não oferece compare-and-swap: esse retry pode reparar algumas
/// corridas, mas não garante que duas escritas simultâneas não percam uma
/// entrada. Repetir `publish_pr` é seguro e tenta reparar o índice novamente.
async fn append_pr_index(node: &mut P2pNode, target: &str, pr_id: &str) -> anyhow::Result<()> {
    anyhow::ensure!(crate::repo::is_pr_id(pr_id), "pr_id inválido: {pr_id}");
    let key = pr_index_v2_key(target);
    let legacy_key = pr_index_key(target);
    let mut last_error = None;
    let mut pending_index: Option<Vec<String>> = None;
    for attempt in 0..PR_INDEX_ATTEMPTS {
        // Migra entradas legadas recuperáveis para o índice v2, inclusive
        // quando o array antigo já atingiu seu limite e não será regravado.
        // Raízes legadas incompletas permanecem na chave antiga para que a
        // listagem as recupere se seus shards voltarem.
        let legacy_ids = match read_pr_index_merged(node, &legacy_key).await {
            Ok((ids, _)) => ids,
            Err(error) => {
                eprintln!("[pr] índice legado indisponível para migração: {error}");
                Vec::new()
            }
        };
        // Mescla índices completos e preserva referências incompletas.
        let (mut updated, inconclusive_root) = match read_pr_index_for_write(node, &key).await {
            Ok(result) => result,
            Err(error) => {
                last_error = Some(error);
                pause_pr_index_retry(attempt).await;
                continue;
            }
        };
        updated.extend(legacy_ids);
        if let Some(pending) = &pending_index {
            updated.extend(pending.iter().cloned());
        }
        updated.sort_unstable();
        updated.dedup();
        // Preservar entradas existentes: nunca descartar silenciosamente uma
        // entrada nem rejeitar a adição por capacidade. O índice acomoda todos
        // os `pr_id`s válidos; `pr_id` já presente não precisa de nova vaga.
        if !updated.iter().any(|id| id == pr_id) {
            updated.push(pr_id.to_string());
            updated.sort_unstable();
        }

        if let Err(error) =
            write_pr_index_preserving(node, &key, &updated, &inconclusive_root).await
        {
            last_error = Some(error);
            pending_index = Some(updated);
            pause_pr_index_retry(attempt).await;
            continue;
        }

        // Read-back exige uma candidata REMOTA completa contendo `updated`:
        // a cópia local do escritor não prova que os pares sirvam o índice, e
        // a união de réplicas não prova que algum índice individual o
        // contenha. Falha aqui NÃO é fatal: o par que aceitou
        // `write_pr_index` pode estar lento; mantém `pending_index` e tenta
        // de novo (retryable).
        match remote_index_confirms(node, &key, &updated).await {
            Ok(true) => {
                // Atualiza o array legado quando cabe, sem substituir raízes
                // incompletas ou um índice já acima do limite histórico.
                match legacy_index_for_publication(node, &legacy_key).await {
                    Ok(Some(legacy)) if legacy.iter().any(|id| id == pr_id) => return Ok(()),
                    Ok(Some(mut legacy)) if legacy.len() < MAX_LEGACY_PR_INDEX_ENTRIES => {
                        legacy.push(pr_id.to_string());
                        legacy.sort_unstable();
                        if let Err(error) = node.put_record(&legacy_key, serde_json::to_vec(&legacy)?).await {
                            return Err(error).context("índice v2 publicado, mas índice legado não pôde ser atualizado");
                        }
                        if !remote_index_confirms(node, &legacy_key, &legacy).await? {
                            bail!("índice v2 publicado, mas atualização do índice legado não foi confirmada");
                        }
                    }
                    Ok(Some(_)) => eprintln!("[pr] índice legado está cheio; apenas clientes com suporte ao índice v2 descobrirão este PR"),
                    Ok(None) => eprintln!("[pr] índice legado não pôde ser atualizado com segurança; PR disponível no índice v2"),
                    Err(error) => eprintln!("[pr] índice legado indisponível ({error}); PR disponível no índice v2"),
                }
                return Ok(());
            }
            Ok(false) => {}
            Err(error) => {
                last_error = Some(error);
            }
        }
        pending_index = Some(updated);
        pause_pr_index_retry(attempt).await;
    }
    if let Some(error) = last_error {
        return Err(error).context(format!(
            "índice de PRs de '{target}' não foi confirmado após {PR_INDEX_ATTEMPTS} tentativas; \
             o registro do PR pode já estar na DHT, repita publish_pr para reparar a listagem"
        ));
    }
    anyhow::bail!(
        "índice de PRs de '{target}' não foi confirmado após {PR_INDEX_ATTEMPTS} tentativas; \
         o registro do PR pode já estar na DHT, repita publish_pr para reparar a listagem"
    )
}

/// Publica um PR assinado na rede: registro `pr:<alvo>#<pr_id>` na DHT
/// **e** anúncio no tópico gossipsub do alvo.
///
/// O PR é revalidado aqui (assinatura, destinatário) — nada entra na rede
/// sem passar por essa validação.
pub async fn publish_pr(
    target: &str,
    pr: &PullRequest,
    bootstrap: &[String],
    relays: &[String],
) -> anyhow::Result<()> {
    anyhow::ensure!(pr.is_valid(), "PR com assinatura inválida — não publicado");
    let target = RepoIdentity::canonical_address(target)?;
    anyhow::ensure!(
        crate::provenance::address_key(&pr.target_repo_address)?
            == crate::provenance::address_key(&target)?,
        "PR destina-se a '{}', não a '{}'",
        pr.target_repo_address,
        target
    );
    let payload = serde_json::to_vec(pr)?;
    let key = pr_record_key(&target, &pr.pr_id);

    let mut node = P2pNode::new(parse_bootstrap(bootstrap)?, parse_relays(relays)?).await?;
    node.put_record(&key, payload.clone()).await?;
    // Índice determinístico: sem ele ninguém descobre os PRs do repositório.
    append_pr_index(&mut node, &target, &pr.pr_id)
        .await
        .context("PR enviado à DHT, mas a atualização do índice falhou; repita publish_pr")?;
    // Gossipsub (fast path, best effort): dá tempo da malha se formar.
    node.gossip_subscribe(&pr_topic(&target)).await?;
    tokio::time::sleep(Duration::from_millis(750)).await;
    if let Err(e) = node.gossip_publish(&pr_topic(&target), payload).await {
        eprintln!("[pr] anúncio gossip não propagou ({e}); o registro na DHT basta");
    }
    Ok(())
}

/// Lista os PRs **válidos** de um endereço (primeira página, até
/// `MAX_PR_LIST_ENTRIES` IDs processados). Use [`list_prs_page`] para
/// recuperar páginas seguintes — nenhuma entrada armazenada fica
/// indescobrível.
#[allow(dead_code)] // API de primeira página; `list_prs_page` serve a CLI paginada.
pub async fn list_prs(
    target: &str,
    bootstrap: &[String],
    relays: &[String],
) -> anyhow::Result<Vec<PullRequest>> {
    Ok(
        list_prs_page(target, bootstrap, relays, None, MAX_PR_LIST_ENTRIES)
            .await?
            .prs,
    )
}

/// Uma página de resultados de PR + metadados de paginação.
#[derive(Debug, Clone, Default)]
pub struct PrPage {
    /// PRs válidos encontrados nesta página (uma página pode vir vazia mesmo
    /// com `has_more`, se os IDs apontarem para registros indisponíveis ou
    /// inválidos — o chamador deve seguir `next_cursor`).
    pub prs: Vec<PullRequest>,
    /// Cursor estável: último ID do índice processado nesta página. Passe como
    /// `after` para recuperar a próxima página.
    pub next_cursor: Option<String>,
    /// Há mais entradas no índice depois desta página? (outra página disponível)
    pub has_more: bool,
    /// IDs nesta página cuja busca do registro de PR falhou ou estava
    /// indisponível (timeout, excede `MAX_RECORD_BYTES`, sem registro, erro de
    /// rede). NÃO foram silenciosamente perdidos: o chamador pode repeti-los
    /// individualmente, sem seguir apenas `next_cursor`.
    pub failed_ids: Vec<String>,
    /// `true` se uma versão ou raiz do índice estiver indisponível ou
    /// incompleta: a página pode omitir PRs mesmo com `has_more == false`
    /// e `failed_ids` vazio.
    pub index_incomplete: bool,
}

fn validate_pr_replica(bytes: &[u8], target: &str, pr_id: &str) -> Option<PullRequest> {
    let pr = serde_json::from_slice::<PullRequest>(bytes).ok()?;
    (pr.is_valid()
        && crate::provenance::address_key(&pr.target_repo_address).ok()
            == crate::provenance::address_key(target).ok()
        && pr.pr_id == pr_id)
        .then_some(pr)
}

/// Variante paginada de [`list_prs`]: processa no máximo `limit` IDs do índice
/// ordenado (limitado a `MAX_PR_LIST_ENTRIES`; trabalho limitado sob índice
/// não-confiável) a partir de `after` (cursor = último ID visto). Usa cursor
/// estável em vez de `offset`: uma publicação concorrente inserida antes no
/// índice não desloca e silenciosamente pula entradas. Devolve metadados de
/// paginação ([`PrPage::has_more`]/[`PrPage::next_cursor`]); NADA é removido
/// do índice armazenado.
pub async fn list_prs_page(
    target: &str,
    bootstrap: &[String],
    relays: &[String],
    after: Option<&str>,
    limit: usize,
) -> anyhow::Result<PrPage> {
    // Limite interno de trabalho por página: um `limit` maior não pode
    // desligá-lo (teto de consultas sequenciais sob índice não-confiável).
    let limit = limit.clamp(1, MAX_PR_LIST_ENTRIES);
    let target = RepoIdentity::canonical_address(target)?;
    let mut node = P2pNode::new(parse_bootstrap(bootstrap)?, parse_relays(relays)?).await?;
    // P2: mesclar TODAS as réplicas do índice (como a publicação faz), não
    // confiar no primeiro registro; réplicas divergentes/malformadas são
    // ignoradas enquanto houver ao menos uma cópia válida. Suporta índice
    // único + shardado; não encerra paginação numa resposta obsoleta.
    let (index, incomplete_roots) = read_all_pr_indexes(&mut node, &target).await?;
    // Cursor estável: retoma após o último ID visto; inserções ordenadas
    // antes não deslocam esta página. `index` já vem ordenado/dedup.
    let after_id = after.unwrap_or("");
    let mut remaining = index.into_iter().filter(|id| id.as_str() > after_id);
    let page_ids: Vec<String> = remaining.by_ref().take(limit).collect();
    let has_more_beyond_page = remaining.next().is_some();

    let mut prs = Vec::new();
    let mut failed_ids = Vec::new();
    // P2: `next_cursor` = ÚLTIMO ID DE FATO TENTADO (não o último selecionado).
    // IDs não tentados (tempo esgotado) NÃO são pulados: `has_more` + cursor
    // na última tentativa os trazem na próxima página.
    let mut last_attempted: Option<String> = None;
    let mut attempted = 0_usize;
    // P1: limite de TEMPO TOTAL da página, não só por requisição.
    let deadline = tokio::time::Instant::now() + MAX_PAGE_FETCH_DURATION;
    for pr_id in &page_ids {
        if !crate::repo::is_pr_id(pr_id) {
            continue;
        }
        let key = pr_record_key(&target, pr_id);
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        // P1: falha ao buscar UM registro NÃO aborta a página; e tempo total
        // esgotado interrompe sem travar. P2: falhas são expostas em
        // `failed_ids`; pula e devolve metadados. `next_cursor`/`has_more`
        // seguem permitindo ir adiante; `failed_ids` permite re-tentar.
        if remaining.is_zero() {
            eprintln!("[pr] tempo total da página esgotado; pulando '{pr_id}'");
            failed_ids.push(pr_id.clone());
            continue;
        }
        // tentativa iniciada para `pr_id`.
        last_attempted = Some(pr_id.clone());
        attempted += 1;
        let result = node
            .get_record_candidates_until(&key, remaining, |bytes| {
                validate_pr_replica(bytes, &target, pr_id)
            })
            .await;
        match result {
            Ok((_, _, _, Some(pr))) => prs.push(pr),
            Ok(_) => {
                eprintln!("[pr] '{pr_id}' só tem réplicas inválidas/ausentes; marcando como falha");
                failed_ids.push(pr_id.clone());
            }
            Err(error) => {
                eprintln!("[pr] falha ao buscar '{pr_id}': {error}; pulando");
                failed_ids.push(pr_id.clone());
            }
        }
    }
    // P2: cursor na última TENTATIVA; `has_more` inclui ids não tentados na
    // página (além do que vem depois dela no índice).
    let next_cursor = last_attempted.or_else(|| after.map(ToString::to_string));
    let has_more = has_more_beyond_page || attempted < page_ids.len();
    Ok(PrPage {
        prs,
        next_cursor,
        has_more,
        failed_ids,
        index_incomplete: incomplete_roots > 0,
    })
}

/// Teto do inbox local de PRs recebidos via gossipsub (limita o crescimento
/// do arquivo sob spam de tópico).
const MAX_INBOX_PRS: usize = 128;

/// Grava um PR recebido pelo gossipsub no inbox local (dedup por `pr_id` +
/// `fork_head_hash`), sem confiar em nada: o PR é revalidado aqui mesmo.
pub fn store_pr_inbox(pr: &PullRequest) -> anyhow::Result<bool> {
    anyhow::ensure!(pr.is_valid(), "PR inválido não entra no inbox");
    let path = std::path::Path::new(".p2pgit/inbox-prs.json");
    crate::safe_path::ensure_no_symlink(path)?;

    let mut inbox: Vec<PullRequest> = match std::fs::read_to_string(path) {
        Ok(raw) => {
            serde_json::from_str(&raw).map_err(|e| anyhow!("inbox de PRs corrompido ({e})"))?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error.into()),
    };
    if inbox
        .iter()
        .any(|p| p.pr_id == pr.pr_id && p.fork_head_hash == pr.fork_head_hash)
    {
        return Ok(false);
    }
    anyhow::ensure!(
        inbox.len() < MAX_INBOX_PRS,
        "inbox de PRs cheio ({MAX_INBOX_PRS} entradas) — recusando novo PR"
    );
    inbox.push(pr.clone());
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        crate::safe_path::ensure_no_symlink(parent)?;
        crate::fsutil::restrict_directory(parent)?;
    }
    crate::fsutil::atomic_write(path, serde_json::to_string_pretty(&inbox)?.as_bytes())?;
    Ok(true)
}

/// Sequência monotônica para registros mutáveis (BEP-44 style), persistida em `.p2pgit/seq`.
pub fn next_seq() -> anyhow::Result<u64> {
    let path = std::path::Path::new(".p2pgit/seq");
    next_seq_at(path)
}

fn next_seq_at(path: &std::path::Path) -> anyhow::Result<u64> {
    use fs2::FileExt;
    use std::fs::OpenOptions;

    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(parent)?;
    let lock_path = path.with_file_name(format!(
        "{}.lock",
        path.file_name()
            .ok_or_else(|| anyhow!("sequence path has no file name: {}", path.display()))?
            .to_string_lossy()
    ));
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)?;
    lock.lock_exclusive()?;

    let current: u64 = match std::fs::read_to_string(path) {
        Ok(contents) => contents
            .trim()
            .parse()
            .with_context(|| format!("invalid sequence number in {}", path.display()))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to read sequence file {}", path.display()));
        }
    };
    let next = current
        .checked_add(1)
        .ok_or_else(|| anyhow!("sequence number overflow in {}", path.display()))?;
    crate::fsutil::atomic_write(path, next.to_string().as_bytes())?;
    Ok(next)
}

/// Publica um alias deste repositório na DHT como registro mutável assinado.
pub async fn publish_alias(
    id: &RepoIdentity,
    alias: &str,
    namespace: &str,
    bootstrap: &[String],
    relays: &[String],
) -> anyhow::Result<()> {
    let mut node = P2pNode::new(parse_bootstrap(bootstrap)?, parse_relays(relays)?).await?;
    let seq = next_seq()?;
    let envelope = AliasEnvelope::create(id, seq, alias, namespace)?;
    let key = alias_record_key(namespace, alias);
    node.put_record(&key, serde_json::to_vec(&envelope)?)
        .await?;
    println!("Alias '{key}' (seq={seq}) publicado na DHT.");
    Ok(())
}

/// Semeia um snapshot consistente do repositório na DHT.
/// Retorna o número de registros gravados e o hash do HEAD publicado.
async fn seed_local_repo_with_identity(
    node: &mut P2pNode,
    id: &RepoIdentity,
) -> anyhow::Result<(usize, String)> {
    let root = crate::worktree::open_root(std::path::Path::new("."))?;
    let (head, ancestry, record, aliases) = {
        let _reader_lock = crate::recover_for_readers(&root, std::path::Path::new("."))?;
        let head = crate::provenance::local_head(&root)?
            .ok_or_else(|| anyhow!("Sem HEAD para publicar"))?;
        anyhow::ensure!(
            head.author_pubkey == id.public_key_hex,
            "HEAD de outra identidade; faça um commit próprio antes de publicar"
        );
        let ancestry = crate::provenance::load_graph(&root, &head)?;
        let record = crate::trust::publication(
            std::path::Path::new(".p2pgit/published-head.json"),
            id,
            &head,
        )?;
        let aliases = AliasRegistry::load(std::path::Path::new(".p2pgit/aliases.json"))
            .ok()
            .map(|registry| registry.records.into_values().collect::<Vec<_>>())
            .unwrap_or_default();
        (head, ancestry, record, aliases)
    };
    let head_hash = head.compute_hash();
    let mut seeded = 0;
    // Publish authenticated objects first and mutable authority last.
    for commit in std::iter::once(&head).chain(&ancestry) {
        let hash = commit.compute_hash();
        let bytes = serde_json::to_vec(commit)?;
        validate_object_record(&hash, &bytes, GuardPolicy::AllowAllAfterWarning)?;
        node.put_record(&object_record_key(&hash), bytes.clone())
            .await?;
        seeded += 1;
        if commit.author_pubkey == id.public_key_hex {
            let key = commit_record_key(&id.onion_like_address, Some(&hash));
            validate_commit_record(&key, &bytes, GuardPolicy::AllowAllAfterWarning)?;
            node.put_record(&key, bytes).await?;
            seeded += 1;
        }
    }
    let bytes = serde_json::to_vec(&record)?;
    validate_commit_record(
        &id.onion_like_address,
        &bytes,
        GuardPolicy::AllowAllAfterWarning,
    )?;
    node.put_record(&id.onion_like_address, bytes).await?;
    seeded += 1;

    // Aliases deste repositório, como registros mutáveis assinados.
    for record in aliases {
        if !record.pubkey_hex.eq_ignore_ascii_case(&id.public_key_hex) {
            continue;
        }
        let seq = next_seq()?;
        let envelope = AliasEnvelope::create(id, seq, &record.alias, &record.namespace)?;
        let key = alias_record_key(&record.namespace, &record.alias);
        node.put_record(&key, serde_json::to_vec(&envelope)?)
            .await?;
        seeded += 1;
    }

    Ok((seeded, head_hash))
}

fn local_head_hash_for_publication() -> anyhow::Result<Option<String>> {
    let root = crate::worktree::open_root(std::path::Path::new("."))?;
    let _reader_lock = crate::recover_for_readers(&root, std::path::Path::new("."))?;
    Ok(crate::provenance::local_head(&root)?.map(|head| head.compute_hash()))
}

fn load_local_identity(path: &std::path::Path) -> anyhow::Result<Option<RepoIdentity>> {
    if !path.try_exists()? {
        return Ok(None);
    }

    let identity = crate::profile::read_signer(path)?;
    crate::naming::validate_secret_identity(&identity)?;
    Ok(Some(identity))
}

fn daemon_local_identity(path: &std::path::Path) -> Option<RepoIdentity> {
    match load_local_identity(path) {
        Ok(identity) => identity,
        Err(error) => {
            eprintln!(
                "[identity] aviso: identidade local inválida ou ilegível ({}); continuando sem identidade local: {error}",
                path.display()
            );
            None
        }
    }
}

/// Daemon: inicia o nó, semeia o repositório local e reage a eventos de rede.
pub async fn run_dht(bootstrap: Vec<String>, relays: Vec<String>) -> anyhow::Result<()> {
    run_dht_until(bootstrap, relays, std::future::pending()).await
}

#[allow(clippy::too_many_lines)] // Orquestra o ciclo de vida completo do daemon.
pub async fn run_dht_until<F>(
    bootstrap: Vec<String>,
    relays: Vec<String>,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: std::future::Future<Output = ()>,
{
    let mut node = P2pNode::new(parse_bootstrap(&bootstrap)?, parse_relays(&relays)?).await?;
    println!("PeerId: {}", node.peer_id());
    for addr in node.dialable_addrs() {
        println!("Ouvindo em: {addr}");
    }

    node.gossip_subscribe(ANNOUNCE_TOPIC).await?;

    // Recebe PRs destinados a ESTE repositório (tópico por endereço).
    let identity_path = std::path::Path::new(".p2pgit/identity.json");
    let local_identity = daemon_local_identity(identity_path);
    let own_address = local_identity
        .as_ref()
        .map(|identity| identity.onion_like_address.clone());
    if let Some(address) = &own_address {
        match node.gossip_subscribe(&pr_topic(address)).await {
            Ok(()) => println!("Aguardando PRs no tópico '{}'", pr_topic(address)),
            Err(e) => eprintln!("[pr] não foi possível subscrever: {e}"),
        }
    }

    let mut published_head = None;
    if let Some(identity) = &local_identity {
        match seed_local_repo_with_identity(&mut node, identity).await {
            Ok((n, head_hash)) if n > 0 => {
                println!("{n} registro(s) semeado(s) na DHT.");
                published_head = Some(head_hash);
            }
            Ok(_) => println!("Nada para semear (repo não inicializado ou sem commits/aliases)."),
            Err(e) => eprintln!("[seed] {e}"),
        }
    } else {
        println!("Sem identidade local válida; ignorando semeadura e anúncio do HEAD.");
    }

    // Anuncia o HEAD local (falha silenciosamente sem peers conectados).
    if let Some(id) = &local_identity {
        match local_head_hash_for_publication() {
            Ok(Some(head_hash)) => {
                let ann = HeadAnnouncement::new(id, &head_hash)?;
                match node
                    .gossip_publish(ANNOUNCE_TOPIC, serde_json::to_vec(&ann)?)
                    .await
                {
                    Ok(()) => println!("Anúncio de HEAD publicado: {}", &ann.head_hash[..12]),
                    Err(e) => eprintln!("[announce] {e}"),
                }
            }
            Ok(None) => {}
            Err(error) => eprintln!("[announce] não foi possível ler o HEAD: {error:#}"),
        }
    }

    println!("Nó DHT iniciado. Aguardando conexões...");
    let mut refresh = tokio::time::interval(Duration::from_secs(15));
    refresh.tick().await;
    tokio::pin!(shutdown);
    loop {
        let event = tokio::select! {
            () = &mut shutdown => break,
            _ = refresh.tick() => {
                if let Some(identity) = &local_identity {
                    match local_head_hash_for_publication() {
                        Ok(Some(head_hash)) if Some(head_hash.as_str()) != published_head.as_deref() => {
                            match seed_local_repo_with_identity(&mut node, identity).await {
                                Ok((_, seeded_head)) => {
                                    published_head = Some(seeded_head);
                                    println!("[DHT] novo HEAD publicado");
                                }
                                Err(error) => eprintln!("[DHT] publicação pendente: {error:#}"),
                            }
                        }
                        Ok(_) => {}
                        Err(error) => eprintln!("[DHT] não foi possível ler o HEAD: {error:#}"),
                    }
                }
                continue;
            }
            event = node.next_event() => match event {
                Some(event) => event,
                None => break,
            },
        };
        match event {
            SwarmEvent::Behaviour(BehaviourEvent::Kademlia(
                kad::Event::OutboundQueryProgressed { result, .. },
            )) => match result {
                kad::QueryResult::GetRecord(Ok(kad::GetRecordOk::FoundRecord(r))) => {
                    println!("Registro encontrado: {:?}", r.record.key);
                }
                kad::QueryResult::Bootstrap(Ok(b)) => {
                    println!("Bootstrap: peer={}, restantes={}", b.peer, b.num_remaining);
                }
                kad::QueryResult::Bootstrap(Err(e)) => {
                    eprintln!("Bootstrap erro: {e:?}");
                }
                _ => {}
            },
            SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                println!("Peer conectado: {peer_id}");
            }
            SwarmEvent::NewListenAddr { address, .. }
                if address
                    .iter()
                    .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit)) =>
            {
                println!("Reserva de relay confirmada: {address}");
            }
            SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(gossipsub::Event::Message {
                message,
                ..
            })) => {
                let data = message.data;
                // 1. PR assinado destinado a este repositório?
                if let Ok(pr) = serde_json::from_slice::<PullRequest>(&data) {
                    let targeted = own_address
                        .as_ref()
                        .is_some_and(|a| *a == pr.target_repo_address);
                    if !targeted {
                        continue; // PR para outro repositório
                    }
                    if !pr.is_valid() {
                        eprintln!("PR INVÁLIDO descartado (assinatura ou autor divergente).");
                        continue;
                    }
                    match store_pr_inbox(&pr) {
                        Ok(true) => println!(
                            "PR {} recebido de {} ({} arquivo(s)) — salvo em .p2pgit/inbox-prs.json",
                            pr.pr_id,
                            &pr.fork_author_pubkey[..12.min(pr.fork_author_pubkey.len())],
                            pr.proposed_commit.files.len()
                        ),
                        Ok(false) => println!("PR {} já estava no inbox — ignorado.", pr.pr_id),
                        Err(e) => eprintln!("[pr] falha ao salvar inbox: {e}"),
                    }
                    continue;
                }
                // 2. Anúncio de HEAD.
                match serde_json::from_slice::<HeadAnnouncement>(&data) {
                    Ok(ann) if ann.is_valid() => {
                        println!(
                            "Anúncio válido: {} -> HEAD {}",
                            ann.address,
                            &ann.head_hash[..12.min(ann.head_hash.len())]
                        );
                    }
                    Ok(_) => eprintln!(
                        "Anúncio INVÁLIDO descartado (assinatura/frescor/endereço inconsistentes)."
                    ),
                    Err(_) => {} // mensagem que não é anúncio/PR; ignorar
                }
            }
            _ => {}
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[derive(NetworkBehaviour)]
    struct TestRelayBehaviour {
        relay: libp2p::relay::Behaviour,
    }

    fn scratch_identity_path() -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("p2pgit-p2p-identity-{nonce}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("identity.json")
    }

    #[test]
    fn daemon_ignores_missing_or_invalid_local_identity() {
        let path = scratch_identity_path();
        assert!(daemon_local_identity(&path).is_none());

        std::fs::write(&path, b"{").unwrap();
        assert!(daemon_local_identity(&path).is_none());

        let mut invalid = RepoIdentity::generate(None);
        invalid.onion_like_address = "invalid.p2pgit".into();
        crate::fsutil::atomic_write(&path, &serde_json::to_vec(&invalid).unwrap()).unwrap();
        assert!(daemon_local_identity(&path).is_none());

        let identity = RepoIdentity::generate(None);
        crate::fsutil::atomic_write(&path, &serde_json::to_vec(&identity).unwrap()).unwrap();
        let loaded = daemon_local_identity(&path).unwrap();
        assert_eq!(loaded.public_key_hex, identity.public_key_hex);

        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn pr_index_parsing_rejects_corruption_and_filters_invalid_ids() {
        // JSON corrompido = envenenamento explícito (erro), nunca lista vazia
        // implícita — o que apagaria as entradas legítima na próxima escrita.
        assert!(parse_pr_index(b"not-json").is_err());
        assert!(parse_pr_index(b"{}").is_err());

        // IDs fora do formato `pr_id` (64 hex minúsculo) são descartados.
        let valid = "0123456789abcdef".repeat(4);
        let index = serde_json::to_vec(&vec![
            valid.clone(),
            "curto".to_string(),
            "g".repeat(64),
            valid.to_ascii_uppercase(),
            "0123456789abcdef".to_string(),
        ])
        .unwrap();
        let parsed = parse_pr_index(&index).unwrap();
        assert_eq!(parsed, vec![valid]);

        let duplicate = "fedcba9876543210".repeat(4);
        let parsed = parse_pr_index(
            &serde_json::to_vec(&vec![duplicate.clone(), duplicate.clone()]).unwrap(),
        )
        .unwrap();
        assert_eq!(parsed, vec![duplicate]);

        // Nenhum teto de truncamento: entradas válidas não são descartadas
        // silenciosamente por capacidade (P1); `MAX_RECORD_BYTES` limita o
        // tamanho do registro e IDs inválidos são filtrados acima.
        let big: Vec<String> = (0..300).map(|i| format!("{i:064x}")).collect();
        let parsed = parse_pr_index(&serde_json::to_vec(&big).unwrap()).unwrap();
        assert_eq!(parsed.len(), 300);
    }

    #[test]
    fn complete_index_confirmation_requires_one_complete_replica() {
        let first = "11".repeat(32);
        let second = "22".repeat(32);
        let third = "33".repeat(32);
        let expected = vec![first.clone(), second.clone(), third.clone()];
        let divergent = vec![
            serde_json::to_vec(&vec![first, second]).unwrap(),
            serde_json::to_vec(&vec![third]).unwrap(),
        ];

        assert_eq!(
            parse_pr_index_records(&divergent).unwrap(),
            expected,
            "replica union alone contains every ID"
        );
        assert!(!has_complete_pr_index_record(&divergent, &expected).unwrap());

        let complete = vec![serde_json::to_vec(&expected).unwrap()];
        assert!(has_complete_pr_index_record(&complete, &expected).unwrap());
    }

    #[test]
    fn parse_pr_index_records_skips_malformed_replicas_when_valid_copy_exists() {
        let first = "11".repeat(32);
        let second = "22".repeat(32);
        let malformed = b"not-json".to_vec();
        let also_malformed = b"{}".to_vec();

        // Uma réplica malformada + uma válida → mescla a válida (qualquer ordem).
        let records = vec![
            malformed.clone(),
            serde_json::to_vec(&vec![first.clone()]).unwrap(),
        ];
        assert_eq!(
            parse_pr_index_records(&records).unwrap(),
            vec![first.clone()]
        );
        let records = vec![
            serde_json::to_vec(&vec![first.clone()]).unwrap(),
            malformed.clone(),
        ];
        assert_eq!(
            parse_pr_index_records(&records).unwrap(),
            vec![first.clone()]
        );

        // União entre réplicas válidas com lixo misturado → só o válido conta.
        let records = vec![
            serde_json::to_vec(&vec![first.clone()]).unwrap(),
            malformed.clone(),
            serde_json::to_vec(&vec![second.clone()]).unwrap(),
            also_malformed.clone(),
        ];
        assert_eq!(
            parse_pr_index_records(&records).unwrap(),
            vec![first.clone(), second.clone()]
        );

        // Nenhuma cópia utilizável → erro retido (nunca lista vazia implícita).
        assert!(parse_pr_index_records(&[malformed.clone()]).is_err());
        assert!(parse_pr_index_records(&[malformed, also_malformed]).is_err());

        // Nenhuma réplica → vazio, não erro.
        assert_eq!(parse_pr_index_records(&[]).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn read_back_confirmation_skips_malformed_replicas_when_valid_copy_exists() {
        let first = "11".repeat(32);
        let second = "22".repeat(32);
        let expected = vec![first.clone(), second.clone()];
        let malformed = b"not-json".to_vec();

        // Réplica completa saudável confirma mesmo com irmã corrompida (qualquer ordem).
        let complete = serde_json::to_vec(&expected).unwrap();
        assert!(
            has_complete_pr_index_record(&[malformed.clone(), complete.clone()], &expected)
                .unwrap()
        );
        assert!(has_complete_pr_index_record(&[complete, malformed.clone()], &expected).unwrap());

        // Malformada + válida-incompleta → não completa, sem erro.
        let incomplete = serde_json::to_vec(&vec![first.clone()]).unwrap();
        assert!(
            !has_complete_pr_index_record(&[malformed.clone(), incomplete], &expected).unwrap()
        );

        // Nenhuma cópia utilizável → erro retido.
        assert!(has_complete_pr_index_record(&[malformed.clone()], &expected).is_err());
        assert!(has_complete_pr_index_record(&[malformed, b"{}".to_vec()], &expected).is_err());

        // Nenhuma réplica → falso, não erro.
        assert!(!has_complete_pr_index_record(&[], &expected).unwrap());
    }

    #[test]
    fn read_back_confirmation_is_linear_set_membership_not_quadratic() {
        // Índice grande (ordenado/dedup): confirmação por conjunto, não
        // varredura O(E×I) por ID esperado.
        let mut index: Vec<String> = (0..100_000).map(|i| format!("{i:064x}")).collect();
        index.sort_unstable();
        let record = serde_json::to_vec(&index).unwrap();

        // Espera subconjunto disperso → verdadeiro sem varredura quadrática.
        let expected: Vec<String> = (0..100_000)
            .step_by(1000)
            .map(|i| format!("{i:064x}"))
            .collect();
        assert!(has_complete_pr_index_record(&[record.clone()], &expected).unwrap());

        // Um esperado ausente → falso.
        let mut missing = expected.clone();
        missing.push("f".repeat(64));
        assert!(!has_complete_pr_index_record(&[record], &missing).unwrap());
    }

    #[test]
    fn concurrent_sequence_allocations_are_unique_and_persist_maximum() {
        let path = scratch_identity_path().with_file_name("seq");
        let workers = 12;
        let allocations_per_worker = 20;
        #[allow(clippy::needless_collect)] // Coleta força o spawn paralelo antes dos joins.
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || {
                    (0..allocations_per_worker)
                        .map(|_| next_seq_at(&path).unwrap())
                        .collect::<Vec<_>>()
                })
            })
            .collect();

        let mut sequences: Vec<_> = handles
            .into_iter()
            .flat_map(|handle| handle.join().unwrap())
            .collect();
        sequences.sort_unstable();
        let expected_count = workers * allocations_per_worker;
        assert_eq!(
            sequences,
            (1..=u64::try_from(expected_count).unwrap()).collect::<Vec<_>>()
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            expected_count.to_string()
        );

        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn sequence_overflow_is_reported_without_reusing_a_number() {
        let path = scratch_identity_path().with_file_name("seq");
        std::fs::write(&path, u64::MAX.to_string()).unwrap();

        assert!(next_seq_at(&path).is_err());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            u64::MAX.to_string()
        );

        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn expired_listen_addr_removes_only_one_matching_address() {
        let direct: Multiaddr = "/ip4/127.0.0.1/tcp/4001".parse().unwrap();
        let relay_a: Multiaddr = "/ip4/127.0.0.1/tcp/4002/p2p-circuit".parse().unwrap();
        let relay_b: Multiaddr = "/ip4/127.0.0.1/tcp/4003/p2p-circuit".parse().unwrap();
        let mut addrs = vec![
            direct.clone(),
            relay_a.clone(),
            relay_a.clone(),
            relay_b.clone(),
        ];

        remove_expired_listen_addr(&mut addrs, &relay_a);

        assert_eq!(addrs, vec![direct, relay_a, relay_b]);
    }

    #[test]
    fn relay_multiaddrs_accept_valid_tcp_endpoints() {
        let relay_peer = PeerId::random();
        let valid = [
            format!("/ip4/127.0.0.1/tcp/4001/p2p/{relay_peer}"),
            format!("/ip6/::1/tcp/4001/p2p/{relay_peer}"),
            format!("/ip4/8.8.8.8/tcp/4001/p2p/{relay_peer}"),
            format!("/ip6/2001:4860:4860::8888/tcp/4001/p2p/{relay_peer}"),
        ];

        let parsed = parse_relays(&valid).unwrap();
        assert_eq!(parsed.len(), valid.len());
        assert!(parsed
            .iter()
            .all(|addr| extract_peer_id(addr) == Some(relay_peer)));
    }

    #[test]
    fn relay_multiaddrs_reject_unsafe_ips_and_malformed_endpoints() {
        let relay_peer = PeerId::random();
        let invalid = [
            "/ip4/0.0.0.0/tcp/4001/p2p/{peer}",
            "/ip4/224.0.0.1/tcp/4001/p2p/{peer}",
            "/ip4/255.255.255.255/tcp/4001/p2p/{peer}",
            "/ip6/::/tcp/4001/p2p/{peer}",
            "/ip6/ff02::1/tcp/4001/p2p/{peer}",
            "/ip4/127.0.0.1/tcp/0/p2p/{peer}",
            "/ip4/127.0.0.1/udp/4001/p2p/{peer}",
            "/ip4/127.0.0.1/tcp/4001",
            "/ip4/127.0.0.1/tcp/4001/p2p/not-a-peer-id",
            "/ip4/127.0.0.1/tcp/4001/p2p/{peer}/p2p-circuit",
        ];

        for invalid in invalid {
            let input = invalid.replace("{peer}", &relay_peer.to_string());
            assert!(
                parse_relays(std::slice::from_ref(&input)).is_err(),
                "accepted invalid relay multiaddr: {input}"
            );
        }
    }

    #[tokio::test]
    async fn relay_aware_behaviour_initializes_without_configured_relays() {
        let node = P2pNode::new(Vec::new(), Vec::new()).await.unwrap();
        assert_ne!(node.listen_addrs(), [] as [libp2p::Multiaddr; 0]);
    }

    #[tokio::test]
    async fn relay_circuit_connects_clients_on_loopback() {
        let mut relay_server = libp2p::SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .unwrap()
            .with_behaviour(|key| TestRelayBehaviour {
                relay: libp2p::relay::Behaviour::new(
                    PeerId::from(key.public()),
                    libp2p::relay::Config::default(),
                ),
            })
            .unwrap()
            .build();
        relay_server
            .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        let relay_listen_addr = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(SwarmEvent::NewListenAddr { address, .. }) = relay_server.next().await {
                    break address;
                }
            }
        })
        .await
        .expect("relay server should listen");
        let relay_peer = *relay_server.local_peer_id();
        relay_server.add_external_address(relay_listen_addr.clone());
        let relay_addr = relay_listen_addr.with(libp2p::multiaddr::Protocol::P2p(relay_peer));
        tokio::spawn(async move { while relay_server.next().await.is_some() {} });

        let relay_config = vec![relay_addr.to_string()];
        let client_a = P2pNode::new(Vec::new(), parse_relays(&relay_config).unwrap())
            .await
            .unwrap();
        let mut client_b = P2pNode::new(Vec::new(), parse_relays(&relay_config).unwrap())
            .await
            .unwrap();

        let relay_client_addrs = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let addrs = client_a.dialable_addrs();
                if addrs.iter().any(|addr| {
                    addr.iter()
                        .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit))
                }) {
                    break addrs;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("relay reservation should be confirmed");
        let direct_position = relay_client_addrs
            .iter()
            .position(|addr| {
                !addr
                    .iter()
                    .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit))
            })
            .unwrap();
        let relay_position = relay_client_addrs
            .iter()
            .position(|addr| {
                addr.iter()
                    .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit))
            })
            .unwrap();
        assert!(direct_position < relay_position);
        let relay_client_addr = relay_client_addrs[relay_position].clone();

        assert_eq!(
            client_b.connect_bootstrap(relay_client_addr).await.unwrap(),
            client_a.peer_id()
        );
    }

    #[test]
    fn missing_sequence_file_is_initialized_from_zero() {
        let path = scratch_identity_path().with_file_name("seq");
        assert!(!path.exists());

        assert_eq!(next_seq_at(&path).unwrap(), 1);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "1");

        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn invalid_persisted_sequence_is_reported_without_overwriting_file() {
        let path = scratch_identity_path().with_file_name("seq");
        for value in ["not-a-number", "18446744073709551616"] {
            std::fs::write(&path, value).unwrap();

            let error = next_seq_at(&path).unwrap_err();
            assert!(
                error.to_string().contains("invalid sequence number"),
                "unexpected error for {value:?}: {error}"
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), value);
        }

        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// Dois nós em loopback: B publica um registro, A o encontra
    /// (via replicação ou query na rede).
    #[tokio::test]
    async fn two_nodes_put_and_get_record() {
        let mut a = P2pNode::new(vec![], vec![]).await.unwrap();
        let addr_a = a.dialable_addrs()[0].clone();

        let mut b = P2pNode::new(vec![addr_a], vec![]).await.unwrap();
        b.put_record("chave-teste", b"valor-p2pgit".to_vec())
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(30);
        let mut found = None;
        while Instant::now() < deadline {
            if let Ok(Some(v)) = a.get_record("chave-teste").await {
                found = Some(v);
                break;
            }
        }
        assert_eq!(found.as_deref(), Some(b"valor-p2pgit".as_ref()));
    }

    fn signed_test_pr() -> (RepoIdentity, PullRequest) {
        let owner = RepoIdentity::generate(None);
        let pr = signed_test_pr_for_owner(&owner);
        (owner, pr)
    }

    fn signed_test_pr_for_owner(owner: &RepoIdentity) -> PullRequest {
        let fork = RepoIdentity::generate(None);
        let base = crate::provenance::tests::signed(
            owner,
            None,
            crate::provenance::RepositoryOrigin::create(owner, None).unwrap(),
        );
        let origin = crate::provenance::RepositoryOrigin::create(
            &fork,
            Some(crate::provenance::ForkSource {
                address: owner.onion_like_address.clone(),
                commit_hash: base.compute_hash(),
            }),
        )
        .unwrap();
        let proposed = crate::provenance::tests::signed(&fork, Some(base.compute_hash()), origin);
        let pr = PullRequest::create(
            &fork,
            &owner.onion_like_address,
            proposed.clone(),
            proposed.compute_hash(),
            Some(base.compute_hash()),
            vec![base],
        )
        .unwrap();
        pr
    }

    #[test]
    fn completed_lookup_requires_all_peers_to_respond() {
        assert!(record_lookup_complete(2, 0, 0, false));
        assert!(!record_lookup_complete(2, 1, 0, false));
        assert!(!record_lookup_complete(2, 0, 1, false));
        assert!(!record_lookup_complete(0, 0, 0, false));
        assert!(!record_lookup_complete(2, 0, 0, true));
    }

    #[tokio::test]
    async fn failed_peer_keeps_successful_index_lookup_incomplete() {
        let mut healthy = P2pNode::new(vec![], vec![]).await.unwrap();
        let failing = P2pNode::new(vec![], vec![]).await.unwrap();
        let failing_id = failing.peer_id();
        let key = pr_index_v2_key("target");
        let value = serde_json::to_vec(&vec!["11".repeat(32)]).unwrap();
        assert!(healthy.put_record(&key, value.clone()).await.is_err());
        let bootstrap = vec![
            healthy.dialable_addrs()[0].to_string(),
            failing.dialable_addrs()[0].to_string(),
        ];
        let mut reader = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();
        drop(failing);
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(event) = reader.next_event().await {
                if matches!(event, SwarmEvent::ConnectionClosed { peer_id, .. } if peer_id == failing_id) { return; }
            }
            panic!("reader stopped before disconnected peer was observed");
        }).await.expect("failed peer should disconnect");

        let (remote, local, complete) = reader.get_record_candidates(&key).await.unwrap();
        assert!(remote.iter().chain(&local).any(|record| record == &value));
        assert!(
            !complete,
            "a peer that failed the query may return before the write"
        );
    }

    #[tokio::test]
    async fn incomplete_replica_lookup_cannot_overwrite_an_index() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let peer_id = PeerId::random();
        let store = kad::store::MemoryStore::new(peer_id);
        let mut kad = kad::Behaviour::new(peer_id, store);
        let query_id = kad.get_record(kad::RecordKey::new(&"test"));
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let mut node = P2pNode {
            peer_id,
            listen_addrs: Arc::new(Mutex::new(Vec::new())),
            cmds: cmd_tx,
            events: event_rx,
        };
        let put_seen = Arc::new(AtomicBool::new(false));
        let put_seen_task = put_seen.clone();
        let old_pr = "11".repeat(32);
        let response = serde_json::to_vec(&vec![old_pr.clone()]).unwrap();
        let task = tokio::spawn(async move {
            while let Some(command) = cmd_rx.recv().await {
                match command {
                    NodeCommand::StartGetRecord(key, reply) => {
                        reply.send(query_id).unwrap();
                        let record = kad::PeerRecord {
                            peer: Some(PeerId::random()),
                            record: kad::Record::new(
                                kad::RecordKey::new(&key.as_bytes()),
                                response.clone(),
                            ),
                        };
                        for result in [
                            kad::GetRecordOk::FoundRecord(record),
                            kad::GetRecordOk::FinishedWithNoAdditionalRecord {
                                cache_candidates: Default::default(),
                            },
                        ] {
                            event_tx
                                .send(SwarmEvent::Behaviour(BehaviourEvent::Kademlia(
                                    kad::Event::OutboundQueryProgressed {
                                        id: query_id,
                                        result: kad::QueryResult::GetRecord(Ok(result)),
                                        // No successful responses prove a complete view.
                                        stats: kad::QueryStats::empty(),
                                        step: kad::ProgressStep {
                                            count: std::num::NonZeroUsize::new(1).unwrap(),
                                            last: false,
                                        },
                                    },
                                )))
                                .unwrap();
                        }
                    }
                    NodeCommand::StartPutRecord(_, _, reply) => {
                        put_seen_task.store(true, Ordering::SeqCst);
                        let _ = reply.send(Err("unexpected index write".into()));
                    }
                    _ => panic!("unexpected command"),
                }
            }
        });
        let key = pr_index_key("target");
        let (listed, incomplete) = read_pr_index_merged(&mut node, &key).await.unwrap();
        assert_eq!(listed, vec![old_pr]);
        assert_eq!(incomplete, 1);
        assert!(read_pr_index_for_write(&mut node, &key).await.is_err());
        assert!(legacy_index_for_publication(&mut node, &key)
            .await
            .unwrap()
            .is_none());
        assert!(append_pr_index(&mut node, "target", &"22".repeat(32))
            .await
            .is_err());
        assert!(!put_seen.load(Ordering::SeqCst));
        drop(node);
        task.await.unwrap();
    }

    #[test]
    fn shard_key_budget_caps_expansion_and_preserves_unexamined_roots() {
        let mut roots: Vec<Vec<u8>> = (0..100)
            .map(|i| {
                serde_json::to_vec(&PrIndexShardRoot {
                    shards: MAX_PR_INDEX_SHARDS,
                    gen: format!("{i:064x}"),
                    slot: None,
                })
                .unwrap()
            })
            .collect();
        let single = serde_json::to_vec(&vec!["11".repeat(32)]).unwrap();
        roots.push(single.clone());
        let (specs, keys, skipped, recognized) =
            plan_pr_index_candidates("index", &roots, MAX_INDEX_TOTAL_SHARD_KEYS).unwrap();
        assert!(recognized);
        assert_eq!(keys.len(), MAX_INDEX_TOTAL_SHARD_KEYS);
        assert_eq!(
            skipped.len(),
            100 - MAX_INDEX_TOTAL_SHARD_KEYS / MAX_PR_INDEX_SHARDS
        );
        assert!(specs.iter().any(|(root, _)| root == &single));
        assert!(skipped.iter().all(|root| roots.contains(root)));
        // References that could not be fetched still survive the next write.
        let bundled = encode_pr_index_root(&single, &skipped).unwrap();
        let decoded: PrIndexRootBundle = serde_json::from_slice(&bundled).unwrap();
        assert_eq!(decoded.roots.len(), skipped.len() + 1);
    }

    #[test]
    fn root_bundle_deserialization_rejects_excess_roots() {
        let roots = vec![serde_json::json!(1); MAX_INDEX_ROOT_CANDIDATES + 1];
        let value = serde_json::to_vec(&PrIndexRootBundle { roots }).unwrap();
        assert!(serde_json::from_slice::<PrIndexRootBundle>(&value).is_err());
    }

    #[test]
    fn aggregate_root_budget_prioritizes_other_replicas_current_roots() {
        let roots = (0..MAX_INDEX_ROOT_CANDIDATES)
            .map(|i| serde_json::json!([format!("{i:064x}")]))
            .collect();
        let bundle = serde_json::to_vec(&PrIndexRootBundle { roots }).unwrap();
        let healthy = serde_json::to_vec(&vec!["ff".repeat(32)]).unwrap();
        // Even when the bundle is first, historical roots cannot crowd out
        // the current root from another replica.
        let (expanded, rejected, omitted_valid_root) =
            expand_pr_index_roots(&[bundle, healthy.clone()]).unwrap();
        assert_eq!(expanded.len(), MAX_INDEX_ROOT_CANDIDATES);
        assert_eq!(rejected, 1);
        assert!(omitted_valid_root);
        assert!(expanded.contains(&healthy));
    }

    #[test]
    fn duplicate_roots_do_not_exhaust_the_aggregate_budget() {
        let root = serde_json::json!(["11".repeat(32)]);
        let bundle = serde_json::to_vec(&PrIndexRootBundle {
            roots: vec![root; MAX_INDEX_ROOT_CANDIDATES],
        })
        .unwrap();
        let healthy = serde_json::to_vec(&vec!["22".repeat(32)]).unwrap();
        let (expanded, rejected, omitted_valid_root) =
            expand_pr_index_roots(&[bundle, healthy.clone()]).unwrap();
        assert_eq!(expanded.len(), 2);
        assert!(expanded.contains(&healthy));
        assert_eq!(rejected, 0);
        assert!(!omitted_valid_root);
    }

    #[tokio::test]
    async fn aggregate_root_overflow_prevents_overwriting_valid_shard_reference() {
        let mut first = P2pNode::new(vec![], vec![]).await.unwrap();
        let mut second = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_v2_key("target");
        let omitted_pr = "aa".repeat(32);
        let shard = serde_json::to_vec(&vec![omitted_pr.clone()]).unwrap();
        let hash = crate::repo::compute_sha256_hex(&shard);
        let shard_key = content_pr_index_shard_key(&key, &hash);
        assert!(first.put_record(&shard_key, shard).await.is_err());
        let mut roots: Vec<_> = (0..MAX_INDEX_ROOT_CANDIDATES - 1)
            .map(|i| serde_json::json!([format!("{i:064x}")]))
            .collect();
        // This valid root is last and exceeds the aggregate budget once the
        // other replica's current root is given priority.
        roots.push(serde_json::json!({"n": 1, "h": [hash]}));
        let bundle = serde_json::to_vec(&PrIndexRootBundle { roots }).unwrap();
        let healthy_id = "ff".repeat(32);
        let healthy = serde_json::to_vec(&vec![healthy_id.clone()]).unwrap();
        assert!(first.put_record(&key, bundle.clone()).await.is_err());
        assert!(second.put_record(&key, healthy.clone()).await.is_err());
        let bootstrap = vec![
            first.dialable_addrs()[0].to_string(),
            second.dialable_addrs()[0].to_string(),
        ];
        let mut publisher = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();

        let (listed, incomplete) = read_pr_index_merged(&mut publisher, &key).await.unwrap();
        assert_eq!(listed.len(), MAX_INDEX_ROOT_CANDIDATES);
        assert!(listed.contains(&healthy_id));
        assert!(!listed.contains(&omitted_pr));
        assert!(incomplete > 0);
        let error = read_pr_index_for_write(&mut publisher, &key)
            .await
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("orçamento agregado de raízes válidas"));
        assert!(append_pr_index(&mut publisher, "target", &"bb".repeat(32))
            .await
            .is_err());

        let (_, first_local, _) = first.get_record_candidates(&key).await.unwrap();
        let (_, second_local, _) = second.get_record_candidates(&key).await.unwrap();
        assert!(first_local.contains(&bundle));
        assert!(second_local.contains(&healthy));
        assert!(first.get_record(&shard_key).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn oversized_bundle_does_not_block_healthy_index_or_publication() {
        let mut malicious = P2pNode::new(vec![], vec![]).await.unwrap();
        let mut healthy = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_v2_key("target");
        let existing = "11".repeat(32);
        let new_pr = "22".repeat(32);
        let oversized = serde_json::to_vec(&PrIndexRootBundle {
            roots: vec![serde_json::json!([]); MAX_INDEX_ROOT_CANDIDATES + 1],
        })
        .unwrap();
        assert!(malicious.put_record(&key, oversized).await.is_err());
        assert!(healthy
            .put_record(&key, serde_json::to_vec(&vec![existing.clone()]).unwrap())
            .await
            .is_err());
        let bootstrap = vec![
            malicious.dialable_addrs()[0].to_string(),
            healthy.dialable_addrs()[0].to_string(),
        ];
        let mut publisher = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();

        let (listed, incomplete) = read_pr_index_merged(&mut publisher, &key).await.unwrap();
        assert_eq!(listed, vec![existing.clone()]);
        assert!(incomplete > 0);
        append_pr_index(&mut publisher, "target", &new_pr)
            .await
            .unwrap();
        let (listed, _) = read_all_pr_indexes(&mut publisher, "target").await.unwrap();
        assert_eq!(listed, vec![existing, new_pr]);
    }

    #[tokio::test]
    async fn oversized_bundle_alone_is_not_treated_as_empty_index() {
        let mut malicious = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_v2_key("target");
        let oversized = serde_json::to_vec(&PrIndexRootBundle {
            roots: vec![serde_json::json!([]); MAX_INDEX_ROOT_CANDIDATES + 1],
        })
        .unwrap();
        assert!(malicious.put_record(&key, oversized.clone()).await.is_err());
        let bootstrap = vec![malicious.dialable_addrs()[0].to_string()];
        let mut publisher = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();
        assert!(read_pr_index_for_write(&mut publisher, &key).await.is_err());
        assert!(append_pr_index(&mut publisher, "target", &"22".repeat(32))
            .await
            .is_err());
        let (_remote, local, _) = malicious.get_record_candidates(&key).await.unwrap();
        assert!(local.contains(&oversized));
    }

    #[tokio::test]
    async fn valid_pr_replica_returns_before_slow_query_completes() {
        let (owner, pr) = signed_test_pr();
        let other_pr = signed_test_pr_for_owner(&owner);
        let target = owner.onion_like_address.clone();
        let pr_id = pr.pr_id.clone();
        let key = pr_record_key(&target, &pr_id);
        let peer_id = PeerId::random();
        let store = kad::store::MemoryStore::new(peer_id);
        let mut kad = kad::Behaviour::new(peer_id, store);
        let query_id = kad.get_record(kad::RecordKey::new(&key.as_bytes()));
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let mut node = P2pNode {
            peer_id,
            listen_addrs: Arc::new(Mutex::new(Vec::new())),
            cmds: cmd_tx,
            events: event_rx,
        };
        let bytes = vec![
            b"not json".to_vec(),
            serde_json::to_vec(&other_pr).unwrap(),
            serde_json::to_vec(&pr).unwrap(),
        ];
        let response_key = key.clone();
        let task = tokio::spawn(async move {
            let Some(NodeCommand::StartGetRecord(_, reply)) = cmd_rx.recv().await else {
                panic!("missing lookup")
            };
            reply.send(query_id).unwrap();
            for value in bytes {
                let record = kad::PeerRecord {
                    peer: Some(PeerId::random()),
                    record: kad::Record::new(kad::RecordKey::new(&response_key.as_bytes()), value),
                };
                event_tx
                    .send(SwarmEvent::Behaviour(BehaviourEvent::Kademlia(
                        kad::Event::OutboundQueryProgressed {
                            id: query_id,
                            result: kad::QueryResult::GetRecord(Ok(kad::GetRecordOk::FoundRecord(
                                record,
                            ))),
                            stats: kad::QueryStats::empty(),
                            step: kad::ProgressStep {
                                count: std::num::NonZeroUsize::new(1).unwrap(),
                                last: false,
                            },
                        },
                    )))
                    .unwrap();
            }
            // The query would remain pending until the caller cancels it.
            assert!(
                matches!(cmd_rx.recv().await, Some(NodeCommand::FinishGetRecord(id)) if id == query_id)
            );
        });
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            node.get_record_candidates_until(&key, Duration::from_secs(30), |bytes| {
                validate_pr_replica(bytes, &target, &pr_id)
            }),
        )
        .await
        .expect("valid PR should not wait for the slow peer")
        .unwrap();
        assert_eq!(result.3.unwrap().pr_id, pr_id);
        assert!(!result.2);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn list_prs_bounds_work_on_poisoned_index() {
        // P1: um par hostil pode servir um índice sintaticamente válido com
        // centenas de milhares de IDs (dentro de MAX_RECORD_BYTES); list_prs
        // faz uma consulta DHT por ID. Trabalho por chamada é LIMITADO
        // (MAX_PR_LIST_ENTRIES) sem apagar nada do índice armazenado.
        let owner = RepoIdentity::generate(None);
        let mut replica = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key(&owner.onion_like_address);
        // índice envenenado: muitos IDs válidos-formato, sem PRs reais.
        let poisoned: Vec<String> = (0..(MAX_PR_LIST_ENTRIES * 20))
            .map(|i| format!("{i:064x}"))
            .collect();
        assert!(replica
            .put_record(&key, serde_json::to_vec(&poisoned).unwrap())
            .await
            .is_err());

        let bootstrap = vec![replica.dialable_addrs()[0].to_string()];
        let prs = list_prs(&owner.onion_like_address, &bootstrap, &[])
            .await
            .unwrap();
        // IDs sem registro de PR válido são ignorados; nada é listado.
        assert!(prs.is_empty());

        // O índice ARMAZENADO continua intacto (nada removido por processar).
        let stored = parse_pr_index(&replica.get_record(&key).await.unwrap().unwrap()).unwrap();
        assert_eq!(stored.len(), MAX_PR_LIST_ENTRIES * 20);
    }

    #[tokio::test]
    async fn list_prs_page_retrieves_entries_beyond_first_page() {
        // P1: índice com MAIS que uma página de PRs válidos; todo ID aceito
        // deve ser descobrível — `list_prs` (1ª página) + `list_prs_page`
        // (páginas seguintes). Nada armazenado é descartado por capacidade.
        let owner = RepoIdentity::generate(None);
        let mut replica = P2pNode::new(vec![], vec![]).await.unwrap();
        let target = owner.onion_like_address.clone();
        let key = pr_index_key(&target);

        let total = MAX_PR_LIST_ENTRIES + 1; // > 1 página
        let mut ids = Vec::with_capacity(total);
        for _ in 0..total {
            let pr = signed_test_pr_for_owner(&owner);
            ids.push(pr.pr_id.clone());
            assert!(replica
                .put_record(
                    &pr_record_key(&target, &pr.pr_id),
                    serde_json::to_vec(&pr).unwrap(),
                )
                .await
                .is_err());
        }
        ids.sort_unstable();
        ids.dedup();
        let total = ids.len();
        assert!(total > MAX_PR_LIST_ENTRIES);
        assert!(replica
            .put_record(&key, serde_json::to_vec(&ids).unwrap())
            .await
            .is_err());

        let bootstrap = vec![replica.dialable_addrs()[0].to_string()];

        // 1ª página (== list_prs) limita trabalho; não apaga nada.
        let page0 = list_prs(&target, &bootstrap, &[]).await.unwrap();
        // Páginas seguintes recuperam o restante via cursor `after`.
        let after = ids[MAX_PR_LIST_ENTRIES - 1].clone();
        let page1 = list_prs_page(&target, &bootstrap, &[], Some(&after), MAX_PR_LIST_ENTRIES)
            .await
            .unwrap();

        let mut discovered: Vec<String> = page0
            .into_iter()
            .chain(page1.prs)
            .map(|pr| pr.pr_id)
            .collect();
        discovered.sort_unstable();
        discovered.dedup();
        // Toda entrada aceita é descobrível entre as páginas.
        assert_eq!(discovered, ids);

        // Índice armazenado intacto.
        let stored = parse_pr_index(&replica.get_record(&key).await.unwrap().unwrap()).unwrap();
        assert_eq!(stored, ids);
    }

    #[tokio::test]
    async fn list_prs_page_reports_metadata_and_clamped_limit() {
        // Índice envenenado (muitos IDs válidos-formato, sem PRs reais).
        let owner = RepoIdentity::generate(None);
        let mut replica = P2pNode::new(vec![], vec![]).await.unwrap();
        let target = owner.onion_like_address.clone();
        let key = pr_index_key(&target);

        let mut ids: Vec<String> = (0..(MAX_PR_LIST_ENTRIES + 100))
            .map(|i| format!("{i:064x}"))
            .collect();
        ids.sort_unstable();
        assert!(replica
            .put_record(&key, serde_json::to_vec(&ids).unwrap())
            .await
            .is_err());
        let bootstrap = vec![replica.dialable_addrs()[0].to_string()];

        // P2#3: `limit` acima do teto interno NÃO desliga o limite de trabalho.
        let page0 = list_prs_page(&target, &bootstrap, &[], None, usize::MAX)
            .await
            .unwrap();
        // P2#1: página pode vir VAZIA (ids sem registro válido) mas sinaliza
        // que há outra página + cursor, e só MAX ids foram processados.
        assert!(page0.prs.is_empty());
        assert!(page0.has_more);
        assert_eq!(
            page0.next_cursor.as_deref(),
            Some(ids[MAX_PR_LIST_ENTRIES - 1].as_str())
        );
    }

    #[tokio::test]
    async fn list_prs_page_exposes_failed_ids_for_retry() {
        // P2#1: id na página cuja busca de registro falha/indisponível NÃO
        // some silenciosamente; `failed_ids` permite re-tentar, e
        // `next_cursor`/`has_more` continuam devolvidos.
        let owner = RepoIdentity::generate(None);
        let mut replica = P2pNode::new(vec![], vec![]).await.unwrap();
        let target = owner.onion_like_address.clone();
        let key = pr_index_key(&target);

        let pr = signed_test_pr_for_owner(&owner);
        let valid_id = pr.pr_id.clone();
        assert!(replica
            .put_record(
                &pr_record_key(&target, &valid_id),
                serde_json::to_vec(&pr).unwrap(),
            )
            .await
            .is_err());

        // `missing_id` no índice mas SEM registro de PR correspondente.
        let missing_id = "f".repeat(64);
        let mut ids = vec![valid_id.clone(), missing_id.clone()];
        ids.sort_unstable();
        assert!(replica
            .put_record(&key, serde_json::to_vec(&ids).unwrap())
            .await
            .is_err());

        let bootstrap = vec![replica.dialable_addrs()[0].to_string()];
        let page = list_prs_page(&target, &bootstrap, &[], None, 256)
            .await
            .unwrap();

        // PR válido entregue; ausente exposto para retry; metadados presentes.
        assert!(page.prs.iter().any(|p| p.pr_id == valid_id));
        assert_eq!(page.failed_ids, vec![missing_id]);
        assert_eq!(page.next_cursor.as_deref(), Some(ids[1].as_str()));
        assert!(!page.has_more);
    }

    #[tokio::test]
    async fn list_prs_page_merges_divergent_index_replicas() {
        // P2#1: réplicas divergentes do índice; não encerrar paginação na
        // primeira resposta obsoleta. Mescla os candidatos disponíveis.
        let owner = RepoIdentity::generate(None);
        let mut replica_full = P2pNode::new(vec![], vec![]).await.unwrap();
        let mut replica_stale = P2pNode::new(vec![], vec![]).await.unwrap();
        let target = owner.onion_like_address.clone();
        let key = pr_index_key(&target);

        let hex = |n: u8| format!("{}{n:02x}", "0".repeat(62));
        let full = vec![hex(0x00), hex(0x04), hex(0x08), hex(0x0c)];
        let stale = vec![hex(0x00)]; // obsoleta: só o primeiro

        assert!(replica_full
            .put_record(&key, serde_json::to_vec(&full).unwrap())
            .await
            .is_err());
        assert!(replica_stale
            .put_record(&key, serde_json::to_vec(&stale).unwrap())
            .await
            .is_err());

        let bootstrap = vec![
            replica_full.dialable_addrs()[0].to_string(),
            replica_stale.dialable_addrs()[0].to_string(),
        ];

        // Mescla réplicas: `has_more` reflete o índice completo, não a 1ª resposta.
        let page0 = list_prs_page(&target, &bootstrap, &[], None, 2)
            .await
            .unwrap();
        assert!(page0.has_more);
        assert_eq!(page0.next_cursor.as_deref(), Some(full[1].as_str()));

        let page1 = list_prs_page(&target, &bootstrap, &[], page0.next_cursor.as_deref(), 256)
            .await
            .unwrap();
        // Nada silenciosamente omitido por uma réplica obsoleta.
        assert!(!page1.has_more);
        assert_eq!(page1.next_cursor.as_deref(), Some(full[3].as_str()));
    }

    #[tokio::test]
    async fn list_prs_page_uses_stable_cursor_not_offset() {
        // P2#2: cursor estável. Uma publicação inserida ordenada ANTES do
        // cursor não desloca nem pula a próxima página (ao contrário de offset).
        let owner = RepoIdentity::generate(None);
        let mut replica = P2pNode::new(vec![], vec![]).await.unwrap();
        let target = owner.onion_like_address.clone();
        let key = pr_index_key(&target);

        // ids com lacunas para permitir inserção sem colisão.
        let hex = |n: u8| format!("{}{n:02x}", "0".repeat(62));
        let ids = vec![hex(0x00), hex(0x04), hex(0x08), hex(0x0c)];
        assert!(replica
            .put_record(&key, serde_json::to_vec(&ids).unwrap())
            .await
            .is_err());
        let bootstrap = vec![replica.dialable_addrs()[0].to_string()];

        let page0 = list_prs_page(&target, &bootstrap, &[], None, 2)
            .await
            .unwrap();
        let cursor = page0.next_cursor.clone().unwrap();
        assert!(page0.has_more);
        assert_eq!(cursor, ids[1]); // último processado na 1ª página

        // publicação concorrente inserida ordenada ANTES do cursor.
        let inserted = hex(0x02);
        let mut updated = ids.clone();
        updated.push(inserted.clone());
        updated.sort_unstable();
        assert!(replica
            .put_record(&key, serde_json::to_vec(&updated).unwrap())
            .await
            .is_err());

        let page1 = list_prs_page(&target, &bootstrap, &[], Some(&cursor), 256)
            .await
            .unwrap();
        // Retoma após o cursor: inserida-antes não desloca; nada da 1ª página
        // reaparece; `ids[2..]` vem inteira. `has_more=false` no fim.
        assert!(!page1.has_more);
        assert_eq!(page1.next_cursor.as_deref(), Some(ids[3].as_str()));
    }

    #[tokio::test]
    async fn publish_pr_is_visible_through_list_prs() {
        let (owner, pr) = signed_test_pr();
        let target = P2pNode::new(vec![], vec![]).await.unwrap();
        let bootstrap = vec![target.dialable_addrs()[0].to_string()];

        publish_pr(&owner.onion_like_address, &pr, &bootstrap, &[])
            .await
            .unwrap();

        let prs = list_prs(&owner.onion_like_address, &bootstrap, &[])
            .await
            .unwrap();
        assert_eq!(prs.len(), 1);
        assert_eq!(prs[0].pr_id, pr.pr_id);
    }

    #[tokio::test]
    async fn publish_pr_retry_repairs_missing_index_entry() {
        let (owner, pr) = signed_test_pr();
        let target = P2pNode::new(vec![], vec![]).await.unwrap();
        let bootstrap = vec![target.dialable_addrs()[0].to_string()];
        let mut interrupted_publisher = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();
        interrupted_publisher
            .put_record(
                &pr_record_key(&owner.onion_like_address, &pr.pr_id),
                serde_json::to_vec(&pr).unwrap(),
            )
            .await
            .unwrap();

        publish_pr(&owner.onion_like_address, &pr, &bootstrap, &[])
            .await
            .unwrap();
        let prs = list_prs(&owner.onion_like_address, &bootstrap, &[])
            .await
            .unwrap();
        assert_eq!(prs.len(), 1);
        assert_eq!(prs[0].pr_id, pr.pr_id);
    }

    #[tokio::test]
    async fn pr_index_shards_accommodate_union_over_record_size_limit() {
        // P2#2: união de réplicas válidas acima de MAX_RECORD_BYTES não pode
        // falhar `put_record`; armazenamento shardado acomoda, nada é apagado.
        let mut replica = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");

        let total = MAX_RECORD_BYTES / 66 + MAX_INDEX_SHARD_IDS; // JSON > MAX_RECORD_BYTES
        let mut updated: Vec<String> = (0..total).map(|i| format!("{i:064x}")).collect();
        updated.sort_unstable();
        assert!(serde_json::to_vec(&updated).unwrap().len() > MAX_RECORD_BYTES);

        // gravação shardada funciona; nada é rejeitado por tamanho. No nó
        // isolado a propagação falha, então a raiz ({"shards","gen"}) NÃO é
        // publicada — shards órfãos ficam gated pela raiz antiga/ausente.
        assert!(write_pr_index(&mut replica, &key, &updated).await.is_err());
        assert!(read_pr_index_merged(&mut replica, &key)
            .await
            .unwrap()
            .0
            .is_empty());

        // Simula uma publicação bem-sucedida: grava a raiz content-addressed —
        // `put_record` armazena localmente mesmo com a propagação falhando.
        let groups = partition_pr_index_shards(&updated);
        let mut hashes = Vec::with_capacity(groups.len());
        for group in &groups {
            let bytes = serde_json::to_vec(group).unwrap();
            let hash = crate::repo::compute_sha256_hex(&bytes);
            hashes.push(hash.clone());
            let _ = replica
                .put_record(&content_pr_index_shard_key(&key, &hash), bytes)
                .await;
        }
        let root = PrIndexContentRoot {
            n: groups.len(),
            h: hashes,
        };
        let _ = replica
            .put_record(&key, serde_json::to_vec(&root).unwrap())
            .await;

        // leitura mescla shards + réplicas; índice inteiro preservado.
        let merged = read_pr_index_merged(&mut replica, &key).await.unwrap().0;
        assert_eq!(merged, updated);
    }

    #[tokio::test]
    async fn write_pr_index_rejects_union_beyond_reader_shard_limit() {
        // P2: uma união grande demais para o teto agregado de leitura não
        // pode ser publicada — o leitor descartaria shards e o índice
        // anterior seria substituído por um ilegível. Falha antes de gravar.
        let mut replica = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        // ~67 bytes por ID: 800k IDs ⇒ JSON ≈ 54MB > 3/4 do teto de leitura.
        let total = 800_000;
        let updated: Vec<String> = (0..total).map(|i| format!("{i:064x}")).collect();
        assert!(serde_json::to_vec(&updated).unwrap().len() > MAX_INDEX_SHARD_TOTAL_BYTES * 3 / 4);

        let error = write_pr_index(&mut replica, &key, &updated)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("capacidade máxima"), "{error}");
        // Nada foi gravado: nem raiz nem shards.
        assert!(read_pr_index_merged(&mut replica, &key)
            .await
            .unwrap()
            .0
            .is_empty());
    }

    #[tokio::test]
    async fn write_pr_index_shards_index_within_packet_overhead_of_size_limit() {
        // P2: um índice cujo JSON cabe em MAX_RECORD_BYTES mas não no pacote
        // (valor + chave + envelope Kademlia) deve ir para shards — gravar um
        // único registro colado no teto estouraria max_packet_size.
        let mut replica = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        // ~67 bytes por ID: 125.433 IDs ⇒ JSON ≈ 8.404.012 B — dentro de
        // MAX_RECORD_BYTES, mas a menos de INDEX_PACKET_OVERHEAD dele.
        let total = 125_433;
        let mut updated: Vec<String> = (0..total).map(|i| format!("{i:064x}")).collect();
        updated.sort_unstable();
        let json_len = serde_json::to_vec(&updated).unwrap().len();
        assert!(json_len <= MAX_RECORD_BYTES);
        assert!(json_len + INDEX_PACKET_OVERHEAD > MAX_RECORD_BYTES);

        // No isolado a propagação falha, mas shards ficam no store local e a
        // raiz NÃO é publicada (ordem shards → raiz).
        let _ = write_pr_index(&mut replica, &key, &updated).await;

        // Caminho shardado: nenhum registro único na raiz; shard
        // content-addressed existe localmente.
        assert!(replica.get_record(&key).await.unwrap().is_none());
        let first_group = &partition_pr_index_shards(&updated)[0];
        let first_shard = serde_json::to_vec(first_group).unwrap();
        let shard_key =
            content_pr_index_shard_key(&key, &crate::repo::compute_sha256_hex(&first_shard));
        assert!(replica.get_record(&shard_key).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn interrupted_versioned_write_preserves_previously_published_index() {
        // P1: shards de uma nova versão usam chaves próprias; uma escrita
        // interrompida (sem raiz nova) não pode corromper o índice vigente.
        let mut replica = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        let published = vec!["11".repeat(32), "22".repeat(32)];

        // índice vigente: raiz legada shardada (nº) + shard `key#s/0`.
        assert!(replica
            .put_record(
                &pr_index_shard_key(&key, 0),
                serde_json::to_vec(&published).unwrap()
            )
            .await
            .is_err());
        assert!(replica
            .put_record(&key, serde_json::to_vec(&1_usize).unwrap())
            .await
            .is_err());

        // escrita interrompida: shard versionado parcial, SEM raiz nova.
        let generation = "ab".repeat(32);
        let partial = vec!["33".repeat(32)];
        assert!(replica
            .put_record(
                &versioned_pr_index_shard_key(&key, &generation, 0),
                serde_json::to_vec(&partial).unwrap(),
            )
            .await
            .is_err());

        // o índice publicado continua íntegro e descobrível.
        let merged = read_pr_index_merged(&mut replica, &key).await.unwrap().0;
        assert_eq!(merged, published);
    }

    #[tokio::test]
    async fn read_pr_index_tolerates_conflicting_versioned_shard_replicas() {
        // P2: duas réplicas servem valores DIFERENTES para o mesmo shard
        // versionado — uma correta, uma corrompida. A leitura deve escolher a
        // combinação que reconstrói a geração, não unir as duas (o que
        // quebraria a verificação e tornaria o índice ilegível).
        let mut good = P2pNode::new(vec![], vec![]).await.unwrap();
        let mut bad = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        let published = vec!["11".repeat(32), "22".repeat(32)];
        let generation = crate::repo::compute_sha256_hex(&serde_json::to_vec(&published).unwrap());
        let shard_key = versioned_pr_index_shard_key(&key, &generation, 0);
        let root = PrIndexShardRoot {
            shards: 1,
            gen: generation,
            slot: None, // raiz antiga: slot cai no fallback `gen`
        };

        // good: shard correto + raiz. bad: MESMO shard com conteúdo divergente.
        assert!(good
            .put_record(&shard_key, serde_json::to_vec(&published).unwrap())
            .await
            .is_err());
        assert!(good
            .put_record(&key, serde_json::to_vec(&root).unwrap())
            .await
            .is_err());
        let tampered = vec!["33".repeat(32)];
        assert!(bad
            .put_record(&shard_key, serde_json::to_vec(&tampered).unwrap())
            .await
            .is_err());

        let bootstrap = vec![
            good.dialable_addrs()[0].to_string(),
            bad.dialable_addrs()[0].to_string(),
        ];
        let mut reader = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();

        let merged = read_pr_index_merged(&mut reader, &key).await.unwrap().0;
        assert_eq!(merged, published);
    }

    #[tokio::test]
    async fn read_pr_index_rejects_versioned_shards_with_divergent_content() {
        // P1: a raiz versionada anuncia uma geração; se o conteúdo dos shards
        // não reconstrói exatamente esse índice, a candidata é inválida —
        // um shard "válido" porém divergente não pode passar por original.
        let mut replica = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        let published = vec!["11".repeat(32), "22".repeat(32)];
        let generation = crate::repo::compute_sha256_hex(&serde_json::to_vec(&published).unwrap());
        let root = PrIndexShardRoot {
            shards: 1,
            gen: generation,
            slot: None,
        };

        // shard sintaticamente válido, mas com OUTRO conteúdo.
        let tampered = vec!["33".repeat(32)];
        assert!(replica
            .put_record(
                &versioned_pr_index_shard_key(&key, &root.gen, 0),
                serde_json::to_vec(&tampered).unwrap(),
            )
            .await
            .is_err());
        assert!(replica
            .put_record(&key, serde_json::to_vec(&root).unwrap())
            .await
            .is_err());

        let error = read_pr_index_merged(&mut replica, &key).await.unwrap_err();
        assert!(
            error.to_string().contains("nenhuma raiz completa"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn remote_index_confirms_ignores_local_only_records() {
        // P1: a confirmação de escrita exige uma candidata REMOTA completa —
        // a cópia local do escritor não conta como prova de publicação.
        let mut replica = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        let ids = vec!["11".repeat(32)];
        // índice fica só no store local do nó isolado (propagação falha,
        // mas `put_record` grava localmente).
        assert!(replica
            .put_record(&key, serde_json::to_vec(&ids).unwrap())
            .await
            .is_err());

        // para o próprio nó não há réplica remota → não confirma.
        assert!(!remote_index_confirms(&mut replica, &key, &ids)
            .await
            .unwrap());

        // um segundo nó enxerga a réplica remota → confirma.
        let bootstrap = vec![replica.dialable_addrs()[0].to_string()];
        let mut reader = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();
        assert!(remote_index_confirms(&mut reader, &key, &ids)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn batch_fetch_dedupes_replicas_across_local_and_remote() {
        // O mesmo valor na store local E servido por um par remoto é uma
        // única cópia para o orçamento de bytes, mas permanece nas DUAS
        // listas de proveniência — sem isso a confirmação remota de um
        // índice grande estouraria o teto contando a réplica duas vezes.
        let mut holder = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = "batch-dedup".to_string();
        let value = serde_json::to_vec(&vec!["ab".repeat(32)]).unwrap();
        assert!(holder.put_record(&key, value.clone()).await.is_err());

        let bootstrap = vec![holder.dialable_addrs()[0].to_string()];
        let mut reader = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();
        // Cópia local idêntica à remota (put_record grava na store local
        // mesmo quando a propagação é bem-sucedida).
        reader.put_record(&key, value.clone()).await.unwrap();

        let fetched = reader
            .get_record_candidates_batch(&[key.clone()], Instant::now() + Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(fetched.len(), 1);
        let (fetched_key, remote, local, proven_absent) = &fetched[0];
        assert_eq!(fetched_key, &key);
        assert!(!proven_absent);
        assert_eq!(remote.as_slice(), &[value.clone()]);
        assert_eq!(local.as_slice(), &[value.clone()]);
    }

    #[tokio::test]
    async fn incomplete_shard_root_does_not_block_write() {
        let mut corrupt = P2pNode::new(vec![], vec![]).await.unwrap();
        let mut healthy = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        let existing_pr = "11".repeat(32);
        let new_pr = "33".repeat(32);

        assert!(corrupt
            .put_record(&key, serde_json::to_vec(&2_usize).unwrap())
            .await
            .is_err());
        assert!(corrupt
            .put_record(
                &pr_index_shard_key(&key, 0),
                serde_json::to_vec(&vec!["22".repeat(32)]).unwrap(),
            )
            .await
            .is_err());
        assert!(healthy
            .put_record(
                &key,
                serde_json::to_vec(&vec![existing_pr.clone()]).unwrap(),
            )
            .await
            .is_err());

        let bootstrap = vec![
            corrupt.dialable_addrs()[0].to_string(),
            healthy.dialable_addrs()[0].to_string(),
        ];
        let mut publisher = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();

        let (listed, incomplete_roots) = read_pr_index_merged(&mut publisher, &key).await.unwrap();
        assert_eq!(listed, vec![existing_pr.clone()]);
        assert_eq!(incomplete_roots, 1);

        assert!(read_pr_index_for_write(&mut publisher, &key).await.is_ok());
        append_pr_index(&mut publisher, "target", &new_pr)
            .await
            .unwrap();
        let (listed, incomplete) = read_all_pr_indexes(&mut publisher, "target").await.unwrap();
        assert!(listed.contains(&new_pr));
        assert!(incomplete > 0);
    }

    #[tokio::test]
    async fn absent_shard_root_does_not_block_write() {
        let mut corrupt = P2pNode::new(vec![], vec![]).await.unwrap();
        let mut healthy = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        let existing_pr = "11".repeat(32);
        let new_pr = "33".repeat(32);

        assert!(corrupt
            .put_record(&key, serde_json::to_vec(&2_usize).unwrap())
            .await
            .is_err());
        assert!(healthy
            .put_record(
                &key,
                serde_json::to_vec(&vec![existing_pr.clone()]).unwrap(),
            )
            .await
            .is_err());

        let bootstrap = vec![
            corrupt.dialable_addrs()[0].to_string(),
            healthy.dialable_addrs()[0].to_string(),
        ];
        let mut publisher = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();

        let (listed, incomplete_roots) = read_pr_index_merged(&mut publisher, &key).await.unwrap();
        assert_eq!(listed, vec![existing_pr]);
        assert_eq!(incomplete_roots, 1);

        assert!(read_pr_index_for_write(&mut publisher, &key).await.is_ok());
        append_pr_index(&mut publisher, "target", &new_pr)
            .await
            .unwrap();
        let (listed, incomplete) = read_all_pr_indexes(&mut publisher, "target").await.unwrap();
        assert!(listed.contains(&new_pr));
        assert!(incomplete > 0);
    }

    #[tokio::test]
    async fn absent_shards_from_queried_peers_is_inconclusive_not_overwrite() {
        let mut root_holder = P2pNode::new(vec![], vec![]).await.unwrap();
        let mut other = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        let old_pr = "11".repeat(32);
        let new_pr = "33".repeat(32);
        let later_pr = "44".repeat(32);
        assert!(root_holder
            .put_record(&key, serde_json::to_vec(&1_usize).unwrap())
            .await
            .is_err());
        let bootstrap = vec![
            root_holder.dialable_addrs()[0].to_string(),
            other.dialable_addrs()[0].to_string(),
        ];
        let mut publisher = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();

        append_pr_index(&mut publisher, "target", &new_pr)
            .await
            .unwrap();
        let (listed, incomplete) = read_all_pr_indexes(&mut publisher, "target").await.unwrap();
        assert_eq!(listed, vec![new_pr.clone()]);
        assert!(incomplete > 0);

        // A subsequent publication must carry the unresolved root forward too.
        append_pr_index(&mut publisher, "target", &later_pr)
            .await
            .unwrap();

        // The previously unreachable shard comes back after the root has been replaced.
        let _ = other
            .put_record(
                &pr_index_shard_key(&key, 0),
                serde_json::to_vec(&vec![old_pr.clone()]).unwrap(),
            )
            .await;
        let (listed, incomplete) = read_all_pr_indexes(&mut publisher, "target").await.unwrap();
        assert_eq!(listed, vec![old_pr, new_pr, later_pr]);
        assert_eq!(incomplete, 0);
    }

    #[tokio::test]
    async fn oversized_shard_root_is_incomplete_not_absent() {
        let mut corrupt = P2pNode::new(vec![], vec![]).await.unwrap();
        let mut healthy = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        let existing_pr = "11".repeat(32);
        let new_pr = "33".repeat(32);

        let shard_ids: Vec<String> = (0..20_000).map(|i| format!("{i:064x}")).collect();
        let shard_json = serde_json::to_vec(&shard_ids).unwrap();
        assert!(shard_json.len() > MAX_INDEX_SHARD_RECORD_BYTES);
        assert!(shard_json.len() <= MAX_RECORD_BYTES);
        assert!(corrupt
            .put_record(&pr_index_shard_key(&key, 0), shard_json)
            .await
            .is_err());
        assert!(corrupt
            .put_record(&key, serde_json::to_vec(&1_usize).unwrap())
            .await
            .is_err());
        assert!(healthy
            .put_record(
                &key,
                serde_json::to_vec(&vec![existing_pr.clone()]).unwrap(),
            )
            .await
            .is_err());

        let bootstrap = vec![
            corrupt.dialable_addrs()[0].to_string(),
            healthy.dialable_addrs()[0].to_string(),
        ];
        let mut publisher = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();

        let (listed, incomplete_roots) = read_pr_index_merged(&mut publisher, &key).await.unwrap();
        assert_eq!(listed, vec![existing_pr]);
        assert_eq!(incomplete_roots, 1);

        assert!(read_pr_index_for_write(&mut publisher, &key).await.is_ok());
        append_pr_index(&mut publisher, "target", &new_pr)
            .await
            .unwrap();
        let (listed, incomplete) = read_all_pr_indexes(&mut publisher, "target").await.unwrap();
        assert!(listed.contains(&new_pr));
        assert!(incomplete > 0);
    }

    #[test]
    fn candidate_budget_preserves_received_and_accepts_smaller_later_records() {
        let mut records = Vec::new();
        let mut bytes = 0;
        assert!(retain_record_candidate(
            &mut records,
            b"valid".to_vec(),
            &mut bytes,
            10,
            8
        ));
        assert!(!retain_record_candidate(
            &mut records,
            b"large".to_vec(),
            &mut bytes,
            10,
            8
        ));
        assert!(retain_record_candidate(
            &mut records,
            b"ok".to_vec(),
            &mut bytes,
            10,
            8
        ));
        assert_eq!(records, vec![b"valid".to_vec(), b"ok".to_vec()]);
        assert_eq!(bytes, 7);
    }

    #[tokio::test]
    async fn bounded_candidates_retain_received_replica() {
        // P2: uma réplica JÁ RECEBIDA não pode ser descartada só porque outras
        // ainda estão em voo quando o orçamento esgota. `get_record_candidates_bounded`
        // devolve `Ok` com o que foi coletado (não `Err`, não dropa a future).
        let mut serving = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = "k".to_string();
        let value = b"replica-valida".to_vec();
        assert!(serving.put_record(&key, value.clone()).await.is_err());
        let bootstrap = vec![serving.dialable_addrs()[0].to_string()];
        let mut node = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();
        let (remote, local, _complete) = node
            .get_record_candidates_bounded(&key, Duration::from_millis(400))
            .await
            .expect("não pode falhar se já coletou uma réplica");
        let collected: Vec<Vec<u8>> = remote.into_iter().chain(local).collect();
        assert!(
            collected.iter().any(|r| r == &value),
            "réplica recebida retida"
        );
    }

    #[tokio::test]
    async fn bounded_candidates_share_deadline_across_retries() {
        // P2: um deadline compartilhado antes do loop de retry; retry sem
        // resposta + delays de retry consomem o MESMO `budget`, não reiniciam
        // `budget` por tentativa. Total limitado por `budget`.
        let mut node = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = "nao-existe".to_string();
        let budget = Duration::from_millis(150);
        let start = Instant::now();
        // pode devolver Ok(parcial) ou Err; o que importa é o TEMPO total.
        let _ = node.get_record_candidates_bounded(&key, budget).await;
        let elapsed = start.elapsed();
        assert!(
            elapsed < budget + Duration::from_millis(700),
            "total excedeu o orçamento compartilhado: {elapsed:?} (GET_ATTEMPTS={GET_ATTEMPTS})"
        );
    }

    #[tokio::test]
    async fn incomplete_shard_preserves_root_no_pr_loss() {
        let mut incomplete = P2pNode::new(vec![], vec![]).await.unwrap();
        let mut older = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        let existing_pr = "11".repeat(32);
        let new_pr = "33".repeat(32);
        let unique_pr_in_unreadable_shard = "22".repeat(32);

        let shard1_ids = vec![unique_pr_in_unreadable_shard.clone()];
        let mut shard1_json = serde_json::to_vec(&shard1_ids).unwrap();
        shard1_json.resize(MAX_INDEX_SHARD_RECORD_BYTES + 1, b' ');
        assert!(incomplete
            .put_record(&key, serde_json::to_vec(&2_usize).unwrap())
            .await
            .is_err());
        assert!(incomplete
            .put_record(
                &pr_index_shard_key(&key, 0),
                serde_json::to_vec(&vec![existing_pr.clone()]).unwrap(),
            )
            .await
            .is_err());
        assert!(incomplete
            .put_record(&pr_index_shard_key(&key, 1), shard1_json)
            .await
            .is_err());
        assert!(older
            .put_record(
                &key,
                serde_json::to_vec(&vec![existing_pr.clone()]).unwrap()
            )
            .await
            .is_err());

        let bootstrap = vec![
            incomplete.dialable_addrs()[0].to_string(),
            older.dialable_addrs()[0].to_string(),
        ];
        let mut publisher = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();

        append_pr_index(&mut publisher, "target", &new_pr)
            .await
            .unwrap();
        let (listed, incomplete_count) =
            read_all_pr_indexes(&mut publisher, "target").await.unwrap();
        assert!(listed.contains(&existing_pr));
        assert!(listed.contains(&new_pr));
        assert!(incomplete_count > 0);

        let _ = incomplete
            .put_record(
                &pr_index_shard_key(&key, 1),
                serde_json::to_vec(&vec![unique_pr_in_unreadable_shard.clone()]).unwrap(),
            )
            .await;
        let (listed, incomplete_count) =
            read_all_pr_indexes(&mut publisher, "target").await.unwrap();
        assert!(listed.contains(&unique_pr_in_unreadable_shard));
        assert_eq!(incomplete_count, 0);
    }

    #[tokio::test]
    async fn unauthenticated_partial_content_root_does_not_block_publication() {
        let mut attacker = P2pNode::new(vec![], vec![]).await.unwrap();
        let mut healthy = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        let existing_pr = "11".repeat(32);
        let new_pr = "33".repeat(32);

        let shard0_bytes = serde_json::to_vec(&vec!["44".repeat(32)]).unwrap();
        let h0 = crate::repo::compute_sha256_hex(&shard0_bytes);
        let h1 = "ab".repeat(32);
        let root = serde_json::to_vec(&PrIndexContentRoot {
            n: 2,
            h: vec![h0.clone(), h1],
        })
        .unwrap();
        assert!(attacker.put_record(&key, root).await.is_err());
        assert!(attacker
            .put_record(&content_pr_index_shard_key(&key, &h0), shard0_bytes)
            .await
            .is_err());
        assert!(healthy
            .put_record(
                &key,
                serde_json::to_vec(&vec![existing_pr.clone()]).unwrap()
            )
            .await
            .is_err());

        let bootstrap = vec![
            attacker.dialable_addrs()[0].to_string(),
            healthy.dialable_addrs()[0].to_string(),
        ];
        let mut publisher = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();

        assert!(read_pr_index_for_write(&mut publisher, &key).await.is_ok());
        append_pr_index(&mut publisher, "target", &new_pr)
            .await
            .unwrap();
        let (listed, incomplete) = read_all_pr_indexes(&mut publisher, "target").await.unwrap();
        assert!(listed.contains(&new_pr));
        assert!(incomplete > 0);
    }

    #[tokio::test]
    async fn read_pr_index_rejects_root_with_unbounded_shard_count() {
        // Raiz não-confiável anunciando usize gigante não pode forçar
        // alocação/consultas ilimitadas: contagem fora do teto é rejeitada.
        let mut replica = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        let _ = replica
            .put_record(&key, serde_json::to_vec(&usize::MAX).unwrap())
            .await;

        let error = read_pr_index_merged(&mut replica, &key).await.unwrap_err();
        assert!(error.to_string().contains("nenhuma raiz válida"), "{error}");
    }

    #[tokio::test]
    async fn read_pr_index_rejects_missing_advertised_shard() {
        // Raiz anuncia 2 shards mas só o shard 0 existe: o índice é
        // incompleto e deve falhar em vez de omitir PRs silenciosamente.
        let mut replica = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        let pr_id = "11".repeat(32);
        let _ = replica
            .put_record(
                &pr_index_shard_key(&key, 0),
                serde_json::to_vec(&vec![pr_id.clone()]).unwrap(),
            )
            .await;
        let _ = replica
            .put_record(&key, serde_json::to_vec(&2_usize).unwrap())
            .await;

        let error = read_pr_index_merged(&mut replica, &key).await.unwrap_err();
        assert!(
            error.to_string().contains("nenhuma raiz completa"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn read_pr_index_rejects_index_when_every_root_is_malformed() {
        // Todas as raízes retornadas são lixo: erro explícito de corrupção,
        // não "índice vazio" (que seria sobrescrito na próxima publicação).
        let mut replica = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        let _ = replica.put_record(&key, b"not-json".to_vec()).await;

        let error = read_pr_index_merged(&mut replica, &key).await.unwrap_err();
        assert!(error.to_string().contains("nenhuma raiz válida"), "{error}");
    }

    #[tokio::test]
    async fn append_pr_index_reconciles_divergent_remote_replicas() {
        let mut replica_with_existing = P2pNode::new(vec![], vec![]).await.unwrap();
        let mut replica_with_other = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        let existing_pr = "11".repeat(32);
        let remote_pr = "22".repeat(32);
        let new_pr = "33".repeat(32);

        assert!(replica_with_existing
            .put_record(
                &key,
                serde_json::to_vec(&vec![existing_pr.clone()]).unwrap(),
            )
            .await
            .is_err());
        assert!(replica_with_other
            .put_record(&key, serde_json::to_vec(&vec![remote_pr.clone()]).unwrap(),)
            .await
            .is_err());

        let bootstrap = vec![
            replica_with_existing.dialable_addrs()[0].to_string(),
            replica_with_other.dialable_addrs()[0].to_string(),
        ];
        let mut publisher = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();

        let (remote_records, _, _) = publisher.get_record_candidates(&key).await.unwrap();
        let remote_index = parse_pr_index_records(&remote_records).unwrap();
        assert!(remote_index.contains(&existing_pr));
        assert!(remote_index.contains(&remote_pr));

        append_pr_index(&mut publisher, "target", &existing_pr)
            .await
            .unwrap();
        append_pr_index(&mut publisher, "target", &new_pr)
            .await
            .unwrap();

        let mut first_index = parse_pr_index(
            &replica_with_existing
                .get_record(&key)
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let mut second_index =
            parse_pr_index(&replica_with_other.get_record(&key).await.unwrap().unwrap()).unwrap();
        let mut expected = vec![existing_pr, remote_pr, new_pr];
        expected.sort_unstable();
        first_index.sort_unstable();
        second_index.sort_unstable();
        assert_eq!(first_index, expected);
        assert_eq!(second_index, expected);
    }

    #[tokio::test]
    async fn append_pr_index_ignores_malformed_replica_when_valid_replica_exists() {
        let mut malicious = P2pNode::new(vec![], vec![]).await.unwrap();
        let mut healthy = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        let existing_pr = "11".repeat(32);
        let new_pr = "33".repeat(32);

        // Um par serve lixo (JSON malformado); o outro, um índice válido.
        assert!(malicious
            .put_record(&key, b"not-json".to_vec())
            .await
            .is_err());
        assert!(healthy
            .put_record(
                &key,
                serde_json::to_vec(&vec![existing_pr.clone()]).unwrap()
            )
            .await
            .is_err());

        let bootstrap = vec![
            malicious.dialable_addrs()[0].to_string(),
            healthy.dialable_addrs()[0].to_string(),
        ];
        let mut publisher = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();

        // Um único par corrupto não pode bloquear a publicação nem apagar
        // entradas legítimas da réplica saudável.
        append_pr_index(&mut publisher, "target", &new_pr)
            .await
            .unwrap();

        let healthy_index =
            parse_pr_index(&healthy.get_record(&key).await.unwrap().unwrap()).unwrap();
        assert_eq!(healthy_index, vec![existing_pr.clone()]);
        let (combined, _) = read_all_pr_indexes(&mut publisher, "target").await.unwrap();
        assert!(combined.contains(&existing_pr));
        assert!(combined.contains(&new_pr));
    }

    #[tokio::test]
    async fn missing_versioned_index_does_not_mask_corrupt_legacy_index() {
        let mut replica = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        assert!(replica
            .put_record(&key, b"not-json".to_vec())
            .await
            .is_err());
        let bootstrap = vec![replica.dialable_addrs()[0].to_string()];
        let mut reader = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();
        assert!(read_all_pr_indexes(&mut reader, "target").await.is_err());
    }

    #[tokio::test]
    async fn versioned_index_interoperates_with_legacy_publishers() {
        let mut replica = P2pNode::new(vec![], vec![]).await.unwrap();
        let legacy_key = pr_index_key("target");
        let v2_key = pr_index_v2_key("target");
        let old_pr = "11".repeat(32);
        let new_pr = "22".repeat(32);
        let later_old_pr = "33".repeat(32);
        let later_new_pr = "44".repeat(32);
        assert!(replica
            .put_record(
                &legacy_key,
                serde_json::to_vec(&vec![old_pr.clone()]).unwrap()
            )
            .await
            .is_err());
        let bootstrap = vec![replica.dialable_addrs()[0].to_string()];
        let mut publisher = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();

        append_pr_index(&mut publisher, "target", &new_pr)
            .await
            .unwrap();
        let legacy =
            parse_pr_index(&replica.get_record(&legacy_key).await.unwrap().unwrap()).unwrap();
        assert_eq!(legacy, vec![old_pr.clone(), new_pr.clone()]);

        // Simulate an old client appending only to the legacy key.
        let mut legacy_from_old_client = legacy;
        legacy_from_old_client.push(later_old_pr.clone());
        replica
            .put_record(
                &legacy_key,
                serde_json::to_vec(&legacy_from_old_client).unwrap(),
            )
            .await
            .unwrap();
        let (combined, incomplete) = read_all_pr_indexes(&mut publisher, "target").await.unwrap();
        assert_eq!(incomplete, 0);
        assert_eq!(
            combined,
            vec![old_pr.clone(), new_pr.clone(), later_old_pr.clone()]
        );

        append_pr_index(&mut publisher, "target", &later_new_pr)
            .await
            .unwrap();
        let (v2, _) = read_pr_index_merged(&mut publisher, &v2_key).await.unwrap();
        assert_eq!(v2, vec![old_pr, new_pr, later_old_pr, later_new_pr]);
    }

    #[tokio::test]
    async fn legacy_index_stays_compatible_when_crossing_256_entries() {
        let mut replica = P2pNode::new(vec![], vec![]).await.unwrap();
        let legacy_key = pr_index_key("target");
        let existing: Vec<String> = (0..255).map(|i| format!("{i:064x}")).collect();
        assert!(replica
            .put_record(&legacy_key, serde_json::to_vec(&existing).unwrap())
            .await
            .is_err());
        let bootstrap = vec![replica.dialable_addrs()[0].to_string()];
        let mut publisher = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();
        let entry_256 = "e".repeat(64);
        let entry_257 = "f".repeat(64);
        append_pr_index(&mut publisher, "target", &entry_256)
            .await
            .unwrap();
        let legacy_at_limit =
            parse_pr_index(&replica.get_record(&legacy_key).await.unwrap().unwrap()).unwrap();
        assert_eq!(legacy_at_limit.len(), 256);
        assert!(legacy_at_limit.contains(&entry_256));
        append_pr_index(&mut publisher, "target", &entry_257)
            .await
            .unwrap();
        let legacy_after =
            parse_pr_index(&replica.get_record(&legacy_key).await.unwrap().unwrap()).unwrap();
        assert_eq!(legacy_after, legacy_at_limit);
        let (combined, incomplete) = read_all_pr_indexes(&mut publisher, "target").await.unwrap();
        assert_eq!(incomplete, 0);
        assert_eq!(combined.len(), 257);
        assert!(combined.contains(&entry_257));
    }

    #[tokio::test]
    async fn append_pr_index_preserves_existing_entries_when_index_is_full() {
        // P1: índice já com 256 PRs legítimos; publicar ANOTHER não pode
        // remover silenciosamente uma entrada existente nem torná-la
        // indescobrível. Nada é descartado por capacidade.
        let mut replica = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        let existing: Vec<String> = (0..256).map(|i| format!("{i:064x}")).collect();
        assert!(replica
            .put_record(&key, serde_json::to_vec(&existing).unwrap())
            .await
            .is_err());

        let bootstrap = vec![replica.dialable_addrs()[0].to_string()];
        let mut publisher = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();

        let new_pr = "f".repeat(64);
        append_pr_index(&mut publisher, "target", &new_pr)
            .await
            .unwrap();

        let stored = parse_pr_index(&replica.get_record(&key).await.unwrap().unwrap()).unwrap();
        assert_eq!(
            stored, existing,
            "array legado cheio deve permanecer intacto"
        );
        let (combined, incomplete) = read_all_pr_indexes(&mut publisher, "target").await.unwrap();
        assert_eq!(incomplete, 0);
        assert_eq!(combined.len(), 257);
        assert!(combined.contains(&new_pr));
        assert!(existing.iter().all(|id| combined.contains(id)));
        let v2 = read_pr_index_merged(&mut publisher, &pr_index_v2_key("target"))
            .await
            .unwrap()
            .0;
        assert_eq!(v2, combined);
    }

    #[tokio::test]
    async fn append_pr_index_repairs_over_limit_divergent_replicas() {
        // Cenário do review (P2): índice com 255 entradas + dois publicadores
        // concorrentes adicionando PRs distintos → duas réplicas válidas de 256
        // entradas cuja união tem 257. Retrying não pode ficar bloqueado e
        // NENHUMA entrada legítima pode ser descartada silenciosamente (P1).
        let mut replica_a = P2pNode::new(vec![], vec![]).await.unwrap();
        let mut replica_b = P2pNode::new(vec![], vec![]).await.unwrap();
        let key = pr_index_key("target");
        let extra_a = "a".repeat(64);
        let extra_b = "b".repeat(64);
        let another_pr = "d".repeat(64);

        let base: Vec<String> = (0..255).map(|i| format!("{i:064x}")).collect();
        let mut index_a = base.clone();
        index_a.push(extra_a.clone());
        index_a.sort_unstable();
        let mut index_b = base.clone();
        index_b.push(extra_b.clone());
        index_b.sort_unstable();
        assert_eq!(index_a.len(), 256);
        assert_eq!(index_b.len(), 256);

        assert!(replica_a
            .put_record(&key, serde_json::to_vec(&index_a).unwrap())
            .await
            .is_err());
        assert!(replica_b
            .put_record(&key, serde_json::to_vec(&index_b).unwrap())
            .await
            .is_err());

        let bootstrap = vec![
            replica_a.dialable_addrs()[0].to_string(),
            replica_b.dialable_addrs()[0].to_string(),
        ];
        let mut publisher = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();

        // Retrying EITHER publicação não fica bloqueado pela união acima do
        // teto: nada é apagado para caber...
        append_pr_index(&mut publisher, "target", &extra_a)
            .await
            .unwrap();
        append_pr_index(&mut publisher, "target", &extra_b)
            .await
            .unwrap();
        // ...e publicar PRs futuros também permanece possível.
        append_pr_index(&mut publisher, "target", &another_pr)
            .await
            .unwrap();

        let preserved_a =
            parse_pr_index(&replica_a.get_record(&key).await.unwrap().unwrap()).unwrap();
        let preserved_b =
            parse_pr_index(&replica_b.get_record(&key).await.unwrap().unwrap()).unwrap();
        assert_eq!(preserved_a, index_a);
        assert_eq!(preserved_b, index_b);
        let (repaired, incomplete) = read_all_pr_indexes(&mut publisher, "target").await.unwrap();
        assert_eq!(incomplete, 0);
        assert!(repaired.contains(&extra_a));
        assert!(repaired.contains(&extra_b));
        assert!(repaired.contains(&another_pr));
        assert!(base.iter().all(|id| repaired.contains(id)));
    }

    #[tokio::test]
    async fn index_write_is_not_success_when_no_peer_accepts_propagation() {
        let mut isolated = P2pNode::new(vec![], vec![]).await.unwrap();
        let pr_id = "0123456789abcdef".repeat(4);

        let result = append_pr_index(&mut isolated, "target", &pr_id).await;

        assert!(result.is_err());
        // Sem nenhum par para responder, a consulta da raiz é inconclusiva:
        // a escrita aborta ANTES de gravar, em vez de mesclar sobre uma
        // visão potencialmente parcial do índice.
        let local = isolated.get_record(&pr_index_key("target")).await.unwrap();
        assert!(
            local.is_none(),
            "consulta inconclusiva não pode deixar índice parcial"
        );
    }

    #[tokio::test]
    async fn concurrent_pr_publications_can_be_repaired_by_retry() {
        let owner = RepoIdentity::generate(None);
        let first_pr = signed_test_pr_for_owner(&owner);
        let second_pr = signed_test_pr_for_owner(&owner);
        assert_ne!(first_pr.pr_id, second_pr.pr_id);

        let target = P2pNode::new(vec![], vec![]).await.unwrap();
        let bootstrap = vec![target.dialable_addrs()[0].to_string()];
        // Keep the publishers online through retries. A disconnected peer can
        // no longer be assumed safe to overwrite after an incomplete lookup.
        let mut first_node = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();
        let mut second_node = P2pNode::new(parse_bootstrap(&bootstrap).unwrap(), vec![])
            .await
            .unwrap();
        first_node
            .put_record(
                &pr_record_key(&owner.onion_like_address, &first_pr.pr_id),
                serde_json::to_vec(&first_pr).unwrap(),
            )
            .await
            .unwrap();
        second_node
            .put_record(
                &pr_record_key(&owner.onion_like_address, &second_pr.pr_id),
                serde_json::to_vec(&second_pr).unwrap(),
            )
            .await
            .unwrap();
        let (first_result, second_result) = tokio::join!(
            append_pr_index(&mut first_node, &owner.onion_like_address, &first_pr.pr_id),
            append_pr_index(
                &mut second_node,
                &owner.onion_like_address,
                &second_pr.pr_id
            )
        );
        first_result.unwrap();
        second_result.unwrap();
        let (concurrent_ids, _) = read_all_pr_indexes(&mut first_node, &owner.onion_like_address)
            .await
            .unwrap();
        let mut expected = vec![first_pr.pr_id.clone(), second_pr.pr_id.clone()];
        expected.sort();
        assert!(
            concurrent_ids.iter().all(|id| expected.contains(id)),
            "listing must contain only the concurrently published PRs"
        );

        // CAS is unavailable, so concurrent index writes can lose an entry.
        // Republishing each immutable PR retries the merge and repairs the index.
        append_pr_index(&mut first_node, &owner.onion_like_address, &first_pr.pr_id)
            .await
            .unwrap();
        append_pr_index(
            &mut second_node,
            &owner.onion_like_address,
            &second_pr.pr_id,
        )
        .await
        .unwrap();
        let mut repaired_ids: Vec<_> = list_prs(&owner.onion_like_address, &bootstrap, &[])
            .await
            .unwrap()
            .into_iter()
            .map(|pr| pr.pr_id)
            .collect();
        repaired_ids.sort();
        assert_eq!(repaired_ids, expected);
    }

    #[tokio::test]
    async fn two_nodes_fetch_complete_signed_merge_across_identities() {
        let temporary = tempfile::tempdir().unwrap();
        let (owner, _, base, fork) = crate::provenance::tests::fork_fixture();
        let mut merged = crate::provenance::tests::signed(
            &owner,
            Some(base.compute_hash()),
            base.origin.clone().unwrap(),
        );
        merged
            .set_provenance(
                &owner,
                base.origin.clone().unwrap(),
                vec![fork.compute_hash()],
            )
            .unwrap();
        let mut consumer = P2pNode::new(vec![], vec![]).await.unwrap();
        let mut publisher = P2pNode::new(vec![consumer.dialable_addrs()[0].clone()], vec![])
            .await
            .unwrap();
        for commit in [&base, &fork, &merged] {
            publisher
                .put_record(
                    &object_record_key(&commit.compute_hash()),
                    serde_json::to_vec(commit).unwrap(),
                )
                .await
                .unwrap();
        }
        let head = crate::trust::HeadRecord::create(&owner, merged.clone(), 1).unwrap();
        publisher
            .put_record(
                &owner.onion_like_address,
                serde_json::to_vec(&head).unwrap(),
            )
            .await
            .unwrap();
        let fetched = fetch_objects(
            &mut consumer,
            owner.onion_like_address.clone(),
            GuardPolicy::DenyAll,
            &temporary.path().join("trust.json"),
        )
        .await
        .unwrap();
        assert_eq!(fetched.head.compute_hash(), merged.compute_hash());
        assert_eq!(fetched.chain.len(), 2);
        assert!(fetched
            .chain
            .iter()
            .any(|commit| commit.author_pubkey == fork.author_pubkey));
        crate::provenance::validate_graph(&fetched.head, &fetched.chain).unwrap();
    }

    #[test]
    fn split_alias_variants() {
        assert_eq!(
            split_alias("meu-projeto.open.p2pgit"),
            ("meu-projeto".into(), "open.p2pgit".into())
        );
        assert_eq!(
            split_alias("meu-projeto"),
            ("meu-projeto".into(), DEFAULT_NAMESPACE.into())
        );
    }
}
