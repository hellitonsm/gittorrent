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
use std::collections::HashSet;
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

/// Teto de entradas no índice de PRs: limita o custo de listagem e o tamanho
/// da resposta de um registro envenenado.
const MAX_PR_INDEX_ENTRIES: usize = 256;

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
    index.truncate(MAX_PR_INDEX_ENTRIES);
    if index.len() != before {
        eprintln!("[pr] índice de PRs truncado em {MAX_PR_INDEX_ENTRIES} entradas");
    }
    Ok(index)
}

/// Adiciona `pr_id` ao índice de PRs do alvo (união, com verificação e
/// retry para tolerar escritas concorrentes de forks diferentes).
async fn append_pr_index(node: &mut P2pNode, target: &str, pr_id: &str) -> anyhow::Result<()> {
    anyhow::ensure!(crate::repo::is_pr_id(pr_id), "pr_id inválido: {pr_id}");
    let key = pr_index_key(target);
    for _ in 0..6 {
        let current: Vec<String> = match node.get_record(&key).await? {
            Some(bytes) => parse_pr_index(&bytes)?,
            None => Vec::new(),
        };
        if current.iter().any(|p| p == pr_id) {
            return Ok(());
        }
        let mut updated = current;
        anyhow::ensure!(
            updated.len() < MAX_PR_INDEX_ENTRIES,
            "índice de PRs de '{target}' excede {MAX_PR_INDEX_ENTRIES} entradas"
        );
        updated.push(pr_id.to_string());
        updated.sort();
        node.put_record(&key, serde_json::to_vec(&updated)?).await?;

        // Confirma a leitura: outra escrita concorrente pode ter sobrescrito.
        let after: Vec<String> = match node.get_record(&key).await? {
            Some(bytes) => parse_pr_index(&bytes)?,
            None => Vec::new(),
        };
        if after.iter().any(|p| p == pr_id) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    anyhow::bail!("índice de PRs de '{target}' não pôde ser atualizado")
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
    append_pr_index(&mut node, &target, &pr.pr_id).await?;
    // Gossipsub (fast path, best effort): dá tempo da malha se formar.
    node.gossip_subscribe(&pr_topic(&target)).await?;
    tokio::time::sleep(Duration::from_millis(750)).await;
    if let Err(e) = node.gossip_publish(&pr_topic(&target), payload).await {
        eprintln!("[pr] anúncio gossip não propagou ({e}); o registro na DHT basta");
    }
    Ok(())
}

/// Lista os PRs **válidos** de um endereço: lê o índice `<alvo>#prs` e busca
/// cada registro `pr:<alvo>#<pr_id>`, revalidando assinatura e destinatário
/// (o que está na rede nunca é confiado sem validação).
pub async fn list_prs(
    target: &str,
    bootstrap: &[String],
    relays: &[String],
) -> anyhow::Result<Vec<PullRequest>> {
    let target = RepoIdentity::canonical_address(target)?;
    let mut node = P2pNode::new(parse_bootstrap(bootstrap)?, parse_relays(relays)?).await?;
    let index: Vec<String> = match node.get_record(&pr_index_key(&target)).await? {
        Some(bytes) => parse_pr_index(&bytes)?,
        None => return Ok(Vec::new()),
    };
    let mut prs = Vec::new();
    for pr_id in index {
        if !crate::repo::is_pr_id(&pr_id) {
            continue;
        }
        let key = pr_record_key(&target, &pr_id);
        if let Some(bytes) = node.get_record(&key).await? {
            if let Ok(pr) = serde_json::from_slice::<PullRequest>(&bytes) {
                if pr.is_valid()
                    && crate::provenance::address_key(&pr.target_repo_address).ok()
                        == crate::provenance::address_key(&target).ok()
                    && pr.pr_id == pr_id
                {
                    prs.push(pr);
                }
            }
        }
    }
    Ok(prs)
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

        // Teto de entradas: limita o custo de listagem sob registro envenenado.
        let big: Vec<String> = (0..MAX_PR_INDEX_ENTRIES + 10)
            .map(|i| format!("{i:064x}"))
            .collect();
        let parsed = parse_pr_index(&serde_json::to_vec(&big).unwrap()).unwrap();
        assert_eq!(parsed.len(), MAX_PR_INDEX_ENTRIES);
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
