//! Central, authoritative registry for human-readable p2pgit names.

use crate::fsutil::{atomic_write, restrict_owner_readwrite};
use crate::identity::RepoIdentity;
use crate::network::AliasRecord;
use anyhow::{anyhow, bail, Context};
use ed25519_dalek::VerifyingKey;
use fs2::FileExt;
use rand::{rng, Rng};
use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const MAX_FRAME_BYTES: usize = 16 * 1024;
const MAX_NAMES: usize = 100_000;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum RegistryAction {
    Reserve {
        record: RegistryRecord,
        owner_signature: String,
    },
    SetRecovery {
        name: String,
        namespace: String,
        recovery_pubkey_hex: String,
        expected_version: u64,
        owner_signature: String,
    },
    Recover {
        record: RegistryRecord,
        expected_version: u64,
        recovery_signature: String,
    },
    Transfer {
        record: RegistryRecord,
        expected_version: u64,
        owner_signature: String,
        new_owner_signature: String,
    },
    Resolve {
        name: String,
        namespace: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryRecord {
    pub alias: String,
    pub namespace: String,
    pub target_address: String,
    pub pubkey_hex: String,
    pub signature: String,
    #[serde(default)]
    protocol_version: u32,
    #[serde(default)]
    pub recovery_pubkey_hex: Option<String>,
    #[serde(default)]
    pub version: u64,
}

impl From<AliasRecord> for RegistryRecord {
    fn from(record: AliasRecord) -> Self {
        Self {
            alias: record.alias,
            namespace: record.namespace,
            target_address: record.target_address,
            pubkey_hex: record.pubkey_hex,
            signature: record.signature,
            protocol_version: 0,
            recovery_pubkey_hex: None,
            version: 0,
        }
    }
}

impl RegistryRecord {
    pub fn alias_record(&self) -> AliasRecord {
        AliasRecord {
            alias: self.alias.clone(),
            namespace: self.namespace.clone(),
            target_address: self.target_address.clone(),
            pubkey_hex: self.pubkey_hex.clone(),
            signature: self.signature.clone(),
        }
    }

    pub fn qualified(&self) -> String {
        format!("{}.{}", self.alias, self.namespace)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct RegistryRequest {
    protocol_version: u32,
    nonce: String,
    action: RegistryAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
enum RegistryResult {
    Registered { record: RegistryRecord },
    Occupied,
    Resolved { record: RegistryRecord },
    NotFound,
    StaleVersion { current_version: u64 },
    LegacyRecord,
    Rejected { message: String },
}

#[derive(Debug, Serialize, Deserialize)]
struct RegistryResponse {
    protocol_version: u32,
    nonce: String,
    result: RegistryResult,
    signer_pubkey_hex: String,
    signature: String,
}

#[derive(Serialize)]
struct SignedResponsePayload<'a> {
    protocol_version: u32,
    nonce: &'a str,
    result: &'a RegistryResult,
    signer_pubkey_hex: &'a str,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct RegistryStore {
    records: BTreeMap<String, RegistryRecord>,
}

struct RegistryState {
    store_path: PathBuf,
}

impl RegistryState {
    const fn new(store_path: PathBuf) -> Self {
        Self { store_path }
    }

    fn mutate(&self, nonce: &str, action: RegistryAction) -> anyhow::Result<RegistryResult> {
        let _lock = lock_store(&self.store_path)?;
        let mut store = RegistryStore::load(&self.store_path)?;
        store.mutate(nonce, action, &self.store_path)
    }

    fn resolve(&self, name: &str, namespace: &str) -> anyhow::Result<RegistryResult> {
        let _lock = lock_store(&self.store_path)?;
        RegistryStore::load(&self.store_path)?.resolve(name, namespace)
    }
}

fn lock_store(path: &Path) -> anyhow::Result<File> {
    let lock_name = format!(
        "{}.lock",
        path.file_name()
            .ok_or_else(|| anyhow!("caminho do registry sem nome de arquivo"))?
            .to_string_lossy()
    );
    let lock_path = path.with_file_name(lock_name);
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)?;
    lock.lock_exclusive()?;
    Ok(lock)
}

impl RegistryStore {
    fn load(path: &Path) -> anyhow::Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        crate::safe_path::ensure_no_symlink(path)?;

        let mut store: Self = serde_json::from_slice(&fs::read(path)?)?;
        for (key, record) in &mut store.records {
            if record.protocol_version != 0 && record.protocol_version != 2 {
                bail!("versão de registro persistido não suportada");
            }
            if record.protocol_version == 0 {
                // Old records never acquire recovery authority from an added/unknown field.
                record.recovery_pubkey_hex = None;
                record.version = 0;
            } else {
                let recovery_key = record
                    .recovery_pubkey_hex
                    .as_deref()
                    .ok_or_else(|| anyhow!("registro v2 sem chave de recuperação"))?;
                record.recovery_pubkey_hex = Some(validate_public_key(recovery_key)?);
                if record.recovery_pubkey_hex.as_deref() == Some(&record.pubkey_hex) {
                    bail!("a chave de recuperação deve ser diferente da identidade online");
                }
                if record.version == 0 {
                    bail!("registro v2 com versão inválida");
                }
            }
            validate_record(&record.alias_record())?;
            if *key != qualified_key(&record.alias, &record.namespace)? {
                bail!("registro inconsistente no arquivo do registry");
            }
        }
        Ok(store)
    }

    fn save(&self, path: &Path) -> anyhow::Result<()> {
        atomic_write(path, &serde_json::to_vec_pretty(self)?)?;
        restrict_owner_readwrite(path)?;
        Ok(())
    }

    #[allow(clippy::too_many_lines)] // Mutações do registry são mantidas juntas para auditoria.
    fn mutate(
        &mut self,
        nonce: &str,
        action: RegistryAction,
        path: &Path,
    ) -> anyhow::Result<RegistryResult> {
        let (key, new_record, current_version) = match action {
            RegistryAction::Reserve {
                mut record,
                owner_signature,
            } => {
                record.protocol_version = 2;
                record.version = 1;
                record.recovery_pubkey_hex = Some(validate_public_key(
                    record.recovery_pubkey_hex.as_deref().unwrap_or_default(),
                )?);
                if record.recovery_pubkey_hex.as_deref() == Some(&record.pubkey_hex) {
                    bail!("a chave de recuperação deve ser diferente da identidade online");
                }
                validate_record(&record.alias_record())?;
                let key = qualified_key(&record.alias, &record.namespace)?;
                let proof = serde_json::json!({
                    "alias": record.alias,
                    "namespace": record.namespace,
                    "target_address": record.target_address,
                    "pubkey_hex": record.pubkey_hex,
                    "recovery_pubkey_hex": record.recovery_pubkey_hex,
                    "expected_version": 0,
                });
                verify_operation_signature(
                    &record.pubkey_hex,
                    nonce,
                    "reserve",
                    &proof,
                    &owner_signature,
                )?;
                let Some(existing) = self.records.get(&key) else {
                    if self.records.len() >= MAX_NAMES {
                        bail!("o registry atingiu o limite de nomes");
                    }
                    self.records.insert(key, record.clone());
                    self.save(path)?;
                    return Ok(RegistryResult::Registered { record });
                };
                if existing.pubkey_hex == record.pubkey_hex
                    && existing.target_address == record.target_address
                    && existing.recovery_pubkey_hex == record.recovery_pubkey_hex
                {
                    return Ok(RegistryResult::Registered {
                        record: existing.clone(),
                    });
                }
                return Ok(RegistryResult::Occupied);
            }
            RegistryAction::SetRecovery {
                name,
                namespace,
                recovery_pubkey_hex,
                expected_version,
                owner_signature,
            } => {
                let key = resolve_key(&name, &namespace)?;
                let Some(existing) = self.records.get(&key) else {
                    return Ok(RegistryResult::NotFound);
                };
                check_version(existing, expected_version)?;
                let recovery_pubkey_hex = validate_public_key(&recovery_pubkey_hex)?;
                if recovery_pubkey_hex == existing.pubkey_hex {
                    bail!("a chave de recuperação deve ser diferente da identidade online");
                }
                let proof = serde_json::json!({
                    "name": name.to_ascii_lowercase(),
                    "namespace": validate_namespace(&namespace)?,
                    "recovery_pubkey_hex": recovery_pubkey_hex,
                    "expected_version": expected_version,
                });
                verify_operation_signature(
                    &existing.pubkey_hex,
                    nonce,
                    "set_recovery",
                    &proof,
                    &owner_signature,
                )?;
                let mut next = existing.clone();
                next.protocol_version = 2;
                next.recovery_pubkey_hex = Some(recovery_pubkey_hex);
                next.version += 1;
                (key, next, expected_version)
            }
            RegistryAction::Recover {
                mut record,
                expected_version,
                recovery_signature,
            } => {
                let key = qualified_key(&record.alias, &record.namespace)?;
                let Some(existing) = self.records.get(&key) else {
                    return Ok(RegistryResult::NotFound);
                };
                check_version(existing, expected_version)?;
                if existing.protocol_version == 0 || existing.recovery_pubkey_hex.is_none() {
                    return Ok(RegistryResult::LegacyRecord);
                }
                record.protocol_version = 2;
                record.version = expected_version + 1;
                record
                    .recovery_pubkey_hex
                    .clone_from(&existing.recovery_pubkey_hex);
                if record.pubkey_hex == existing.pubkey_hex
                    || record.pubkey_hex
                        == existing
                            .recovery_pubkey_hex
                            .as_deref()
                            .expect("recovery key was checked above")
                    || record.target_address == existing.target_address
                {
                    bail!(
                        "a recuperação exige um novo proprietário distinto da chave de recuperação/endereço .p2pgit"
                    );
                }
                validate_record(&record.alias_record())?;
                let proof = serde_json::json!({
                    "alias": record.alias,
                    "namespace": record.namespace,
                    "target_address": record.target_address,
                    "pubkey_hex": record.pubkey_hex,
                    "recovery_pubkey_hex": record.recovery_pubkey_hex,
                    "expected_version": expected_version,
                });
                verify_operation_signature(
                    existing.recovery_pubkey_hex.as_deref().unwrap(),
                    nonce,
                    "recover",
                    &proof,
                    &recovery_signature,
                )?;
                (key, record, expected_version)
            }
            RegistryAction::Transfer {
                mut record,
                expected_version,
                owner_signature,
                new_owner_signature,
            } => {
                let key = qualified_key(&record.alias, &record.namespace)?;
                let Some(existing) = self.records.get(&key) else {
                    return Ok(RegistryResult::NotFound);
                };
                check_version(existing, expected_version)?;
                record.protocol_version = 2;
                record.version = expected_version + 1;
                record.recovery_pubkey_hex = Some(validate_public_key(
                    record.recovery_pubkey_hex.as_deref().unwrap_or_default(),
                )?);
                if record.pubkey_hex == existing.pubkey_hex
                    || record.recovery_pubkey_hex.as_deref() == Some(&record.pubkey_hex)
                {
                    bail!(
                        "a transferência exige novo proprietário e chave de recuperação distinta"
                    );
                }
                validate_record(&record.alias_record())?;
                let proof = serde_json::json!({
                    "alias": record.alias,
                    "namespace": record.namespace,
                    "target_address": record.target_address,
                    "pubkey_hex": record.pubkey_hex,
                    "recovery_pubkey_hex": record.recovery_pubkey_hex,
                    "expected_version": expected_version,
                });
                let bytes = proof;
                verify_operation_signature(
                    &existing.pubkey_hex,
                    nonce,
                    "transfer",
                    &bytes,
                    &owner_signature,
                )?;
                verify_operation_signature(
                    &record.pubkey_hex,
                    nonce,
                    "transfer",
                    &bytes,
                    &new_owner_signature,
                )?;
                (key, record, expected_version)
            }
            RegistryAction::Resolve { .. } => bail!("ação mutável inválida"),
        };
        if self.records.get(&key).map(|record| record.version) != Some(current_version) {
            return Ok(RegistryResult::StaleVersion {
                current_version: self.records.get(&key).map_or(0, |record| record.version),
            });
        }
        self.records.insert(key, new_record.clone());
        self.save(path)?;
        Ok(RegistryResult::Registered { record: new_record })
    }

    fn resolve(&self, name: &str, namespace: &str) -> anyhow::Result<RegistryResult> {
        let key = resolve_key(name, namespace)?;
        Ok(self
            .records
            .get(&key)
            .map_or(RegistryResult::NotFound, |record| {
                RegistryResult::Resolved {
                    record: record.clone(),
                }
            }))
    }
}

fn check_version(record: &RegistryRecord, expected_version: u64) -> anyhow::Result<()> {
    if record.version != expected_version {
        bail!(
            "stale version: expected {expected_version}, current {}",
            record.version
        );
    }
    Ok(())
}

fn validate_public_key(public_key: &str) -> anyhow::Result<String> {
    let bytes = hex::decode(public_key).map_err(|_| anyhow!("chave pública inválida"))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("chave pública deve ter 64 caracteres hexadecimais"))?;
    let key =
        VerifyingKey::from_bytes(&bytes).map_err(|_| anyhow!("chave pública Ed25519 inválida"))?;
    if key.is_weak() {
        bail!("chave pública fraca (ordem pequena) não é permitida");
    }
    Ok(public_key.to_ascii_lowercase())
}

fn operation_payload(
    nonce: &str,
    operation: &str,
    data: &serde_json::Value,
) -> anyhow::Result<Vec<u8>> {
    Ok(serde_json::to_vec(&serde_json::json!({
        "protocol_version": 2,
        "nonce": nonce,
        "operation": operation,
        "data": data,
    }))?)
}

fn verify_operation_signature(
    public_key: &str,
    nonce: &str,
    operation: &str,
    data: &serde_json::Value,
    signature: &str,
) -> anyhow::Result<()> {
    let payload = operation_payload(nonce, operation, data)?;
    if !RepoIdentity::verify_signature(public_key, &payload, signature) {
        bail!("assinatura de autorização inválida");
    }
    Ok(())
}

fn validate_label(label: &str) -> anyhow::Result<()> {
    if label.is_empty()
        || label.len() > 63
        || !label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        || label.starts_with('-')
        || label.ends_with('-')
    {
        bail!("nome inválido: use letras minúsculas, números e hífens (1 a 63 caracteres)");
    }
    Ok(())
}

fn validate_namespace(namespace: &str) -> anyhow::Result<String> {
    let namespace = namespace.to_ascii_lowercase();
    if namespace.len() > 253 {
        bail!("namespace excede 253 caracteres");
    }
    for label in namespace.split('.') {
        validate_label(label)?;
    }
    Ok(namespace)
}

fn qualified_key(alias: &str, namespace: &str) -> anyhow::Result<String> {
    validate_label(alias)?;
    let namespace = validate_namespace(namespace)?;
    Ok(format!("{alias}.{namespace}"))
}

fn resolve_key(name: &str, namespace: &str) -> anyhow::Result<String> {
    let normalized = name.trim().to_ascii_lowercase();
    if let Some((alias, supplied_namespace)) = normalized.split_once('.') {
        return qualified_key(alias, supplied_namespace);
    }
    qualified_key(&normalized, namespace)
}

fn validate_record(record: &AliasRecord) -> anyhow::Result<()> {
    if record.alias != record.alias.to_ascii_lowercase()
        || record.namespace != record.namespace.to_ascii_lowercase()
    {
        bail!("o nome e namespace devem estar normalizados em letras minúsculas");
    }
    qualified_key(&record.alias, &record.namespace)?;
    if !record.is_valid() {
        bail!("assinatura do registro inválida");
    }
    let key = RepoIdentity::verify_address(&record.target_address)?;
    if hex::encode(key.to_bytes()) != record.pubkey_hex {
        bail!("o endereço não corresponde à chave pública do registro");
    }
    Ok(())
}

fn new_nonce() -> String {
    let mut bytes = [0_u8; 32];
    rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

impl RegistryResponse {
    fn sign(
        nonce: String,
        result: RegistryResult,
        identity: &RepoIdentity,
    ) -> anyhow::Result<Self> {
        let signer_pubkey_hex = identity.public_key_hex.clone();
        let payload = SignedResponsePayload {
            protocol_version: 2,
            nonce: &nonce,
            result: &result,
            signer_pubkey_hex: &signer_pubkey_hex,
        };
        let signature = identity.sign_data(&serde_json::to_vec(&payload)?)?;
        Ok(Self {
            protocol_version: 2,
            nonce,
            result,
            signer_pubkey_hex,
            signature,
        })
    }

    fn verify(&self, expected_pubkey: &str, expected_nonce: &str) -> anyhow::Result<()> {
        if self.protocol_version != 2 {
            bail!("versão do protocolo do registry não suportada");
        }
        if self.nonce != expected_nonce {
            bail!("resposta do registry não corresponde a esta solicitação");
        }
        if self.signer_pubkey_hex != expected_pubkey {
            bail!("chave pública do registry não corresponde à chave configurada");
        }
        let payload = SignedResponsePayload {
            protocol_version: self.protocol_version,
            nonce: &self.nonce,
            result: &self.result,
            signer_pubkey_hex: &self.signer_pubkey_hex,
        };
        if !RepoIdentity::verify_signature(
            &self.signer_pubkey_hex,
            &serde_json::to_vec(&payload)?,
            &self.signature,
        ) {
            bail!("assinatura da resposta do registry inválida");
        }
        Ok(())
    }
}

async fn read_frame<S: AsyncRead + Unpin>(stream: &mut S) -> anyhow::Result<Vec<u8>> {
    let mut frame = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        let count = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk)).await??;
        if count == 0 {
            bail!("conexão encerrada antes do fim da mensagem");
        }
        let newline = chunk[..count].iter().position(|byte| *byte == b'\n');
        let used = newline.unwrap_or(count);
        if frame.len() + used > MAX_FRAME_BYTES {
            bail!("mensagem excede o limite de {MAX_FRAME_BYTES} bytes");
        }
        frame.extend_from_slice(&chunk[..used]);
        if newline.is_some() {
            return Ok(frame);
        }
    }
}

async fn write_frame<S: AsyncWrite + Unpin, T: Serialize + Sync>(
    stream: &mut S,
    value: &T,
) -> anyhow::Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_FRAME_BYTES {
        bail!("resposta excede o limite do protocolo");
    }
    bytes.push(b'\n');
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(&bytes)).await??;
    Ok(())
}

async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    store: Arc<Mutex<RegistryState>>,
    identity: &RepoIdentity,
) -> anyhow::Result<()> {
    let frame = tokio::time::timeout(IO_TIMEOUT, read_frame(&mut stream)).await??;
    let request: RegistryRequest = serde_json::from_slice(&frame)?;
    if request.protocol_version != 2 {
        bail!("versão do protocolo do registry não suportada");
    }
    if request.nonce.len() != 64 || !request.nonce.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("nonce inválido");
    }

    let nonce = request.nonce.clone();
    let result = {
        let store = store.lock().await;
        match request.action {
            action @ (RegistryAction::Reserve { .. }
            | RegistryAction::SetRecovery { .. }
            | RegistryAction::Recover { .. }
            | RegistryAction::Transfer { .. }) => match store.mutate(&nonce, action) {
                Ok(result) => result,
                Err(error) => {
                    tracing::warn!(error = %error, "registry mutation rejected");
                    RegistryResult::Rejected {
                        message: if error.to_string().starts_with("stale version") {
                            "stale version".into()
                        } else {
                            "registro recusado pelo registry".into()
                        },
                    }
                }
            },
            RegistryAction::Resolve { name, namespace } => match store.resolve(&name, &namespace) {
                Ok(result) => result,
                Err(error) => {
                    tracing::warn!(error = %error, "registry resolve rejected");
                    RegistryResult::Rejected {
                        message: "nome não encontrado ou registro inválido".into(),
                    }
                }
            },
        }
    };

    let response = RegistryResponse::sign(request.nonce, result, identity)?;
    write_frame(&mut stream, &response).await?;
    Ok(())
}

#[cfg(test)]
async fn serve_listener(
    listener: TcpListener,
    store_path: PathBuf,
    identity: RepoIdentity,
    tls_acceptor: Option<TlsAcceptor>,
) -> anyhow::Result<()> {
    serve_listener_until(
        listener,
        store_path,
        identity,
        tls_acceptor,
        std::future::pending(),
    )
    .await
}

async fn serve_listener_until<F>(
    listener: TcpListener,
    store_path: PathBuf,
    identity: RepoIdentity,
    tls_acceptor: Option<TlsAcceptor>,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: std::future::Future<Output = ()>,
{
    let store = Arc::new(Mutex::new(RegistryState::new(store_path)));
    let identity = Arc::new(identity.into_transient_signer()?);
    let permits = Arc::new(Semaphore::new(128));
    let mut connections = tokio::task::JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        let accepted = tokio::select! {
            () = &mut shutdown => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
            result = listener.accept() => match result {
                Ok(accepted) => accepted,
                Err(error) => {
                    eprintln!("[registry] accept falhou: {error}");
                    continue;
                }
            },
        };
        let (stream, _) = accepted;
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let store = Arc::clone(&store);
        let identity = Arc::clone(&identity);
        let tls_acceptor = tls_acceptor.clone();
        connections.spawn(async move {
            let _permit = permit;
            let result = if let Some(acceptor) = tls_acceptor {
                match tokio::time::timeout(IO_TIMEOUT, acceptor.accept(stream)).await {
                    Ok(Ok(stream)) => handle_connection(stream, store, &identity).await,
                    Ok(Err(error)) => Err(error.into()),
                    Err(_) => Err(anyhow!("tempo esgotado durante handshake TLS")),
                }
            } else {
                handle_connection(stream, store, &identity).await
            };
            if let Err(error) = result {
                eprintln!("[registry] solicitação rejeitada: {error}");
            }
        });
    }
    if tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        connections.abort_all();
    }
    Ok(())
}

fn server_tls_config(cert_path: &Path, key_path: &Path) -> anyhow::Result<TlsAcceptor> {
    let certs = CertificateDer::pem_file_iter(cert_path)
        .with_context(|| {
            format!(
                "não foi possível abrir o certificado TLS {}",
                cert_path.display()
            )
        })?
        .collect::<Result<Vec<_>, _>>()
        .context("certificado TLS PEM inválido")?;
    if certs.is_empty() {
        bail!("o arquivo de certificado TLS não contém certificados PEM");
    }

    let key = PrivateKeyDer::from_pem_file(key_path)
        .with_context(|| format!("não foi possível ler a chave TLS {}", key_path.display()))?;
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("certificado e chave TLS não correspondem ou são inválidos")?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

pub async fn serve(
    listen: SocketAddr,
    data_dir: &Path,
    tls_cert: Option<&Path>,
    tls_key: Option<&Path>,
) -> anyhow::Result<()> {
    serve_with_shutdown(listen, data_dir, tls_cert, tls_key, std::future::pending()).await
}

pub async fn serve_with_shutdown<F>(
    listen: SocketAddr,
    data_dir: &Path,
    tls_cert: Option<&Path>,
    tls_key: Option<&Path>,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: std::future::Future<Output = ()>,
{
    if tls_cert.is_some() != tls_key.is_some() {
        bail!("informe --tls-cert e --tls-key juntos");
    }
    if !listen.ip().is_loopback() && tls_cert.is_none() {
        bail!("TLS é obrigatório para escuta não-loopback; informe --tls-cert e --tls-key");
    }
    let tls_acceptor = tls_cert
        .zip(tls_key)
        .map(|(cert, key)| server_tls_config(cert, key))
        .transpose()?;

    crate::safe_path::ensure_no_symlink(data_dir)?;
    crate::fsutil::restrict_directory(data_dir)?;
    crate::safe_path::ensure_no_symlink(data_dir)?;
    let identity = load_or_create_registry_identity(data_dir)?;
    validate_secret_identity(&identity)?;

    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("não foi possível abrir {listen}"))?;
    println!("Registry ouvindo em {}", listener.local_addr()?);
    println!(
        "Chave pública para configurar nos clientes: {}",
        identity.public_key_hex
    );
    println!("Identidade do registry: {}", identity.onion_like_address);
    println!(
        "Transporte: {}",
        if tls_acceptor.is_some() {
            "TLS"
        } else {
            "TCP local (desenvolvimento)"
        }
    );
    serve_listener_until(
        listener,
        data_dir.join("names.json"),
        identity,
        tls_acceptor,
        shutdown,
    )
    .await
}

fn load_or_create_registry_identity(data_dir: &Path) -> anyhow::Result<RepoIdentity> {
    let identity_path = data_dir.join("registry-identity.json");
    let store_path = data_dir.join("names.json");
    let _lock = lock_store(&store_path)?;
    let identity = if identity_path.exists() {
        crate::fsutil::read_private_json(&identity_path)?
    } else {
        let identity = RepoIdentity::generate(None);
        let encoded = zeroize::Zeroizing::new(serde_json::to_vec_pretty(&identity)?);
        atomic_write(&identity_path, &encoded)?;
        restrict_owner_readwrite(&identity_path)?;
        identity
    };
    Ok(identity)
}

fn registry_host(address: &str) -> anyhow::Result<&str> {
    let address = address.trim();
    if let Some(rest) = address.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| anyhow!("endereço do registry inválido"))?;
        return Ok(&rest[..end]);
    }
    address
        .rsplit_once(':')
        .map(|(host, _)| host)
        .filter(|host| !host.is_empty())
        .ok_or_else(|| anyhow!("endereço do registry deve ser host:porta"))
}

fn is_loopback_registry(address: &str) -> bool {
    if let Ok(socket) = SocketAddr::from_str(address) {
        return socket.ip().is_loopback();
    }
    registry_host(address).is_ok_and(|host| {
        host.eq_ignore_ascii_case("localhost")
            || host.to_ascii_lowercase().ends_with(".localhost")
            || IpAddr::from_str(host).is_ok_and(|ip| ip.is_loopback())
    })
}

fn client_tls_config(ca_file: Option<&Path>) -> anyhow::Result<rustls::ClientConfig> {
    let mut roots: rustls::RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    if let Some(ca_file) = ca_file {
        let certs = CertificateDer::pem_file_iter(ca_file)
            .with_context(|| {
                format!(
                    "não foi possível abrir o certificado/CA {}",
                    ca_file.display()
                )
            })?
            .collect::<Result<Vec<_>, _>>()
            .context("certificado/CA PEM inválido")?;
        if certs.is_empty() {
            bail!("o arquivo --registry-ca não contém certificados PEM");
        }
        for cert in certs {
            roots
                .add(cert)
                .context("não foi possível adicionar certificado/CA às raízes confiáveis")?;
        }
    }
    Ok(rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth())
}

async fn request(
    address: &str,
    expected_registry_key: &str,
    ca_file: Option<&Path>,
    force_tls: bool,
    action: RegistryAction,
) -> anyhow::Result<RegistryResult> {
    request_with_nonce(
        address,
        expected_registry_key,
        ca_file,
        force_tls,
        action,
        new_nonce(),
    )
    .await
}

async fn request_with_nonce(
    address: &str,
    expected_registry_key: &str,
    ca_file: Option<&Path>,
    force_tls: bool,
    action: RegistryAction,
    nonce: String,
) -> anyhow::Result<RegistryResult> {
    request_with_transport(
        address,
        expected_registry_key,
        ca_file,
        force_tls || !is_loopback_registry(address),
        action,
        nonce,
    )
    .await
}

async fn request_with_transport(
    address: &str,
    expected_registry_key: &str,
    ca_file: Option<&Path>,
    use_tls: bool,
    action: RegistryAction,
    nonce: String,
) -> anyhow::Result<RegistryResult> {
    let registry_key = hex::decode(expected_registry_key)
        .map_err(|_| anyhow!("chave pública do registry inválida"))?;
    if registry_key.len() != 32 {
        bail!("a chave pública do registry deve ter 64 caracteres hexadecimais");
    }
    let request = RegistryRequest {
        protocol_version: 2,
        nonce: nonce.clone(),
        action,
    };
    let stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(address))
        .await
        .map_err(|_| anyhow!("tempo esgotado conectando ao registry"))?
        .with_context(|| format!("falha de rede conectando ao registry {address}"))?;
    stream.set_nodelay(true)?;
    let frame = if use_tls {
        let host = registry_host(address)?;
        let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| anyhow!("nome do host do registry inválido para TLS"))?;
        let connector = TlsConnector::from(Arc::new(client_tls_config(ca_file)?));
        let mut stream = tokio::time::timeout(IO_TIMEOUT, connector.connect(server_name, stream))
            .await
            .map_err(|_| anyhow!("tempo esgotado durante handshake TLS"))?
            .context("falha no handshake TLS com o registry; conexão remota exige TLS válido")?;
        write_frame(&mut stream, &request).await?;
        tokio::time::timeout(IO_TIMEOUT, stream.shutdown())
            .await
            .map_err(|_| anyhow!("tempo esgotado encerrando escrita TLS"))??;
        tokio::time::timeout(IO_TIMEOUT, read_frame(&mut stream)).await??
    } else {
        let mut stream = stream;
        write_frame(&mut stream, &request).await?;
        tokio::time::timeout(IO_TIMEOUT, stream.shutdown())
            .await
            .map_err(|_| anyhow!("tempo esgotado encerrando escrita no registry"))??;
        tokio::time::timeout(IO_TIMEOUT, read_frame(&mut stream)).await??
    };
    let response: RegistryResponse = serde_json::from_slice(&frame)?;
    response.verify(expected_registry_key, &nonce)?;
    Ok(response.result)
}

// Parâmetros explícitos espelham o payload assinado enviado ao registry.
#[allow(clippy::too_many_arguments)]
pub async fn register_name(
    address: &str,
    registry_key: &str,
    ca_file: Option<&Path>,
    force_tls: bool,
    identity: &RepoIdentity,
    recovery_identity: &RepoIdentity,
    name: &str,
    namespace: &str,
) -> anyhow::Result<RegistryRecord> {
    let name = name.trim().to_ascii_lowercase();
    let namespace = validate_namespace(namespace)?;
    validate_label(&name)?;
    validate_secret_identity(identity)?;
    validate_secret_identity(recovery_identity)?;
    let alias = AliasRecord::new(identity, &name, &namespace)?;
    let recovery_pubkey_hex = recovery_identity.public_key_hex.clone();
    let record = RegistryRecord {
        alias: alias.alias,
        namespace: alias.namespace,
        target_address: alias.target_address,
        pubkey_hex: alias.pubkey_hex,
        signature: alias.signature,
        protocol_version: 2,
        recovery_pubkey_hex: Some(recovery_pubkey_hex.clone()),
        version: 1,
    };
    let nonce = new_nonce();
    let proof = serde_json::json!({
        "alias": record.alias,
        "namespace": record.namespace,
        "target_address": record.target_address,
        "pubkey_hex": record.pubkey_hex,
        "recovery_pubkey_hex": recovery_pubkey_hex,
        "expected_version": 0,
    });
    let owner_signature = identity.sign_data(&operation_payload(&nonce, "reserve", &proof)?)?;
    match request_with_nonce(
        address,
        registry_key,
        ca_file,
        force_tls,
        RegistryAction::Reserve {
            record: record.clone(),
            owner_signature,
        },
        nonce,
    )
    .await?
    {
        RegistryResult::Registered { record: registered }
            if registered.alias == record.alias
                && registered.namespace == record.namespace
                && registered.target_address == record.target_address
                && registered.pubkey_hex == record.pubkey_hex
                && registered.recovery_pubkey_hex == record.recovery_pubkey_hex
                && registered.version == 1
                && registered.protocol_version == 2 =>
        {
            validate_record(&registered.alias_record())?;
            Ok(registered)
        }
        RegistryResult::Occupied => bail!("o nome '{name}.{namespace}' já está ocupado"),
        RegistryResult::Registered { .. } => {
            bail!("o registry retornou chaves ou identidade divergentes para a reserva")
        }
        RegistryResult::Rejected { message } => {
            bail!("o registry rejeitou o nome: {message}")
        }
        _ => bail!("resposta inesperada do registry ao registrar nome"),
    }
}

// Parâmetros explícitos espelham o payload assinado enviado ao registry.
#[allow(clippy::too_many_arguments)]
pub async fn set_recovery_key(
    address: &str,
    registry_key: &str,
    ca_file: Option<&Path>,
    force_tls: bool,
    identity: &RepoIdentity,
    name: &str,
    namespace: &str,
    recovery_pubkey_hex: &str,
    expected_version: u64,
) -> anyhow::Result<RegistryRecord> {
    validate_secret_identity(identity)?;
    let nonce = new_nonce();
    let recovery_pubkey_hex = validate_public_key(recovery_pubkey_hex)?;
    let normalized_name = name.trim().to_ascii_lowercase();
    let normalized_namespace = validate_namespace(namespace)?;
    let proof = serde_json::json!({
        "name": normalized_name,
        "namespace": normalized_namespace,
        "recovery_pubkey_hex": recovery_pubkey_hex,
        "expected_version": expected_version,
    });
    let owner_signature =
        identity.sign_data(&operation_payload(&nonce, "set_recovery", &proof)?)?;
    let updated = mutation_result(
        request_with_nonce(
            address,
            registry_key,
            ca_file,
            force_tls,
            RegistryAction::SetRecovery {
                name: normalized_name,
                namespace: normalized_namespace,
                recovery_pubkey_hex: recovery_pubkey_hex.clone(),
                expected_version,
                owner_signature,
            },
            nonce,
        )
        .await?,
    )?;
    validate_updated_record(
        updated,
        expected_version,
        &identity.public_key_hex,
        &identity.onion_like_address,
        Some(&recovery_pubkey_hex),
    )
}

// Parâmetros explícitos espelham o payload assinado enviado ao registry.
#[allow(clippy::too_many_arguments)]
pub async fn recover_name(
    address: &str,
    registry_key: &str,
    ca_file: Option<&Path>,
    force_tls: bool,
    recovery_identity: &RepoIdentity,
    new_identity: &RepoIdentity,
    name: &str,
    namespace: &str,
    expected_version: u64,
) -> anyhow::Result<RegistryRecord> {
    validate_secret_identity(recovery_identity)?;
    validate_secret_identity(new_identity)?;
    let nonce = new_nonce();
    let name = name.trim().to_ascii_lowercase();
    let namespace = validate_namespace(namespace)?;
    let alias = AliasRecord::new(new_identity, &name, &namespace)?;
    let mut record = RegistryRecord::from(alias);
    record.protocol_version = 2;
    record.version = expected_version + 1;
    record.recovery_pubkey_hex = Some(recovery_identity.public_key_hex.clone());
    let proof = serde_json::json!({
        "alias": record.alias,
        "namespace": record.namespace,
        "target_address": record.target_address,
        "pubkey_hex": record.pubkey_hex,
        "recovery_pubkey_hex": record.recovery_pubkey_hex,
        "expected_version": expected_version,
    });
    // The registry fills the already-authorized offline key into the committed record.
    let recovery_signature =
        recovery_identity.sign_data(&operation_payload(&nonce, "recover", &proof)?)?;
    let updated = mutation_result(
        request_with_nonce(
            address,
            registry_key,
            ca_file,
            force_tls,
            RegistryAction::Recover {
                record,
                expected_version,
                recovery_signature,
            },
            nonce,
        )
        .await?,
    )?;
    validate_updated_record(
        updated,
        expected_version,
        &new_identity.public_key_hex,
        &new_identity.onion_like_address,
        Some(&recovery_identity.public_key_hex),
    )
}

// Parâmetros explícitos espelham o payload assinado enviado ao registry.
#[allow(clippy::too_many_arguments)]
pub async fn transfer_name(
    address: &str,
    registry_key: &str,
    ca_file: Option<&Path>,
    force_tls: bool,
    current_owner: &RepoIdentity,
    new_owner: &RepoIdentity,
    recovery_identity: &RepoIdentity,
    name: &str,
    namespace: &str,
    expected_version: u64,
) -> anyhow::Result<RegistryRecord> {
    validate_secret_identity(current_owner)?;
    validate_secret_identity(new_owner)?;
    validate_secret_identity(recovery_identity)?;
    let nonce = new_nonce();
    let name = name.trim().to_ascii_lowercase();
    let namespace = validate_namespace(namespace)?;
    let alias = AliasRecord::new(new_owner, &name, &namespace)?;
    let mut record = RegistryRecord::from(alias);
    record.protocol_version = 2;
    record.version = expected_version + 1;
    record.recovery_pubkey_hex = Some(recovery_identity.public_key_hex.clone());
    let proof = serde_json::json!({
        "alias": record.alias,
        "namespace": record.namespace,
        "target_address": record.target_address,
        "pubkey_hex": record.pubkey_hex,
        "recovery_pubkey_hex": record.recovery_pubkey_hex,
        "expected_version": expected_version,
    });
    let payload = operation_payload(&nonce, "transfer", &proof)?;
    let owner_signature = current_owner.sign_data(&payload)?;
    let new_owner_signature = new_owner.sign_data(&payload)?;
    let updated = mutation_result(
        request_with_nonce(
            address,
            registry_key,
            ca_file,
            force_tls,
            RegistryAction::Transfer {
                record,
                expected_version,
                owner_signature,
                new_owner_signature,
            },
            nonce,
        )
        .await?,
    )?;
    validate_updated_record(
        updated,
        expected_version,
        &new_owner.public_key_hex,
        &new_owner.onion_like_address,
        Some(&recovery_identity.public_key_hex),
    )
}

fn validate_updated_record(
    record: RegistryRecord,
    previous_version: u64,
    expected_owner_key: &str,
    expected_address: &str,
    expected_recovery_key: Option<&str>,
) -> anyhow::Result<RegistryRecord> {
    if record.version != previous_version + 1
        || record.protocol_version != 2
        || record.pubkey_hex != expected_owner_key
        || record.target_address != expected_address
        || record.recovery_pubkey_hex.as_deref() != expected_recovery_key
    {
        bail!("chaves, endereço ou versão divergentes na resposta assinada do registry");
    }
    Ok(record)
}

fn mutation_result(result: RegistryResult) -> anyhow::Result<RegistryRecord> {
    match result {
        RegistryResult::Registered { record } => {
            validate_record(&record.alias_record())?;
            Ok(record)
        }
        RegistryResult::StaleVersion { current_version } => {
            bail!("stale version: registry is at version {current_version}; re-resolve before retrying")
        }
        RegistryResult::Occupied => bail!("o nome está ocupado por outra identidade"),
        RegistryResult::LegacyRecord => {
            bail!("registro legado sem chave de recuperação; primeiro associe uma chave com a assinatura do proprietário atual")
        }
        RegistryResult::NotFound => bail!("nome não encontrado no registry"),
        RegistryResult::Rejected { message } => {
            bail!("operação rejeitada pelo registry: {message}")
        }
        RegistryResult::Resolved { .. } => {
            bail!("resposta inesperada do registry para mutação")
        }
    }
}

pub async fn resolve_name(
    address: &str,
    registry_key: &str,
    ca_file: Option<&Path>,
    force_tls: bool,
    name: &str,
    namespace: &str,
) -> anyhow::Result<RegistryRecord> {
    match request(
        address,
        registry_key,
        ca_file,
        force_tls,
        RegistryAction::Resolve {
            name: name.to_string(),
            namespace: namespace.to_string(),
        },
    )
    .await?
    {
        RegistryResult::Resolved { record } => {
            validate_record(&record.alias_record())?;
            Ok(record)
        }
        RegistryResult::NotFound => bail!("nome '{name}' não encontrado"),
        RegistryResult::LegacyRecord => {
            bail!("registro legado sem chave de recuperação; recuperação não está autorizada")
        }
        RegistryResult::StaleVersion { current_version } => {
            bail!("stale version: registry está na versão {current_version}")
        }
        RegistryResult::Rejected { message } => {
            bail!("o registry rejeitou a consulta: {message}")
        }
        _ => bail!("resposta inesperada do registry ao resolver nome"),
    }
}

pub fn default_data_dir() -> PathBuf {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map_or_else(|| PathBuf::from("."), PathBuf::from);
    home.join(".p2pgit").join("registry")
}

pub fn validate_secret_identity(identity: &RepoIdentity) -> anyhow::Result<()> {
    let key = RepoIdentity::verify_address(&identity.onion_like_address)?;
    if hex::encode(key.to_bytes()) != identity.public_key_hex {
        bail!("endereço não corresponde à chave pública");
    }
    let proof = identity.sign_data(b"p2pgit identity check")?;
    if !RepoIdentity::verify_signature(&identity.public_key_hex, b"p2pgit identity check", &proof) {
        bail!("chave privada não corresponde à chave pública");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::DEFAULT_NAMESPACE;
    use rcgen::{CertificateParams, KeyPair, SanType};
    fn scratch() -> PathBuf {
        let mut nonce = [0; 16];
        rng().fill_bytes(&mut nonce);
        let path = std::env::temp_dir().join(format!(
            "p2pgit-names-{}-{}",
            std::process::id(),
            hex::encode(nonce)
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    fn test_tls_files(dir: &Path) -> (PathBuf, PathBuf) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.subject_alt_names.push(SanType::IpAddress(IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        )));
        let cert = params.self_signed(&key).unwrap();
        let cert_path = dir.join("test-cert.pem");
        let key_path = dir.join("test-key.pem");
        fs::write(&cert_path, cert.pem()).unwrap();
        fs::write(&key_path, key.serialize_pem()).unwrap();
        (cert_path, key_path)
    }

    fn signed_reservation(
        owner: &RepoIdentity,
        recovery: &RepoIdentity,
        name: &str,
    ) -> (String, RegistryAction) {
        let alias = AliasRecord::new(owner, name, DEFAULT_NAMESPACE).unwrap();
        let record = RegistryRecord {
            alias: alias.alias,
            namespace: alias.namespace,
            target_address: alias.target_address,
            pubkey_hex: alias.pubkey_hex,
            signature: alias.signature,
            protocol_version: 2,
            recovery_pubkey_hex: Some(recovery.public_key_hex.clone()),
            version: 1,
        };
        let nonce = new_nonce();
        let proof = serde_json::json!({
            "alias": record.alias,
            "namespace": record.namespace,
            "target_address": record.target_address,
            "pubkey_hex": record.pubkey_hex,
            "recovery_pubkey_hex": record.recovery_pubkey_hex,
            "expected_version": 0,
        });
        let signature = owner
            .sign_data(&operation_payload(&nonce, "reserve", &proof).unwrap())
            .unwrap();
        (
            nonce,
            RegistryAction::Reserve {
                record,
                owner_signature: signature,
            },
        )
    }

    fn signed_recovery(
        recovery: &RepoIdentity,
        new_owner: &RepoIdentity,
        name: &str,
        expected_version: u64,
    ) -> (String, RegistryAction) {
        let alias = AliasRecord::new(new_owner, name, DEFAULT_NAMESPACE).unwrap();
        let mut record = RegistryRecord::from(alias);
        record.protocol_version = 2;
        record.version = expected_version + 1;
        record.recovery_pubkey_hex = Some(recovery.public_key_hex.clone());
        let nonce = new_nonce();
        let proof = serde_json::json!({
            "alias": record.alias,
            "namespace": record.namespace,
            "target_address": record.target_address,
            "pubkey_hex": record.pubkey_hex,
            "recovery_pubkey_hex": record.recovery_pubkey_hex,
            "expected_version": expected_version,
        });
        let signature = recovery
            .sign_data(&operation_payload(&nonce, "recover", &proof).unwrap())
            .unwrap();
        (
            nonce,
            RegistryAction::Recover {
                record,
                expected_version,
                recovery_signature: signature,
            },
        )
    }

    fn signed_recovery_update(
        owner: &RepoIdentity,
        recovery: &RepoIdentity,
        name: &str,
        expected_version: u64,
    ) -> (String, RegistryAction) {
        let nonce = new_nonce();
        let proof = serde_json::json!({
            "name": name,
            "namespace": DEFAULT_NAMESPACE,
            "recovery_pubkey_hex": recovery.public_key_hex,
            "expected_version": expected_version,
        });
        let signature = owner
            .sign_data(&operation_payload(&nonce, "set_recovery", &proof).unwrap())
            .unwrap();
        (
            nonce,
            RegistryAction::SetRecovery {
                name: name.to_string(),
                namespace: DEFAULT_NAMESPACE.to_string(),
                recovery_pubkey_hex: recovery.public_key_hex.clone(),
                expected_version,
                owner_signature: signature,
            },
        )
    }

    fn signed_transfer(
        old_owner: &RepoIdentity,
        new_owner: &RepoIdentity,
        recovery: &RepoIdentity,
        name: &str,
        expected_version: u64,
    ) -> (String, RegistryAction) {
        let alias = AliasRecord::new(new_owner, name, DEFAULT_NAMESPACE).unwrap();
        let mut record = RegistryRecord::from(alias);
        record.protocol_version = 2;
        record.version = expected_version + 1;
        record.recovery_pubkey_hex = Some(recovery.public_key_hex.clone());
        let nonce = new_nonce();
        let proof = serde_json::json!({
            "alias": record.alias,
            "namespace": record.namespace,
            "target_address": record.target_address,
            "pubkey_hex": record.pubkey_hex,
            "recovery_pubkey_hex": record.recovery_pubkey_hex,
            "expected_version": expected_version,
        });
        let payload = operation_payload(&nonce, "transfer", &proof).unwrap();
        (
            nonce,
            RegistryAction::Transfer {
                record,
                expected_version,
                owner_signature: old_owner.sign_data(&payload).unwrap(),
                new_owner_signature: new_owner.sign_data(&payload).unwrap(),
            },
        )
    }

    #[test]
    fn rejects_invalid_and_noncanonical_names() {
        assert!(validate_label("valid-name9").is_ok());
        assert!(validate_label("-invalid").is_err());
        assert!(validate_label("Uppercase").is_err());
        assert!(validate_label("name.with.dot").is_err());
        assert_eq!(
            validate_namespace("Open.P2PGIT").unwrap(),
            DEFAULT_NAMESPACE
        );
    }

    #[test]
    fn reservations_are_unique_and_persisted() {
        let dir = scratch();
        let path = dir.join("names.json");
        let first = RepoIdentity::generate(None);
        let other = RepoIdentity::generate(None);
        let mut store = RegistryStore::default();
        let recovery = RepoIdentity::generate(None);
        let (nonce, action) = signed_reservation(&first, &recovery, "project");
        assert!(matches!(
            store.mutate(&nonce, action, &path).unwrap(),
            RegistryResult::Registered { .. }
        ));
        let (nonce, conflict) = signed_reservation(&other, &recovery, "project");
        assert!(matches!(
            store.mutate(&nonce, conflict, &path).unwrap(),
            RegistryResult::Occupied
        ));
        let loaded = RegistryStore::load(&path).unwrap();
        assert!(matches!(
            loaded.resolve("project", DEFAULT_NAMESPACE).unwrap(),
            RegistryResult::Resolved { .. }
        ));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn recovery_requires_registered_offline_signature_and_advances_version() {
        let dir = scratch();
        let path = dir.join("names.json");
        let owner = RepoIdentity::generate(None);
        let recovery = RepoIdentity::generate(None);
        let replacement = RepoIdentity::generate(None);
        let mut store = RegistryStore::default();
        let (nonce, reserve) = signed_reservation(&owner, &recovery, "recoverable");
        store.mutate(&nonce, reserve, &path).unwrap();

        let (nonce, recovery_action) = signed_recovery(&recovery, &replacement, "recoverable", 1);
        let RegistryResult::Registered { record } = store
            .mutate(&nonce, recovery_action.clone(), &path)
            .unwrap()
        else {
            panic!("valid offline recovery should succeed");
        };
        assert_eq!(record.version, 2);
        assert_eq!(record.pubkey_hex, replacement.public_key_hex);
        assert!(store.mutate(&nonce, recovery_action, &path).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn recovery_rejects_recovery_key_as_new_owner_without_changing_persistence() {
        let dir = scratch();
        let path = dir.join("names.json");
        let owner = RepoIdentity::generate(None);
        let recovery = RepoIdentity::generate(None);
        let mut store = RegistryStore::default();
        let (nonce, reserve) = signed_reservation(&owner, &recovery, "recoverable");
        store.mutate(&nonce, reserve, &path).unwrap();
        let persisted_before = fs::read(&path).unwrap();
        let original = RegistryStore::load(&path).unwrap();

        let (nonce, recovery_action) = signed_recovery(&recovery, &recovery, "recoverable", 1);
        assert!(store.mutate(&nonce, recovery_action, &path).is_err());
        assert_eq!(fs::read(&path).unwrap(), persisted_before);
        let reloaded = RegistryStore::load(&path).unwrap();
        assert_eq!(
            serde_json::to_value(reloaded.records).unwrap(),
            serde_json::to_value(original.records).unwrap()
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn recovery_rejects_invalid_signature_and_stale_version() {
        let dir = scratch();
        let path = dir.join("names.json");
        let owner = RepoIdentity::generate(None);
        let recovery = RepoIdentity::generate(None);
        let wrong_recovery = RepoIdentity::generate(None);
        let replacement = RepoIdentity::generate(None);
        let mut store = RegistryStore::default();
        let (nonce, reserve) = signed_reservation(&owner, &recovery, "recoverable");
        store.mutate(&nonce, reserve, &path).unwrap();

        let (nonce, mut bad_action) =
            signed_recovery(&wrong_recovery, &replacement, "recoverable", 1);
        if let RegistryAction::Recover {
            recovery_signature, ..
        } = &mut bad_action
        {
            *recovery_signature = wrong_recovery
                .sign_data(b"not the signed recovery payload")
                .unwrap();
        }
        assert!(store.mutate(&nonce, bad_action, &path).is_err());

        let (nonce, update) =
            signed_recovery_update(&owner, &RepoIdentity::generate(None), "recoverable", 1);
        store.mutate(&nonce, update, &path).unwrap();
        let (nonce, stale) =
            signed_recovery_update(&owner, &RepoIdentity::generate(None), "recoverable", 1);
        assert!(store
            .mutate(&nonce, stale, &path)
            .unwrap_err()
            .to_string()
            .contains("stale version"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn transfer_requires_both_old_and_new_owner_signatures() {
        let dir = scratch();
        let path = dir.join("names.json");
        let owner = RepoIdentity::generate(None);
        let recovery = RepoIdentity::generate(None);
        let new_owner = RepoIdentity::generate(None);
        let mut store = RegistryStore::default();
        let (nonce, reserve) = signed_reservation(&owner, &recovery, "transferable");
        store.mutate(&nonce, reserve, &path).unwrap();

        let (nonce, mut action) = signed_transfer(&owner, &new_owner, &recovery, "transferable", 1);
        if let RegistryAction::Transfer {
            new_owner_signature,
            ..
        } = &mut action
        {
            *new_owner_signature = owner.sign_data(b"missing new owner consent").unwrap();
        }
        assert!(store.mutate(&nonce, action, &path).is_err());

        let (nonce, transfer) = signed_transfer(&owner, &new_owner, &recovery, "transferable", 1);
        let RegistryResult::Registered { record } = store.mutate(&nonce, transfer, &path).unwrap()
        else {
            panic!("both signatures should authorize transfer");
        };
        assert_eq!(record.pubkey_hex, new_owner.public_key_hex);
        assert_eq!(record.version, 2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn legacy_reservations_have_no_recovery_authority_but_owner_can_upgrade() {
        let dir = scratch();
        let path = dir.join("names.json");
        let owner = RepoIdentity::generate(None);
        let alias = AliasRecord::new(&owner, "legacy", DEFAULT_NAMESPACE).unwrap();
        fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "records": { "legacy.open.p2pgit": alias }
            }))
            .unwrap(),
        )
        .unwrap();
        let mut store = RegistryStore::load(&path).unwrap();
        let resolved = store.resolve("legacy", DEFAULT_NAMESPACE).unwrap();
        let RegistryResult::Resolved { record } = resolved else {
            panic!("legacy entry should remain resolvable");
        };
        assert_eq!(record.protocol_version, 0);
        assert!(record.recovery_pubkey_hex.is_none());

        let replacement = RepoIdentity::generate(None);
        let (nonce, recovery) =
            signed_recovery(&replacement, &RepoIdentity::generate(None), "legacy", 0);
        assert!(matches!(
            store.mutate(&nonce, recovery, &path).unwrap(),
            RegistryResult::LegacyRecord
        ));
        let (nonce, set_recovery) = signed_recovery_update(&owner, &replacement, "legacy", 0);
        let RegistryResult::Registered { record } =
            store.mutate(&nonce, set_recovery, &path).unwrap()
        else {
            panic!("the current owner should be able to upgrade a legacy reservation");
        };
        assert_eq!(record.protocol_version, 2);
        assert_eq!(record.version, 1);
        assert_eq!(
            record.recovery_pubkey_hex,
            Some(replacement.public_key_hex.clone())
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_updates_conflict_on_expected_version() {
        let dir = scratch();
        let path = dir.join("names.json");
        let state_a = RegistryState::new(path.clone());
        let state_b = RegistryState::new(path);
        let owner = RepoIdentity::generate(None);
        let original_recovery = RepoIdentity::generate(None);
        let (nonce, reserve) = signed_reservation(&owner, &original_recovery, "race");
        state_a.mutate(&nonce, reserve).unwrap();
        let (nonce_a, update_a) =
            signed_recovery_update(&owner, &RepoIdentity::generate(None), "race", 1);
        let (nonce_b, update_b) =
            signed_recovery_update(&owner, &RepoIdentity::generate(None), "race", 1);
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let a = {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                state_a.mutate(&nonce_a, update_a)
            })
        };
        let b = {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                state_b.mutate(&nonce_b, update_b)
            })
        };
        barrier.wait();
        let results = [a.join().unwrap(), b.join().unwrap()];
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| result
                    .as_ref()
                    .is_err_and(|e| e.to_string().contains("stale version")))
                .count(),
            1
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn independent_registry_identity_initializations_converge() {
        let dir = scratch();
        let barrier = Arc::new(std::sync::Barrier::new(3));
        #[allow(clippy::needless_collect)] // Coleta força o spawn antes do barrier.wait().
        let attempts = (0..2)
            .map(|_| {
                let dir = dir.clone();
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    load_or_create_registry_identity(&dir).unwrap()
                })
            })
            .collect::<Vec<_>>();

        barrier.wait();
        let identities = attempts
            .into_iter()
            .map(|attempt| attempt.join().unwrap())
            .collect::<Vec<_>>();
        let persisted: RepoIdentity =
            crate::fsutil::read_private_json(&dir.join("registry-identity.json")).unwrap();

        assert_eq!(identities[0].public_key_hex, identities[1].public_key_hex);
        assert_eq!(identities[0].private_key_hex, identities[1].private_key_hex);
        assert_eq!(
            identities[0].onion_like_address,
            identities[1].onion_like_address
        );
        assert_eq!(identities[0].public_key_hex, persisted.public_key_hex);
        assert_eq!(identities[0].private_key_hex, persisted.private_key_hex);
        assert_eq!(
            identities[0].onion_like_address,
            persisted.onion_like_address
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn independent_registry_states_serialize_reservations_and_refresh_resolves() {
        let dir = scratch();
        let path = dir.join("names.json");
        let state_a = RegistryState::new(path.clone());
        let state_b = RegistryState::new(path.clone());
        let owner_a = RepoIdentity::generate(None);
        let owner_b = RepoIdentity::generate(None);
        let recovery_a = RepoIdentity::generate(None);
        let recovery_b = RepoIdentity::generate(None);
        let (nonce_a, record_a) = signed_reservation(&owner_a, &recovery_a, "shared");
        let (nonce_b, record_b) = signed_reservation(&owner_b, &recovery_b, "shared");
        let barrier = Arc::new(std::sync::Barrier::new(3));

        let thread_a = {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                state_a.mutate(&nonce_a, record_a)
            })
        };
        let thread_b = {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                state_b.mutate(&nonce_b, record_b)
            })
        };

        barrier.wait();
        let result_a = thread_a.join().unwrap().unwrap();
        let result_b = thread_b.join().unwrap().unwrap();
        assert_eq!(
            usize::from(matches!(&result_a, RegistryResult::Registered { .. }))
                + usize::from(matches!(&result_b, RegistryResult::Registered { .. })),
            1
        );
        assert_eq!(
            usize::from(matches!(&result_a, RegistryResult::Occupied))
                + usize::from(matches!(&result_b, RegistryResult::Occupied)),
            1
        );

        let resolved = RegistryState::new(path)
            .resolve("SHARED", DEFAULT_NAMESPACE)
            .unwrap();
        let RegistryResult::Resolved { record } = resolved else {
            panic!("a reserva vencedora deve estar persistida e resolvível");
        };
        let winner = if matches!(&result_a, RegistryResult::Registered { .. }) {
            owner_a
        } else {
            owner_b
        };
        assert_eq!(record.target_address, winner.onion_like_address);
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn signed_registry_roundtrip_registers_and_resolves() {
        let dir = scratch();
        let identity = RepoIdentity::generate(None);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let key = identity.public_key_hex.clone();
        let store_path = dir.join("names.json");
        let server_identity = identity.clone();
        let server = tokio::spawn(async move {
            let _ = serve_listener(listener, store_path, server_identity, None).await;
        });

        let address = address.to_string();
        let owner_a = RepoIdentity::generate(None);
        let owner_b = RepoIdentity::generate(None);
        let recovery_a = RepoIdentity::generate(None);
        let recovery_b = RepoIdentity::generate(None);
        let (result_a, result_b) = tokio::join!(
            register_name(
                &address,
                &key,
                None,
                false,
                &owner_a,
                &recovery_a,
                "My-Project",
                DEFAULT_NAMESPACE
            ),
            register_name(
                &address,
                &key,
                None,
                false,
                &owner_b,
                &recovery_b,
                "my-project",
                DEFAULT_NAMESPACE
            )
        );
        let (owner, registered) = match (result_a, result_b) {
            (Ok(record), Err(_)) => (&owner_a, record),
            (Err(_), Ok(record)) => (&owner_b, record),
            _ => panic!("a corrida pela mesma reserva deve aceitar exatamente um dono"),
        };
        assert_eq!(registered.alias, "my-project");
        assert!(register_name(
            &address,
            &key,
            None,
            false,
            owner,
            if owner.public_key_hex == owner_a.public_key_hex {
                &recovery_a
            } else {
                &recovery_b
            },
            "my-project",
            DEFAULT_NAMESPACE,
        )
        .await
        .is_ok());
        let resolved = resolve_name(&address, &key, None, false, "my-project", DEFAULT_NAMESPACE)
            .await
            .unwrap();
        assert_eq!(resolved.target_address, owner.onion_like_address);
        assert!(register_name(
            &address,
            &key,
            None,
            false,
            &RepoIdentity::generate(None),
            &RepoIdentity::generate(None),
            "my-project",
            DEFAULT_NAMESPACE,
        )
        .await
        .is_err());
        assert!(resolve_name(
            &address,
            &RepoIdentity::generate(None).public_key_hex,
            None,
            false,
            "my-project",
            DEFAULT_NAMESPACE,
        )
        .await
        .is_err());
        let fqdn = resolve_name(
            &address,
            &key,
            None,
            false,
            "my-project.open.p2pgit",
            DEFAULT_NAMESPACE,
        )
        .await
        .unwrap();
        assert_eq!(fqdn.target_address, owner.onion_like_address);

        server.abort();
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)] // Cenário ponta a ponta: assinatura, recuperação e transferência.
    async fn signed_recovery_and_transfer_protocol_roundtrip() {
        let dir = scratch();
        let registry_identity = RepoIdentity::generate(None);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut address = listener.local_addr().unwrap().to_string();
        let store_path = dir.join("names.json");
        let registry_key = registry_identity.public_key_hex.clone();
        let server = tokio::spawn(serve_listener(
            listener,
            store_path.clone(),
            registry_identity.clone(),
            None,
        ));

        let owner = RepoIdentity::generate(None);
        let recovery = RepoIdentity::generate(None);
        let registered = register_name(
            &address,
            &registry_key,
            None,
            false,
            &owner,
            &recovery,
            "phase-two",
            DEFAULT_NAMESPACE,
        )
        .await
        .unwrap();
        assert_eq!(registered.version, 1);

        let replacement = RepoIdentity::generate(None);
        let wrong_recovery = RepoIdentity::generate(None);
        assert!(recover_name(
            &address,
            &registry_key,
            None,
            false,
            &wrong_recovery,
            &replacement,
            "phase-two",
            DEFAULT_NAMESPACE,
            1,
        )
        .await
        .is_err());
        let recovered = recover_name(
            &address,
            &registry_key,
            None,
            false,
            &recovery,
            &replacement,
            "phase-two",
            DEFAULT_NAMESPACE,
            1,
        )
        .await
        .unwrap();
        assert_eq!(recovered.version, 2);
        assert_eq!(recovered.pubkey_hex, replacement.public_key_hex);

        server.abort();
        let _ = server.await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        address = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(serve_listener(
            listener,
            store_path.clone(),
            registry_identity.clone(),
            None,
        ));
        let persisted_recovery = resolve_name(
            &address,
            &registry_key,
            None,
            false,
            "phase-two",
            DEFAULT_NAMESPACE,
        )
        .await
        .unwrap();
        assert_eq!(persisted_recovery.pubkey_hex, replacement.public_key_hex);
        assert_eq!(
            persisted_recovery.target_address,
            replacement.onion_like_address
        );

        let stale_update = set_recovery_key(
            &address,
            &registry_key,
            None,
            false,
            &owner,
            "phase-two",
            DEFAULT_NAMESPACE,
            &wrong_recovery.public_key_hex,
            1,
        )
        .await
        .unwrap_err();
        assert!(stale_update.to_string().contains("stale version"));

        let new_owner = RepoIdentity::generate(None);
        let new_recovery = RepoIdentity::generate(None);
        let transferred = transfer_name(
            &address,
            &registry_key,
            None,
            false,
            &replacement,
            &new_owner,
            &new_recovery,
            "phase-two",
            DEFAULT_NAMESPACE,
            2,
        )
        .await
        .unwrap();
        assert_eq!(transferred.version, 3);
        assert_eq!(transferred.pubkey_hex, new_owner.public_key_hex);

        server.abort();
        let _ = server.await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        address = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(serve_listener(
            listener,
            store_path,
            registry_identity,
            None,
        ));
        let persisted_transfer = resolve_name(
            &address,
            &registry_key,
            None,
            false,
            "phase-two",
            DEFAULT_NAMESPACE,
        )
        .await
        .unwrap();
        assert_eq!(persisted_transfer.pubkey_hex, new_owner.public_key_hex);
        assert_eq!(
            persisted_transfer.target_address,
            new_owner.onion_like_address
        );

        server.abort();
        let _ = server.await;
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn tls_exchange_accepts_operator_trusted_certificate() {
        let dir = scratch();
        let (cert_path, key_path) = test_tls_files(&dir);
        let acceptor = server_tls_config(&cert_path, &key_path).unwrap();
        let identity = RepoIdentity::generate(None);
        let key = identity.public_key_hex.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(serve_listener(
            listener,
            dir.join("names.json"),
            identity,
            Some(acceptor),
        ));

        let result = request_with_transport(
            &address,
            &key,
            Some(&cert_path),
            true,
            RegistryAction::Resolve {
                name: "missing".to_string(),
                namespace: DEFAULT_NAMESPACE.to_string(),
            },
            new_nonce(),
        )
        .await
        .unwrap();
        assert!(matches!(result, RegistryResult::NotFound));

        server.abort();
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn tls_exchange_rejects_untrusted_certificate() {
        let dir = scratch();
        let (cert_path, key_path) = test_tls_files(&dir);
        let acceptor = server_tls_config(&cert_path, &key_path).unwrap();
        let identity = RepoIdentity::generate(None);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(serve_listener(
            listener,
            dir.join("names.json"),
            identity.clone(),
            Some(acceptor),
        ));

        let result = request_with_transport(
            &address,
            &identity.public_key_hex,
            None,
            true,
            RegistryAction::Resolve {
                name: "missing".to_string(),
                namespace: DEFAULT_NAMESPACE.to_string(),
            },
            new_nonce(),
        )
        .await;
        assert!(result.is_err());

        server.abort();
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn tls_client_does_not_fall_back_to_plaintext() {
        let dir = scratch();
        let identity = RepoIdentity::generate(None);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let store_path = dir.join("names.json");
        let server = tokio::spawn(serve_listener(listener, store_path, identity.clone(), None));

        let result = request_with_transport(
            &address,
            &identity.public_key_hex,
            None,
            true,
            RegistryAction::Resolve {
                name: "missing".to_string(),
                namespace: DEFAULT_NAMESPACE.to_string(),
            },
            new_nonce(),
        )
        .await;
        assert!(result.is_err());

        server.abort();
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn tls_exchange_rejects_hostname_mismatch() {
        let dir = scratch();
        let (cert_path, key_path) = test_tls_files(&dir);
        let acceptor = server_tls_config(&cert_path, &key_path).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = acceptor.accept(stream).await;
        });

        let stream = TcpStream::connect(address).await.unwrap();
        let connector = TlsConnector::from(Arc::new(client_tls_config(Some(&cert_path)).unwrap()));
        let server_name =
            rustls::pki_types::ServerName::try_from("wrong.example".to_string()).unwrap();
        assert!(connector.connect(server_name, stream).await.is_err());

        server.abort();
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn server_refuses_remote_plaintext_and_allows_loopback_plaintext() {
        let dir = scratch();
        let remote = serve(
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
            &dir,
            None,
            None,
        )
        .await;
        assert!(remote
            .unwrap_err()
            .to_string()
            .contains("TLS é obrigatório"));
        let incomplete = serve(
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0),
            &dir,
            Some(Path::new("cert.pem")),
            None,
        )
        .await;
        assert!(incomplete
            .unwrap_err()
            .to_string()
            .contains("--tls-cert e --tls-key juntos"));
        assert!(is_loopback_registry("127.0.0.1:7788"));
        assert!(is_loopback_registry("localhost:7788"));
        assert!(!is_loopback_registry("registry.example:7788"));
        let _ = fs::remove_dir_all(dir);
    }
}
