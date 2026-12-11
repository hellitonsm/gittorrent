mod config;
mod desktop;
mod fsutil;
mod identity;
mod mnemonic;
mod naming;
mod network;
#[cfg(feature = "network")]
mod p2p;
mod profile;
mod provenance;
mod repo;
mod safe_path;
mod sanitizer;
mod service;
mod transaction;
mod trust;
mod worktree;

use anyhow::Context;
use cap_std::fs::Dir;
use clap::{Parser, Subcommand};
use identity::RepoIdentity;
use network::{
    client_download_guard, client_download_guard_at, AliasRecord, AliasRegistry, GuardPolicy,
    DEFAULT_NAMESPACE,
};
use repo::{BinaryManifestEntry, Commit, LinkedRepository, PullRequest};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{IsTerminal, Read, Seek, Write};
use std::path::{Path, PathBuf};
// `warn` só é usado nos caminhos com feature 'network'.
#[cfg_attr(not(feature = "network"), allow(unused_imports))]
use tracing::{info, warn, Level};
use tracing_subscriber::EnvFilter;

const DEFAULT_CLIENT_NAMESPACE: &str = DEFAULT_NAMESPACE;

const IDENTITY_FILE: &str = ".p2pgit/identity.json";
const HEAD_FILE: &str = ".p2pgit/HEAD";
const ALIASES_FILE: &str = ".p2pgit/aliases.json";
const PENDING_RECOVERY_FILE: &str = ".p2pgit/recovery.pending.json";
const BINARIES_FILE: &str = ".binary";
const DEPS_FILE: &str = ".p2pdeps";

/// Inicializa o subscriber de logging com base em `P2PGIT_LOG` ou padrão.
fn init_tracing() {
    let filter = EnvFilter::builder()
        .with_env_var("P2PGIT_LOG")
        .with_default_directive(Level::INFO.into())
        .from_env_lossy();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

#[derive(Parser)]
#[command(
    name = "p2pgit",
    about = "Git descentralizado sobre Torrent/DHT em Rust"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
    /// Aceita automaticamente os avisos de conteúdo suspeito (modo não-interativo)
    #[arg(long, global = true)]
    yes: bool,
    /// Modo estrito: rejeita qualquer conteúdo suspeito, sem perguntar
    #[arg(long, global = true)]
    strict: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Abre a interface gráfica desktop em Go/Fyne.
    Gui,
    /// Gerencia a chave principal local usada pela interface gráfica.
    Profile {
        #[command(subcommand)]
        command: ProfileCommands,
    },
    /// Cria uma nova pasta de repositório com chave derivada do perfil local.
    New { out: PathBuf },
    /// Cria um fork com identidade própria a partir de pasta, commit ou endereço P2P.
    Fork {
        source: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Instalação e execução sob gerenciadores de serviço nativos
    Service {
        #[command(subcommand)]
        command: ServiceCommands,
    },
    /// Serviço central de nomes amigáveis
    Registry {
        #[command(subcommand)]
        command: RegistryCommands,
    },
    /// Configuração e estado do nó servidor
    Server {
        #[command(subcommand)]
        command: ServerCommands,
    },
    /// Cria um repositório, gera chaves e um endereço p2pgit inspirado no formato Tor
    Init {
        #[arg(short, long)]
        alias: Option<String>,
    },
    /// Registra um alias amigável para o endereço do repositório
    RegisterAlias {
        alias: String,
        #[arg(long, default_value = DEFAULT_CLIENT_NAMESPACE)]
        namespace: String,
        /// Nodes bootstrap da DHT (feature 'network'); padrão: ~/.p2pgit/bootstrap.txt
        #[arg(long)]
        bootstrap: Vec<String>,
        /// Multiaddr de relay operado/confiável; pode ser repetida
        #[arg(long = "relay", value_name = "MULTIADDR")]
        relays: Vec<String>,
    },
    /// Cria um commit de código puro (máx 512 KB) assinado com a chave privada
    Commit {
        #[arg(short, long)]
        message: String,
        #[arg(long, default_value_t = false)]
        force_text: bool,
    },
    /// Lista o histórico (HEAD -> raiz) seguindo `parent_hash`
    Log,
    /// Mostra os detalhes de um commit (padrão: HEAD)
    Show {
        /// Prefixo do hash (mínimo 4 caracteres)
        hash: Option<String>,
    },
    /// Restaura o diretório de trabalho em um commit antigo (HEAD detached)
    Checkout {
        /// Prefixo do hash (mínimo 4 caracteres)
        hash: String,
    },
    /// Clona um repositório via endereço .p2pgit, nome, alias ou arquivo local
    Clone {
        target: String,
        #[arg(short, long, default_value = "clone")]
        out: String,
        /// Endereço host:porta do registry central para resolver nomes amigáveis
        #[arg(long, requires = "registry_key")]
        registry: Option<String>,
        /// Chave pública fixada do registry
        #[arg(long, requires = "registry")]
        registry_key: Option<String>,
        /// CA/certificado PEM adicional confiável para TLS do registry remoto
        #[arg(long)]
        registry_ca: Option<PathBuf>,
        /// Usa TLS também para registry em loopback
        #[arg(long)]
        registry_tls: bool,
        /// Nodes bootstrap da DHT (feature 'network'); padrão: ~/.p2pgit/bootstrap.txt
        #[arg(long)]
        bootstrap: Vec<String>,
        /// Multiaddr de relay operado/confiável; pode ser repetida
        #[arg(long = "relay", value_name = "MULTIADDR")]
        relays: Vec<String>,
        /// Profundidade de dependências `.p2pdeps` a montar (padrão: 1)
        #[arg(long, default_value_t = 1)]
        depth: u32,
    },
    /// Cria um Pull Request assinado para o repositório original (se recusado, vira Fork)
    CreatePr {
        target_address: String,
        #[arg(short, long)]
        out: Option<String>,
        /// Nodes bootstrap da DHT (feature 'network'); publica o PR na rede
        #[arg(long)]
        bootstrap: Vec<String>,
        /// Multiaddr de relay operado/confiável; pode ser repetida
        #[arg(long = "relay", value_name = "MULTIADDR")]
        relays: Vec<String>,
    },
    /// Verifica a assinatura de um PR e re-assina o merge com a chave original
    ApprovePr { pr_file: String },
    /// Lista os PRs recebidos para este repositório (validando cada assinatura)
    ListPrs {
        /// Nodes bootstrap da DHT (feature 'network'); consulta o índice de PRs
        #[arg(long)]
        bootstrap: Vec<String>,
        /// Multiaddr de relay operado/confiável; pode ser repetida
        #[arg(long = "relay", value_name = "MULTIADDR")]
        relays: Vec<String>,
        /// Cursor estável de paginação: retoma após este `pr_id` ordenado
        /// (use o `next_cursor` da página anterior; padrão: primeira página)
        #[arg(long)]
        after: Option<String>,
        /// Máximo de IDs do índice a processar nesta página (limitado ao teto interno; padrão 256)
        #[arg(long, default_value_t = 256)]
        limit: usize,
    },
    /// Mostra o endereço, a chave pública e o estado atual do repositório
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Valida um endereço .p2pgit ou um arquivo de commit
    Verify {
        target: String,
        /// Endereço do proprietário esperado, comparado à chave do signatário.
        #[arg(long)]
        owner: Option<String>,
        /// Exige a cadeia completa em uma pasta, bundle ou objeto local.
        #[arg(long)]
        chain: bool,
    },
    /// Exporta o HEAD e todos os ancestrais assinados para um arquivo portátil.
    Export {
        #[arg(long)]
        out: PathBuf,
    },
    /// Valida MD5/SHA-256 de um arquivo; sem MD5 explícito, lê `.binary`
    CheckBinary {
        file: String,
        /// MD5 explícito; se omitido, usa `.binary` para o arquivo
        expected_md5: Option<String>,
        #[arg(long)]
        expected_sha256: Option<String>,
    },
    /// Adiciona um arquivo binário ao manifesto '.binary' (MD5/SHA-256 + infohash opcional)
    AddBinary {
        file: String,
        #[arg(long)]
        description: Option<String>,
        /// `BitTorrent` infohash (40 hex) para busca/download via rede
        #[arg(long)]
        torrent_infohash: Option<String>,
    },
    /// Busca na rede `BitTorrent` os binários referenciados no `.binary` (via magnet) e valida
    FetchBinaries {
        /// Diretório de destino dos downloads (padrão: `binaries`)
        #[arg(long, default_value = "binaries")]
        out_dir: String,
    },
    /// Adiciona uma dependência `.p2pdeps` (repositório linkado fixado por hash)
    AddDep {
        /// Endereço `.p2pgit` ou alias do repositório dependente
        target: String,
        /// Hash completo (64 hex) do commit fixado; default: HEAD atual do alvo na DHT
        #[arg(long)]
        pin: Option<String>,
        /// Caminho de montagem relativo (ex: deps/crypto)
        #[arg(long)]
        mount: String,
        /// Nome da dependência (default: último segmento do mount)
        #[arg(long)]
        name: Option<String>,
        /// Nodes bootstrap da DHT (feature 'network'); padrão: ~/.p2pgit/bootstrap.txt
        #[arg(long)]
        bootstrap: Vec<String>,
        /// Multiaddr de relay operado/confiável; pode ser repetida
        #[arg(long = "relay", value_name = "MULTIADDR")]
        relays: Vec<String>,
    },
    /// Inicia um nó DHT Kademlia (requer a feature 'network')
    #[cfg(feature = "network")]
    Daemon {
        #[arg(long)]
        bootstrap: Vec<String>,
        /// Multiaddr de relay operado/confiável; pode ser repetida
        #[arg(long = "relay", value_name = "MULTIADDR")]
        relays: Vec<String>,
    },
}

#[derive(Subcommand)]
enum ProfileCommands {
    Create {
        #[arg(long, hide = true)]
        encrypt: bool,
    },
    /// Protege a chave principal de um perfil antigo sem alterar a identidade.
    Protect,
    /// Protege a chave de um repositório antigo no diretório atual.
    ProtectRepository,
    Status,
    Unlock,
    /// Gera 24 palavras sem persistir uma chave (JSON privado na saída padrão).
    Generate {
        #[arg(long, hide = true)]
        raw: bool,
    },
    /// Restaura a chave a partir de JSON com mnemonic e password pela entrada padrão.
    Restore {
        #[arg(long, hide = true)]
        raw: bool,
    },
    /// Mostra as palavras da chave existente (senha pela entrada padrão).
    Mnemonic {
        #[arg(long, hide = true)]
        raw: bool,
    },
    /// Exporta uma cópia do perfil, preservando sua criptografia.
    Export {
        #[arg(long)]
        out: PathBuf,
    },
    /// Valida e normaliza as 24 palavras recebidas pela entrada padrão.
    CheckWords {
        #[arg(long, hide = true)]
        raw: bool,
    },
    /// Salva as palavras recebidas pela entrada padrão em um arquivo privado.
    SaveWords {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, hide = true)]
        raw: bool,
    },
}

#[derive(Subcommand)]
enum ServiceCommands {
    /// Grava configuração privada para um registry ou daemon
    Configure {
        #[arg(value_enum)]
        kind: ServiceKindArg,
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        working_dir: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        listen: Option<std::net::SocketAddr>,
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        #[arg(long)]
        tls_key: Option<PathBuf>,
        #[arg(long)]
        bootstrap: Vec<String>,
        #[arg(long = "relay", value_name = "MULTIADDR")]
        relays: Vec<String>,
    },
    /// Gera um unit systemd ou um plist launchd para a configuração
    Unit {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, value_enum)]
        format: ServiceUnitFormat,
        #[arg(long)]
        binary: Option<PathBuf>,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Entrada de execução usada pelos gerenciadores de serviço POSIX
    Run {
        #[arg(long)]
        config: PathBuf,
    },
    /// Entrada de execução Windows Service Control Manager
    Host {
        #[arg(long)]
        config: PathBuf,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ServiceKindArg {
    Registry,
    Daemon,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ServiceUnitFormat {
    Systemd,
    Launchd,
}

#[derive(Subcommand)]
enum RegistryCommands {
    /// Inicia o registry central pela rede normal (sem Tor)
    Serve {
        #[arg(long, default_value = "127.0.0.1:7788")]
        listen: std::net::SocketAddr,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Certificado TLS em PEM (obrigatório junto com --tls-key para rede remota)
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        /// Chave privada TLS em PEM
        #[arg(long)]
        tls_key: Option<PathBuf>,
    },
    /// Resolve um nome amigável usando um registry confiável
    Resolve {
        name: String,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        registry_key: String,
        /// CA/certificado PEM adicional confiável para TLS do registry remoto
        #[arg(long)]
        registry_ca: Option<PathBuf>,
        /// Usa TLS também para registry em loopback
        #[arg(long)]
        registry_tls: bool,
        #[arg(long, default_value = DEFAULT_CLIENT_NAMESPACE)]
        namespace: String,
    },
}

#[derive(Subcommand)]
enum ServerCommands {
    /// Gera identidade persistente e reserva um nome no registry
    Setup {
        #[arg(long)]
        registry: String,
        #[arg(long)]
        registry_key: String,
        /// CA/certificado PEM adicional confiável para TLS do registry remoto
        #[arg(long)]
        registry_ca: Option<PathBuf>,
        /// Usa TLS também para registry em loopback
        #[arg(long)]
        registry_tls: bool,
        #[arg(long)]
        name: Option<String>,
        /// Chave de recuperação exportada separadamente; mantenha offline, fora de identity.json.
        #[arg(long, required = true)]
        recovery_key: PathBuf,
        #[arg(long, default_value = DEFAULT_CLIENT_NAMESPACE)]
        namespace: String,
    },
    /// Gera uma chave de recuperação offline separada.
    RecoveryKey {
        #[command(subcommand)]
        command: RecoveryKeyCommands,
    },
    /// Associa ou gira a chave de recuperação com assinatura do proprietário atual.
    SetRecoveryKey {
        #[arg(long)]
        registry: String,
        #[arg(long)]
        registry_key: String,
        #[arg(long)]
        registry_ca: Option<PathBuf>,
        #[arg(long)]
        registry_tls: bool,
        #[arg(long)]
        recovery_key: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = DEFAULT_CLIENT_NAMESPACE)]
        namespace: String,
    },
    /// Recupera o nome registrado com a chave offline em uma identidade nova.
    Recover {
        #[arg(long)]
        registry: String,
        #[arg(long)]
        registry_key: String,
        #[arg(long)]
        registry_ca: Option<PathBuf>,
        #[arg(long)]
        registry_tls: bool,
        #[arg(long)]
        recovery_key: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = DEFAULT_CLIENT_NAMESPACE)]
        namespace: String,
    },
    /// Transfere a reserva com consentimento dos proprietários atual e novo.
    Transfer {
        #[arg(long)]
        registry: String,
        #[arg(long)]
        registry_key: String,
        #[arg(long)]
        registry_ca: Option<PathBuf>,
        #[arg(long)]
        registry_tls: bool,
        #[arg(long)]
        new_identity: PathBuf,
        #[arg(long)]
        recovery_key: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = DEFAULT_CLIENT_NAMESPACE)]
        namespace: String,
    },
    /// Exibe a identidade e o nome registrados neste computador
    Status,
}

#[derive(Subcommand)]
enum RecoveryKeyCommands {
    /// Cria o arquivo privado da chave de recuperação no local indicado.
    Generate {
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ServerConfig {
    name: String,
    namespace: String,
    address: String,
    registry: String,
    registry_key: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PendingRecovery {
    registry: String,
    registry_key: String,
    name: String,
    previous_version: u64,
    previous_address: String,
    recovery_pubkey: String,
    identity: RepoIdentity,
}

impl PendingRecovery {
    fn read(path: &Path) -> anyhow::Result<Option<Self>> {
        match fs::symlink_metadata(path) {
            Ok(meta) => anyhow::ensure!(
                meta.is_file(),
                "o estado de recuperação deve ser um arquivo regular"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        let pending: Self = fsutil::read_private_json(path)?;
        naming::validate_secret_identity(&pending.identity)?;
        Ok(Some(pending))
    }

    fn needs_registry_update(
        &self,
        registry: &str,
        registry_key: &str,
        current: &naming::RegistryRecord,
        recovery: &RepoIdentity,
    ) -> anyhow::Result<bool> {
        anyhow::ensure!(
            self.registry == registry
                && self.registry_key.eq_ignore_ascii_case(registry_key)
                && self.name == current.qualified()
                && self.recovery_pubkey == recovery.public_key_hex,
            "há outra recuperação pendente em {PENDING_RECOVERY_FILE}. Retome com os parâmetros originais."
        );

        if current.version > self.previous_version
            && current.pubkey_hex == self.identity.public_key_hex
            && current.target_address == self.identity.onion_like_address
        {
            return Ok(false);
        }
        anyhow::ensure!(
            current.version == self.previous_version
                && current.target_address == self.previous_address
                && current.recovery_pubkey_hex.as_deref() == Some(self.recovery_pubkey.as_str()),
            "o registro mudou durante a recuperação. A chave pendente foi preservada em {PENDING_RECOVERY_FILE}."
        );
        Ok(true)
    }
}

fn lock_recovery() -> anyhow::Result<fs::File> {
    use cap_fs_ext::OpenOptionsFollowExt;

    let workspace = worktree::open_root(Path::new("."))?;
    let _ = workspace; // opened no-follow; state directory is prepared below
    let root = Path::new(".p2pgit");
    prepare_state_directory(root)?;
    let state =
        worktree::open_existing_root(root)?.context(".p2pgit deve ser um diretório local")?;
    let mut options = cap_std::fs::OpenOptions::new();
    options
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .follow(cap_fs_ext::FollowSymlinks::No);
    let lock = state.open_with("recovery.lock", &options)?.into_std();
    fs2::FileExt::try_lock_exclusive(&lock)
        .context("não foi possível obter o lock de recuperação")?;
    Ok(lock)
}

fn server_identity_path() -> PathBuf {
    PathBuf::from(IDENTITY_FILE)
}

fn server_config_path() -> PathBuf {
    PathBuf::from(".p2pgit/server.json")
}

fn read_server_identity() -> anyhow::Result<RepoIdentity> {
    // Registry updates persist the signing identity; only use standalone keys here.
    let identity = fsutil::read_private_json(Path::new(IDENTITY_FILE))?;
    naming::validate_secret_identity(&identity)?;
    Ok(identity)
}

fn request_server_name(name: Option<String>) -> anyhow::Result<String> {
    if let Some(name) = name {
        return Ok(name);
    }
    if !std::io::stdin().is_terminal() {
        anyhow::bail!("Informe --name em execução não interativa.");
    }
    print!("Escolha um nome fácil para este servidor: ");
    std::io::stdout().flush()?;
    let mut name = String::new();
    std::io::stdin().read_line(&mut name)?;
    let name = name.trim().to_string();
    if name.is_empty() {
        anyhow::bail!("O nome não pode ficar vazio.");
    }
    Ok(name)
}

fn confirm_server_recovery(qualified_name: &str, assume_yes: bool) -> anyhow::Result<()> {
    if assume_yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        anyhow::bail!("recuperação não interativa requer confirmação explícita com --yes");
    }
    let expected = format!("RECOVER {qualified_name}");
    print!("Isso substituirá a identidade online. Digite '{expected}' para confirmar: ");
    std::io::stdout().flush()?;
    let mut confirmation = String::new();
    std::io::stdin().read_line(&mut confirmation)?;
    if confirmation.trim() != expected {
        anyhow::bail!("recuperação cancelada");
    }
    Ok(())
}

async fn setup_server(
    registry: String,
    registry_key: String,
    registry_ca: Option<PathBuf>,
    registry_tls: bool,
    recovery_key_path: PathBuf,
    name: Option<String>,
    namespace: String,
) -> anyhow::Result<()> {
    let directory = Path::new(".p2pgit");
    fs::create_dir_all(directory)?;
    let config_path = server_config_path();
    if config_path.exists() {
        anyhow::bail!(
            "Este computador já tem um servidor configurado. Consulte `p2pgit server status`."
        );
    }

    let identity_path = server_identity_path();
    let identity = if identity_path.exists() {
        read_server_identity()?
    } else {
        let identity = RepoIdentity::generate(None);
        fsutil::atomic_write(&identity_path, &serde_json::to_vec_pretty(&identity)?)?;
        fsutil::restrict_owner_readwrite(&identity_path)?;
        identity
    };
    let root = worktree::open_root(Path::new("."))?;
    let previous = provenance::local_head(&root)?;
    provenance::ensure_origin(&root, &identity, previous.as_ref())?;
    let recovery_identity = read_recovery_identity(&recovery_key_path)?;
    if !Path::new(BINARIES_FILE).exists() {
        fs::write(
            BINARIES_FILE,
            serde_json::to_vec_pretty(&Vec::<BinaryManifestEntry>::new())?,
        )?;
    }
    if !Path::new(DEPS_FILE).exists() {
        fs::write(
            DEPS_FILE,
            serde_json::to_vec_pretty(&Vec::<LinkedRepository>::new())?,
        )?;
    }

    let name = request_server_name(name)?;
    let record = naming::register_name(
        &registry,
        &registry_key,
        registry_ca.as_deref(),
        registry_tls,
        &identity,
        &recovery_identity,
        &name,
        &namespace,
    )
    .await?;
    let mut aliases = AliasRegistry::load(Path::new(ALIASES_FILE))?;
    aliases.insert(record.alias_record())?;
    aliases.save(Path::new(ALIASES_FILE))?;
    let config = ServerConfig {
        name: record.alias.clone(),
        namespace: record.namespace.clone(),
        address: record.target_address.clone(),
        registry,
        registry_key,
    };
    fsutil::atomic_write(&config_path, &serde_json::to_vec_pretty(&config)?)?;
    fsutil::restrict_owner_readwrite(&config_path)?;

    println!("Servidor configurado: {}", record.qualified());
    println!(
        "Endereço p2pgit (formato inspirado no Tor): {}",
        record.target_address
    );
    println!("Chave privada salva em {}", identity_path.display());
    Ok(())
}

/// Resolve a política do guard: --strict vence, depois --yes, e em TTY
/// não-interativo o padrão é negar tudo (segurança em scripts/daemon).
fn resolve_policy(strict: bool, yes: bool) -> GuardPolicy {
    if strict {
        GuardPolicy::DenyAll
    } else if yes {
        GuardPolicy::AllowAllAfterWarning
    } else if std::io::stdin().is_terminal() {
        GuardPolicy::Interactive
    } else {
        GuardPolicy::DenyAll
    }
}

fn read_identity() -> anyhow::Result<RepoIdentity> {
    if !Path::new(IDENTITY_FILE).exists() {
        anyhow::bail!("Repositório não inicializado. Execute 'p2pgit init' primeiro.");
    }
    profile::read_signer(Path::new(IDENTITY_FILE))
}

fn read_recovery_identity(path: &Path) -> anyhow::Result<RepoIdentity> {
    let normalized = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    if normalized.contains("\\.p2pgit\\") || normalized.ends_with("\\.p2pgit") {
        anyhow::bail!("a chave de recuperação deve ficar fora de .p2pgit e da identidade online");
    }
    let recovery: RepoIdentity = fsutil::read_private_json(path).with_context(|| {
        format!(
            "não foi possível ler a chave de recuperação {}",
            path.display()
        )
    })?;
    naming::validate_secret_identity(&recovery)
        .context("chave de recuperação inválida ou sem chave privada")?;
    Ok(recovery)
}

fn generate_recovery_key(path: &Path) -> anyhow::Result<RepoIdentity> {
    let normalized = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    if normalized.contains("\\.p2pgit\\")
        || normalized.ends_with("\\.p2pgit")
        || path == Path::new(IDENTITY_FILE)
    {
        anyhow::bail!("guarde a chave de recuperação fora de .p2pgit, em mídia offline separada");
    }
    let identity = RepoIdentity::generate(None);
    // No-clobber: nunca substituir uma chave de recuperação existente.
    fsutil::write_noclobber(path, &serde_json::to_vec_pretty(&identity)?)?;
    Ok(identity)
}

fn persist_server_update(
    identity: &RepoIdentity,
    record: &naming::RegistryRecord,
    registry: String,
    registry_key: String,
) -> anyhow::Result<()> {
    let root = worktree::open_root(Path::new("."))?;
    prepare_state_directory(Path::new(".p2pgit"))?;
    let _operation_lock = worktree::lock_repository(&root)?;
    provenance::transition_identity(&root, identity)?;
    worktree::write_file(
        &root,
        &server_identity_path(),
        serde_json::to_vec_pretty(identity)?.as_slice(),
    )?;
    fsutil::restrict_owner_readwrite(&server_identity_path())?;
    let mut aliases = AliasRegistry::load(Path::new(ALIASES_FILE))?;
    aliases.insert(record.alias_record())?;
    worktree::write_file(
        &root,
        Path::new(ALIASES_FILE),
        serde_json::to_vec_pretty(&aliases)?.as_slice(),
    )?;
    if worktree::read_existing_file(&root, Path::new(BINARIES_FILE))?.is_none() {
        worktree::write_file(
            &root,
            Path::new(BINARIES_FILE),
            serde_json::to_vec_pretty(&Vec::<BinaryManifestEntry>::new())?.as_slice(),
        )?;
    }
    if worktree::read_existing_file(&root, Path::new(DEPS_FILE))?.is_none() {
        worktree::write_file(
            &root,
            Path::new(DEPS_FILE),
            serde_json::to_vec_pretty(&Vec::<LinkedRepository>::new())?.as_slice(),
        )?;
    }
    let config = ServerConfig {
        name: record.alias.clone(),
        namespace: record.namespace.clone(),
        address: record.target_address.clone(),
        registry,
        registry_key,
    };
    worktree::write_file(
        &root,
        &server_config_path(),
        serde_json::to_vec_pretty(&config)?.as_slice(),
    )?;
    fsutil::restrict_owner_readwrite(&server_config_path())?;
    Ok(())
}

/// Cria um diretório de estado sem seguir symlinks e restringe permissões.
fn prepare_state_directory(path: &Path) -> anyhow::Result<PathBuf> {
    safe_path::ensure_no_symlink(path)?;
    fsutil::restrict_directory(path)?;
    safe_path::ensure_no_symlink(path)?;
    Ok(path.canonicalize()?)
}

fn read_head() -> anyhow::Result<Option<String>> {
    let root = worktree::open_root(Path::new("."))?;
    let Some(file) = worktree::read_existing_file(&root, Path::new(HEAD_FILE))? else {
        return Ok(None);
    };
    let mut raw = String::new();
    file.take(128).read_to_string(&mut raw)?;
    let hash = raw.trim();
    anyhow::ensure!(provenance::valid_hash(hash), "HEAD inválido ou truncado");
    Ok(Some(hash.to_string()))
}

fn require_head() -> anyhow::Result<String> {
    read_head()?
        .ok_or_else(|| anyhow::anyhow!("Nenhum commit local. Execute 'p2pgit commit' primeiro."))
}

fn canonical_check_path(path: &Path) -> PathBuf {
    if let Ok(canonical) = path.canonicalize() {
        return canonical;
    }
    if path.is_absolute() {
        return path.to_path_buf();
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(path)
}

fn path_ends_with_relative(path: &Path, suffix: &str, case_insensitive: bool) -> bool {
    let path_components: Vec<_> = path.components().collect();
    let suffix_components: Vec<_> = Path::new(suffix).components().collect();
    path_components.len() >= suffix_components.len()
        && path_components[path_components.len() - suffix_components.len()..]
            .iter()
            .zip(suffix_components.iter())
            .all(|(file, entry)| {
                if case_insensitive {
                    file.as_os_str().to_string_lossy().to_lowercase()
                        == entry.as_os_str().to_string_lossy().to_lowercase()
                } else {
                    file == entry
                }
            })
}

fn toggled_ascii_case(name: &std::ffi::OsStr) -> Option<String> {
    let name = name.to_string_lossy();
    let mut toggled = String::with_capacity(name.len());
    let mut changed = false;
    for character in name.chars() {
        if !changed && character.is_ascii_alphabetic() {
            toggled.push(if character.is_ascii_lowercase() {
                character.to_ascii_uppercase()
            } else {
                character.to_ascii_lowercase()
            });
            changed = true;
        } else {
            toggled.push(character);
        }
    }
    changed.then_some(toggled)
}

/// Detects case-insensitive resolution by reopening a path component with a
/// different case. Components without ASCII letters (numeric names) are
/// skipped until the first probeable one; that component decides the result,
/// so a case-sensitive directory inside a case-insensitive filesystem is not
/// mistaken for case-insensitive. Differently cased symlinks are ignored:
/// they can alias a case-sensitive path and would otherwise produce a false
/// positive. No file is created or modified by this probe.
fn filesystem_is_case_insensitive(path: &Path) -> bool {
    let Ok(canonical) = path.canonicalize() else {
        return false;
    };
    let mut current = canonical.as_path();
    loop {
        if let Some(name) = current.file_name().and_then(toggled_ascii_case) {
            let mut candidate = current.to_path_buf();
            candidate.set_file_name(name);
            if candidate
                .symlink_metadata()
                .is_ok_and(|meta| meta.file_type().is_symlink())
            {
                return false;
            }
            return candidate
                .canonicalize()
                .is_ok_and(|resolved| resolved == current);
        }
        let Some(parent) = current.parent() else {
            return false;
        };
        if parent.as_os_str().is_empty() || parent == current {
            return false;
        }
        current = parent;
    }
}

/// Um registro de lock só é autoritativo se ainda descrever o arquivo atual.
/// `md5`/`sha256` são `None` quando o registro não exige aquele hash ou quando
/// não foi necessário calculá-lo. `records` já vem filtrado para
/// `status == "ok"`, `file_path` deste binário e `output_path` canônico igual
/// ao arquivo sob verificação.
fn lock_output_matches(
    records: &[&serde_json::Value],
    md5: Option<&str>,
    sha256: Option<&str>,
) -> bool {
    records.iter().any(|record| {
        let md5_ok = record["md5"]
            .as_str()
            .is_none_or(|expected| md5.is_some_and(|actual| actual.eq_ignore_ascii_case(expected)));
        let sha256_ok = record["sha256"]
            .as_str()
            .filter(|expected| !expected.is_empty())
            .is_none_or(|expected| {
                sha256.is_some_and(|actual| actual.eq_ignore_ascii_case(expected))
            });
        md5_ok && sha256_ok
    })
}

fn ambiguous_check_binary_match<'a>(
    file: &Path,
    candidates: &[(u8, &'a BinaryManifestEntry)],
) -> anyhow::Result<Option<&'a BinaryManifestEntry>> {
    anyhow::bail!(
        "manifesto {BINARIES_FILE} é ambíguo para '{}': {}",
        file.display(),
        candidates
            .iter()
            .map(|(_, entry)| entry.file_path.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn find_check_binary_entry<'a>(
    binaries: &'a [BinaryManifestEntry],
    file: &Path,
    repo_root: &Path,
    lock: &[serde_json::Value],
    explicit_md5: bool,
    content: &[u8],
) -> anyhow::Result<Option<&'a BinaryManifestEntry>> {
    if explicit_md5 {
        // An explicitly supplied checksum was valid before manifest association
        // existed. No path-based match may add a SHA-256 constraint to it.
        return Ok(None);
    }
    let file = canonical_check_path(file);
    let repo_root = canonical_check_path(repo_root);
    let case_insensitive = filesystem_is_case_insensitive(&file);

    // Filtra o lock uma única vez para o output real e indexa os registros
    // restantes por `file_path`, evitando um scan completo do lock por entrada
    // do manifesto. Registros sem `file_path` não podem casar com `.binary`.
    let lock_records: Vec<&serde_json::Value> = lock
        .iter()
        .filter(|record| {
            record["status"].as_str() == Some("ok")
                && record["output_path"]
                    .as_str()
                    .is_some_and(|path| canonical_check_path(Path::new(path)) == file)
        })
        .collect();
    let mut lock_by_file_path: HashMap<&str, Vec<&serde_json::Value>> = HashMap::new();
    for record in &lock_records {
        if let Some(file_path) = record["file_path"].as_str() {
            lock_by_file_path.entry(file_path).or_default().push(record);
        }
    }

    // Hashes são independentes e só são calculados se podem decidir algo.
    // `md5` também serve para desempatar ambiguidade; `sha256` só é necessário
    // para validar lock, nunca para resolver sobreposição de caminhos.
    let has_lock_md5 = binaries.iter().any(|binary| {
        lock_by_file_path
            .get(binary.file_path.as_str())
            .is_some_and(|records| {
                records
                    .iter()
                    .any(|record| record["md5"].as_str().is_some())
            })
    });
    let has_lock_sha256 = binaries.iter().any(|binary| {
        lock_by_file_path
            .get(binary.file_path.as_str())
            .is_some_and(|records| {
                records.iter().any(|record| {
                    record["sha256"]
                        .as_str()
                        .is_some_and(|expected| !expected.is_empty())
                })
            })
    });
    let mut md5 = has_lock_md5.then(|| repo::compute_md5_hex(content));
    let sha256 = has_lock_sha256.then(|| repo::compute_sha256_hex(content));

    // Primeiro coletam-se os candidatos, sem exigir hashes. Um manifesto com
    // várias entradas não implica ambiguidade se só um caminho (ou lock) casa.
    let candidates: Vec<(u8, &'a BinaryManifestEntry)> = binaries
        .iter()
        .filter_map(|binary| {
            let mut path_score = 0u8;
            if let Ok(relative) = file.strip_prefix(&repo_root) {
                let binary_path = Path::new(&binary.file_path);
                if canonical_check_path(&repo_root.join("binaries").join(binary_path)) == file {
                    path_score = 80;
                } else if canonical_check_path(&repo_root.join(binary_path)) == file {
                    path_score = 70;
                } else if path_ends_with_relative(relative, &binary.file_path, case_insensitive) {
                    // Manually placed download under a custom output directory.
                    let components =
                        u8::try_from(binary_path.components().count().min(20)).unwrap_or(20);
                    path_score = 40 + components;
                }
            }
            let lock_records = lock_by_file_path
                .get(binary.file_path.as_str())
                .map_or(&[] as &[&serde_json::Value], Vec::as_slice);
            let score = if lock_output_matches(lock_records, md5.as_deref(), sha256.as_deref()) {
                // `fetch-binaries` knows the exact download root and output path.
                100
            } else {
                path_score
            };
            (score > 0).then_some((score, binary))
        })
        .collect();

    // An exact `fetch-binaries` lock record is authoritative and resolves
    // otherwise overlapping layouts.
    let authoritative: Vec<_> = candidates
        .iter()
        .filter(|(score, _)| *score == 100)
        .copied()
        .collect();
    if authoritative.len() == 1 {
        return Ok(Some(authoritative[0].1));
    }
    if authoritative.len() > 1 {
        return ambiguous_check_binary_match(&file, &authoritative);
    }

    // A strong layout match can also be a custom-output match for another
    // entry (e.g. `binaries/bar/foo` is both `bar/foo` in the download layout
    // and `foo` downloaded into `binaries/bar`). Every candidate must be
    // considered together before selecting a single entry.
    if candidates.len() > 1 {
        // The file's own MD5 is the strongest evidence of which entry it is:
        // it resolves collisions when the output was replaced by another
        // binary from the same manifest. Calculate it only now, after finding
        // an actual ambiguity; SHA-256 is not needed for this tie-break.
        let matching_md5 = md5.get_or_insert_with(|| repo::compute_md5_hex(content));
        let matching: Vec<_> = candidates
            .iter()
            .copied()
            .filter(|(_, binary)| binary.md5_hash.eq_ignore_ascii_case(matching_md5))
            .collect();
        if matching.len() == 1 {
            return Ok(Some(matching[0].1));
        }
        if matching.len() > 1 {
            return ambiguous_check_binary_match(&file, &matching);
        }
        return ambiguous_check_binary_match(&file, &candidates);
    }

    Ok(candidates.into_iter().next().map(|(_, binary)| binary))
}

fn verify_check_binary_sha256(
    content: &[u8],
    manifest_sha256: Option<&str>,
    explicit_sha256: Option<&str>,
) -> anyhow::Result<()> {
    if manifest_sha256.is_none() && explicit_sha256.is_none() {
        // MD5-only check: avoid a full extra hashing pass over large binaries.
        return Ok(());
    }
    let actual = repo::compute_sha256_hex(content);
    // An explicit value cannot override a SHA-256 recorded in `.binary`; both must match.
    for expected_sha256 in manifest_sha256.into_iter().chain(explicit_sha256) {
        anyhow::ensure!(
            expected_sha256.len() == 64 && expected_sha256.bytes().all(|b| b.is_ascii_hexdigit()),
            "SHA-256 deve ter 64 caracteres hexadecimais: {expected_sha256}"
        );
        anyhow::ensure!(
            actual.eq_ignore_ascii_case(expected_sha256),
            "SHA-256 não confere! esperado='{expected_sha256}', obtido='{actual}'. Não execute o arquivo."
        );
    }
    Ok(())
}

/// Lê um manifesto JSON (`.binary`, `.p2pdeps`, ...). Arquivo ausente vira
/// lista vazia; JSON corrompido é erro explícito — nunca `unwrap_or_default`,
/// que apagaria o manifesto na próxima gravação. Arquivo presente porém
/// vazio (zero bytes) é JSON inválido, não manifesto ausente.
fn read_manifest<T: serde::de::DeserializeOwned>(path: &str) -> anyhow::Result<Vec<T>> {
    read_manifest_with_limit(path, provenance::MAX_OBJECT_BYTES)
}

/// Locks de `fetch-binaries` podem ser maiores que um objeto: cada registro
/// bem-sucedido repete `output_path`, `md5` e `sha256`.
fn read_fetch_lock(path: &str) -> anyhow::Result<Vec<serde_json::Value>> {
    read_manifest_text(path, provenance::MAX_PROOF_BYTES)?
        .map_or_else(|| Ok(Vec::new()), |raw| decode_fetch_lock(&raw))
}

/// Aceita tanto o formato antigo (array com `output_path` por registro) quanto
/// o formato compacto, que grava `output_dir` uma única vez.
fn decode_fetch_lock(raw: &str) -> anyhow::Result<Vec<serde_json::Value>> {
    if raw.trim_start().starts_with('[') {
        return Ok(serde_json::from_str(raw)?);
    }
    let envelope: serde_json::Value = serde_json::from_str(raw)?;
    let output_dir = envelope["output_dir"]
        .as_str()
        .context("lock de fetch sem output_dir")?;
    let mut results = envelope["results"]
        .as_array()
        .context("lock de fetch sem results")?
        .clone();
    for record in &mut results {
        if record["status"].as_str() == Some("ok") && record["output_path"].is_null() {
            let file_path = record["file_path"].as_str().unwrap_or_default();
            record["output_path"] = serde_json::json!(Path::new(output_dir).join(file_path));
        }
    }
    Ok(results)
}

/// Emite o lock dentro do limite do leitor. Se repetir `output_path` estourar
/// o limite, o diretório é gravado uma vez e reconstruído na leitura.
fn encode_fetch_lock(results: &[serde_json::Value], out_dir: &str) -> anyhow::Result<Vec<u8>> {
    let plain = serde_json::to_vec_pretty(results)?;
    if plain.len() <= provenance::MAX_PROOF_BYTES {
        return Ok(plain);
    }
    let compact: Vec<serde_json::Value> = results
        .iter()
        .map(|record| {
            let mut record = record.clone();
            if record["status"].as_str() == Some("ok") {
                if let Some(object) = record.as_object_mut() {
                    object.remove("output_path");
                }
            }
            record
        })
        .collect();
    let encoded = serde_json::to_vec_pretty(&serde_json::json!({
        "output_dir": out_dir,
        "results": compact,
    }))?;
    anyhow::ensure!(
        encoded.len() <= provenance::MAX_PROOF_BYTES,
        "lock de fetch-binaries excede {} bytes mesmo em formato compacto",
        provenance::MAX_PROOF_BYTES
    );
    Ok(encoded)
}

fn read_manifest_with_limit<T: serde::de::DeserializeOwned>(
    path: &str,
    limit: usize,
) -> anyhow::Result<Vec<T>> {
    parse_manifest(read_manifest_text(path, limit)?)
}

/// Arquivo ausente vira lista vazia; arquivo presente com JSON inválido
/// (inclusive vazio) é erro explícito, nunca tratado como vazio.
fn parse_manifest<T: serde::de::DeserializeOwned>(raw: Option<String>) -> anyhow::Result<Vec<T>> {
    match raw {
        None => Ok(Vec::new()),
        Some(raw) => Ok(serde_json::from_str(&raw)?),
    }
}

fn read_manifest_text(path: &str, limit: usize) -> anyhow::Result<Option<String>> {
    let path = Path::new(path);
    safe_path::ensure_no_symlink(path)?;
    let root = worktree::open_root(Path::new("."))?;
    let Some(file) = worktree::read_existing_file(&root, path)? else {
        return Ok(None);
    };
    Ok(Some(read_manifest_text_file(file, limit)?))
}

fn read_manifest_text_file<R: Read>(file: R, limit: usize) -> anyhow::Result<String> {
    let mut raw = String::new();
    file.take(limit as u64 + 1).read_to_string(&mut raw)?;
    if raw.len() > limit {
        anyhow::bail!("manifesto excede {limit} bytes");
    }
    Ok(raw)
}

/// Lê bytes originais de um arquivo regular sem seguir symlinks.
/// Salva o commit indexado pelo hash COMPLETO e atualiza o HEAD.
///
/// P0 #2: objeto assinado + `HEAD` numa única transação atômica; objeto
/// escrito antes de `HEAD`; `HEAD` última operação; rollback total + recovery.
fn save_commit(root: &Dir, root_path: &Path, commit: &Commit) -> anyhow::Result<String> {
    let hash = commit.compute_hash()?;
    let record_path = commit_record_path(&hash);
    let record_bytes = serde_json::to_vec_pretty(commit)?;
    let ops = vec![
        // Objeto primeiro.
        transaction::Op::write(record_path.to_string_lossy().to_string(), record_bytes),
        // `HEAD` por último (ponto de commit).
        transaction::Op::write(HEAD_FILE, hash.clone().into_bytes()),
    ];
    transaction::apply_transaction(root, root_path, &ops)?;
    Ok(hash)
}

fn commit_record_path(hash: &str) -> PathBuf {
    PathBuf::from(format!(".p2pgit/commit_{hash}.json"))
}

fn write_commit_record(root: &Dir, commit: &Commit, hash: &str) -> anyhow::Result<()> {
    worktree::write_file(
        root,
        &commit_record_path(hash),
        serde_json::to_vec_pretty(commit)?.as_slice(),
    )
}

/// Localiza um commit pelo prefixo do hash (mínimo 4 caracteres).
fn find_commit_file(prefix: &str) -> anyhow::Result<PathBuf> {
    anyhow::ensure!(
        prefix.len() >= 4
            && prefix.len() <= 64
            && prefix
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "Prefixo de hash inválido (4 a 64 caracteres hexadecimais minúsculos)"
    );
    let mut matches = Vec::new();
    for entry in fs::read_dir(".p2pgit")? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(hash) = name
            .strip_prefix("commit_")
            .and_then(|n| n.strip_suffix(".json"))
            .filter(|h| provenance::valid_hash(h) && h.starts_with(prefix))
        {
            matches.push(hash.to_string());
        }
    }
    anyhow::ensure!(
        matches.len() == 1,
        "Hash ausente ou prefixo ambíguo: {prefix}"
    );
    Ok(commit_record_path(&matches[0]))
}

fn load_commit(prefix: &str) -> anyhow::Result<Commit> {
    let path = find_commit_file(prefix)?;
    let name = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .context("nome de commit inválido")?;
    let hash = name
        .strip_prefix("commit_")
        .and_then(|n| n.strip_suffix(".json"))
        .context("nome de commit inválido")?;
    let root = worktree::open_root(Path::new("."))?;
    provenance::load_object(&root, hash)
}

/// Escreve os arquivos do commit no diretório de saída do clone.
fn write_clone(root: &Dir, out_path: &Path, commit: &Commit) -> anyhow::Result<()> {
    write_commit_files(root, commit)?;
    info!(
        "Código verificado e clonado em '{}' ({} arquivo(s)).",
        out_path.display(),
        commit.files.len()
    );
    info!("Commit clonado: {}", commit.compute_hash()?);
    Ok(())
}

/// Ponto de divergência do fork: o primeiro commit da cadeia (andando do HEAD
/// para trás) que NÃO foi assinado por esta identidade — ou seja, o commit do
/// repositório original de onde o fork partiu. `None` se a cadeia inteira é do
/// fork (repo nasceu aqui).
fn fork_point(head: &Commit, ancestry: &[Commit], target_pubkey: &str) -> anyhow::Result<String> {
    let graph = provenance::validate_graph(head, ancestry)?;
    let mut current = head;
    loop {
        if current.author_pubkey == target_pubkey {
            return current.compute_hash();
        }
        let parent = current
            .parent_hash
            .as_ref()
            .context("Destino não é ancestral deste fork")?;
        current = graph[parent];
    }
}

/// Caminhos cujo conteúdo difere entre dois commits (ausência conta como
/// alteração — arquivo adicionado ou removido).
fn changed_paths(a: &Commit, b: &Commit) -> HashSet<String> {
    let mut changed = HashSet::new();
    for (path, content) in &a.files {
        if b.files.get(path) != Some(content) {
            changed.insert(path.clone());
        }
    }
    for path in b.files.keys() {
        if !a.files.contains_key(path) {
            changed.insert(path.clone());
        }
    }
    changed
}

/// Arquivos alterados dos DOIS lados desde `base` com conteúdo final
/// diferente — o caso que exige resolução manual.
fn detect_conflicts(local_head: &Commit, base: &Commit, proposed: &Commit) -> Vec<String> {
    let ours = changed_paths(base, local_head);
    let theirs = changed_paths(base, proposed);
    let mut conflicts: Vec<String> = ours
        .intersection(&theirs)
        .filter(|p| local_head.files.get(*p) != proposed.files.get(*p))
        .cloned()
        .collect();
    conflicts.sort();
    conflicts
}

/// Leitores sincronizam com transações ativas e recuperam pendências antes de
/// expor `HEAD`/objetos: sem isso, um crash após escrever `HEAD` (mas antes de
/// marcar `committed`) faria `log`/`show`/`status`/`export`/`create-pr`
/// publicar um commit que o próximo comando mutante reverteria. O guard é
/// retornado para permanecer ativo durante toda a leitura do chamador.
fn recover_for_readers(root: &Dir, root_path: &Path) -> anyhow::Result<Option<std::fs::File>> {
    loop {
        let read_lock = worktree::lock_repository_read_only(root)?;
        if read_lock.is_some() && !transaction::has_pending(root)? {
            return Ok(read_lock);
        }
        drop(read_lock);
        match worktree::lock_repository(root) {
            Ok(_write_lock) => transaction::recover_pending(root, root_path)?,
            Err(error) => {
                let read_lock = worktree::lock_repository_read_only(root).map_err(|_| error)?;
                anyhow::ensure!(
                    !transaction::has_pending(root)?,
                    "Transação pendente requer acesso de escrita para recuperação"
                );
                return Ok(read_lock);
            }
        }
        // Release the recovery lock before taking a shared lock on Windows.
        // Recheck under that shared lock in case another writer was interrupted.
    }
}

/// P0 #1: antes de substituir/remover arquivos, compara a árvore de trabalho
/// com o `HEAD` atual e recusa conflitos com alterações locais ou arquivos
/// não rastreados.
///
/// Conflito quando um caminho que o `checkout` vai sobrescrever/remover:
/// - tem conteúdo local diferente do `HEAD` (alteração local);
/// - é arquivo não rastreado (não existe no `HEAD`) que seria sobrescrito;
/// - está ausente localmente mas é rastreado (exclusão local);
/// - ou não pode ser lido com segurança (symlink, hardlink, não-regular).
///
/// `.p2pgit` nunca é tocado; `.binary`/`.p2pdeps` são metadados reservados do
/// repositório comparados semanticamente com o `HEAD` atual. Nenhum arquivo é
/// modificado por esta verificação.
fn checkout_safety(root: &Dir, current: Option<&Commit>, target: &Commit) -> anyhow::Result<()> {
    let mut conflicts: BTreeSet<String> = BTreeSet::new();

    // Caminhos que serão sobrescritos.
    let mut writes: BTreeSet<String> = target.files.keys().cloned().collect();
    writes.insert(BINARIES_FILE.to_string());
    writes.insert(DEPS_FILE.to_string());

    // Caminhos que serão removidos (rastreados no HEAD atual, ausentes no alvo).
    let mut removals: BTreeSet<String> = BTreeSet::new();
    if let Some(cur) = current {
        for path in cur.files.keys() {
            if !target.files.contains_key(path) {
                removals.insert(path.clone());
            }
        }
    }

    for path in &writes {
        match read_working_bytes(root, path) {
            Ok(Some(cur_bytes)) => {
                if !working_matches_head(current, path, &cur_bytes) {
                    conflicts.insert(path.clone());
                }
            }
            Ok(None) => {
                // Caminho não existe localmente. Conflito se é rastreado no
                // HEAD atual (exclusão local que checkout descartaria).
                // Manifesto ausente equivale a lista vazia (`read_manifest`),
                // então ausência só é conflito quando o HEAD tem entradas.
                let tracked = match path.as_str() {
                    BINARIES_FILE => current.is_some_and(|c| !c.external_binaries.is_empty()),
                    DEPS_FILE => current.is_some_and(|c| !c.linked_repos.is_empty()),
                    _ => current.is_some_and(|c| c.files.contains_key(path.as_str())),
                };
                if tracked {
                    conflicts.insert(path.clone());
                }
            }
            Err(_) => {
                // symlink, hardlink, não-regular, diretório no lugar de arquivo...
                conflicts.insert(path.clone());
            }
        }
    }

    for path in &removals {
        match read_working_bytes(root, path) {
            Ok(Some(cur_bytes)) => {
                let baseline = current
                    .and_then(|c| c.files.get(path).map(String::as_bytes).map(<[u8]>::to_vec));
                if baseline.as_deref() != Some(cur_bytes.as_slice()) {
                    conflicts.insert(path.clone());
                }
            }
            // Já removido localmente: a exclusão local seria confirmada/discardada.
            // symlink, hardlink, não-regular, diretório no lugar de arquivo...
            Ok(None) | Err(_) => {
                conflicts.insert(path.clone());
            }
        }
    }

    anyhow::ensure!(
        conflicts.is_empty(),
        "checkout recusado: conflitos com alterações locais ou arquivos não rastreados: {}",
        conflicts.iter().cloned().collect::<Vec<_>>().join(", ")
    );
    Ok(())
}

/// `true` se o conteúdo local em `path` coincide com a versão do `HEAD` atual.
fn working_matches_head(current: Option<&Commit>, path: &str, cur_bytes: &[u8]) -> bool {
    let Some(cur) = current else {
        // Sem HEAD: qualquer arquivo em um caminho sobrescrito é não rastreado.
        return false;
    };
    match path {
        BINARIES_FILE => {
            manifest_semantic_eq::<Vec<BinaryManifestEntry>>(cur_bytes, &cur.external_binaries)
        }
        DEPS_FILE => manifest_semantic_eq::<Vec<LinkedRepository>>(cur_bytes, &cur.linked_repos),
        _ => cur
            .files
            .get(path)
            .is_some_and(|baseline| baseline.as_bytes() == cur_bytes),
    }
}

fn manifest_semantic_eq<T>(cur_bytes: &[u8], baseline: &T) -> bool
where
    T: serde::de::DeserializeOwned + PartialEq,
{
    serde_json::from_slice::<T>(cur_bytes).is_ok_and(|value| &value == baseline)
}

fn read_working_bytes(root: &Dir, path: &str) -> anyhow::Result<Option<Vec<u8>>> {
    match worktree::read_existing_file(root, Path::new(path))? {
        Some(file) => {
            let mut bytes = Vec::new();
            file.take((provenance::MAX_OBJECT_BYTES + 1) as u64)
                .read_to_end(&mut bytes)?;
            anyhow::ensure!(
                bytes.len() <= provenance::MAX_OBJECT_BYTES,
                "arquivo de trabalho excede o limite de leitura"
            );
            Ok(Some(bytes))
        }
        None => Ok(None),
    }
}

/// Merge 3-way trivial por arquivo: para cada caminho, se só um lado mudou
/// desde a base, ganha esse lado; se ambos mudaram igual, tanto faz; se ambos
/// mudaram diferente, é conflito (o chamador já recusou antes).
///
/// Evita o defeito clássico de sobrescrever a árvore do HEAD com a do fork —
/// que reverteria mudanças do autor em arquivos que o fork nem tocou.
fn merge_trees(base: &Commit, ours: &Commit, theirs: &Commit) -> BTreeMap<String, String> {
    let mut merged = BTreeMap::new();
    let mut paths: HashSet<String> = HashSet::new();
    paths.extend(ours.files.keys().cloned());
    paths.extend(base.files.keys().cloned());
    paths.extend(theirs.files.keys().cloned());

    for path in paths {
        let base_v = base.files.get(&path);
        let ours_v = ours.files.get(&path);
        let theirs_v = theirs.files.get(&path);
        let ours_changed = ours_v != base_v;
        let theirs_changed = theirs_v != base_v;
        let chosen = if theirs_changed && !ours_changed {
            theirs_v // só o fork mexeu
        } else {
            ours_v // só nós mexemos, ninguém mexeu, ou os dois igual
        };
        if let Some(content) = chosen {
            merged.insert(path, content.clone());
        }
    }
    merged
}

fn merge_manifest<T: PartialEq + Clone>(
    base: &T,
    ours: &T,
    theirs: &T,
    name: &str,
) -> anyhow::Result<T> {
    anyhow::ensure!(
        ours == base || theirs == base || ours == theirs,
        "Conflito no manifesto {name}; resolva antes de aprovar"
    );
    Ok(if theirs == base {
        ours.clone()
    } else {
        theirs.clone()
    })
}

fn write_commit_files(root: &Dir, commit: &Commit) -> anyhow::Result<()> {
    worktree::preflight_commit(root, commit)?;
    for (path, content) in &commit.files {
        worktree::write_file(root, Path::new(path), content.as_bytes())?;
    }
    Ok(())
}

/// Monta as dependências `.p2pdeps` do commit em `<base>/<mount_path>`.
#[cfg(feature = "network")]
#[derive(Clone, Copy)]
struct MountOptions<'a> {
    bootstrap: &'a [String],
    relays: &'a [String],
    policy: GuardPolicy,
    depth: u32,
    prefix: &'a Path,
}

#[cfg(feature = "network")]
struct MountContext<'a> {
    ancestors: &'a mut HashSet<String>,
    resolved: &'a mut Vec<serde_json::Value>,
}

/// Monta uma dependência resolvida no `mount_path`, sob o lock do próprio
/// repositório montado (o lock do pai não protege o mount).
#[cfg(feature = "network")]
fn mount_resolved_dependency(
    dep: &LinkedRepository,
    root: &Dir,
    root_path: &Path,
    commit: &Commit,
) -> anyhow::Result<(Dir, std::fs::File)> {
    let mount = worktree::open_mount(root, Path::new(&dep.mount_path))?;
    let mount_lock = worktree::lock_repository(&mount)?;
    transaction::recover_pending(&mount, &root_path.join(&dep.mount_path))?;
    network::validate_existing_binaries(commit, Some(&mount))?;
    let hash = commit.compute_hash()?;
    worktree::preflight_file(&mount, Path::new(HEAD_FILE))?;
    worktree::preflight_file(&mount, &commit_record_path(&hash))?;
    write_commit_files(&mount, commit)?;
    save_commit(&mount, &root_path.join(&dep.mount_path), commit)?;
    Ok((mount, mount_lock))
}

#[cfg(feature = "network")]
fn dependency_mount_path(prefix: &Path, dependency_path: &str) -> (PathBuf, String) {
    let mount_path = prefix.join(dependency_path);
    let mount_path_text = mount_path
        .components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    (mount_path, mount_path_text)
}

#[cfg(feature = "network")]
async fn mount_dependencies(
    head: &Commit,
    root: &Dir,
    root_path: &Path,
    options: MountOptions<'_>,
    context: &mut MountContext<'_>,
) -> anyhow::Result<()> {
    if options.depth == 0 {
        return Ok(());
    }
    for dep in &head.linked_repos {
        dep.validate()?;
        let (mount_path, mount_path_text) = dependency_mount_path(options.prefix, &dep.mount_path);
        let canonical_target = RepoIdentity::canonical_address(&dep.target_address_or_alias)
            .unwrap_or_else(|_| dep.target_address_or_alias.clone());
        if context.ancestors.contains(&dep.pinned_commit_hash) {
            context.resolved.push(serde_json::json!({
                "name": dep.name,
                "target": dep.target_address_or_alias,
                "pinned_commit_hash": dep.pinned_commit_hash,
                "mount_path": mount_path_text,
                "status": "skipped",
                "reason": "ciclo de dependências",
            }));
            warn!(
                "[deps] ciclo de dependências em '{}' — ignorado",
                dep.target_address_or_alias
            );
            continue;
        }

        match p2p::fetch_pinned_commit(
            &canonical_target,
            &dep.pinned_commit_hash,
            options.bootstrap,
            options.relays,
            options.policy,
        )
        .await
        {
            Ok((address, commit)) => {
                let mounted = mount_resolved_dependency(dep, root, root_path, &commit);
                let (mount, _mount_lock) = match mounted {
                    Ok(pair) => pair,
                    Err(error) => {
                        context.resolved.push(serde_json::json!({
                            "name": dep.name,
                            "target": dep.target_address_or_alias,
                            "pinned_commit_hash": dep.pinned_commit_hash,
                            "mount_path": mount_path_text,
                            "status": "failed",
                            "reason": format!("{error:#}"),
                        }));
                        warn!("[deps] falha ao montar '{}': {error:#}", dep.name);
                        continue;
                    }
                };
                context.resolved.push(serde_json::json!({
                    "name": dep.name,
                    "target": dep.target_address_or_alias,
                    "address": address,
                    "pinned_commit_hash": dep.pinned_commit_hash,
                    "mount_path": mount_path_text,
                    "status": "ok",
                }));
                info!(
                    "Dependência '{}' montada em '{}' ({} arquivo(s)).",
                    dep.name,
                    dep.mount_path,
                    commit.files.len()
                );
                if options.depth > 1 {
                    let nested_root = root_path.join(&dep.mount_path);
                    context.ancestors.insert(dep.pinned_commit_hash.clone());
                    let nested = Box::pin(mount_dependencies(
                        &commit,
                        &mount,
                        &nested_root,
                        MountOptions {
                            depth: options.depth - 1,
                            prefix: &mount_path,
                            ..options
                        },
                        context,
                    ))
                    .await;
                    context.ancestors.remove(&dep.pinned_commit_hash);
                    nested?;
                }
            }
            Err(e) => {
                context.resolved.push(serde_json::json!({
                    "name": dep.name,
                    "target": dep.target_address_or_alias,
                    "pinned_commit_hash": dep.pinned_commit_hash,
                    "mount_path": mount_path_text,
                    "status": "failed",
                    "reason": e.to_string(),
                }));
                warn!("[deps] falha ao resolver '{}': {}", dep.name, e);
            }
        }
    }
    Ok(())
}

/// Baixa em um diretório temporário e publica somente o arquivo verificado.
async fn download_via_magnet(
    infohash: &str,
    root: &Dir,
    binary: &BinaryManifestEntry,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        infohash.len() == 40 && infohash.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "torrent_infohash inválido para '{}'",
        binary.file_path
    );
    let staging = tempfile::tempdir()?;
    fsutil::restrict_directory(staging.path())?;
    let magnet = repo::magnet_from_infohash(infohash)?;
    let mut cmd = tokio::process::Command::new("aria2c");
    cmd.arg("--dir")
        .arg(staging.path())
        .arg("--select-file=1")
        .arg("--index-out=1=payload")
        .arg("--seed-time=0")
        .arg(magnet)
        .kill_on_drop(true);
    let status = match cmd.status().await {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            anyhow::bail!(
                "cliente de torrent 'aria2c' não encontrado. Instale (ex.: 'sudo apt install aria2') \
                 ou use outro cliente compatível com magnet links."
            );
        }
        Err(e) => return Err(e.into()),
    };
    if !status.success() {
        anyhow::bail!("aria2c falhou com exit code {:?}", status.code());
    }
    let staged = worktree::open_root(staging.path())?;
    let mut file = worktree::read_existing_file(&staged, Path::new("payload"))?
        .context("aria2c não produziu o arquivo esperado")?;
    install_verified_binary(root, binary, &mut file)
}

fn install_verified_binary(
    root: &Dir,
    binary: &BinaryManifestEntry,
    file: &mut (impl std::io::Read + Seek),
) -> anyhow::Result<()> {
    repo::verify_binary(&mut *file, binary).context("integridade do binário falhou")?;
    file.rewind()?;
    worktree::write_file(root, Path::new(&binary.file_path), file)
}

/// Resolve `bootstrap` (padrão `~/.p2pgit/bootstrap.txt`), monta as
/// dependências `.p2pdeps` do clone e grava `.p2pgit/deps.lock`.
#[cfg(feature = "network")]
#[allow(clippy::too_many_arguments)]
async fn mount_cloned_dependencies(
    head: &Commit,
    root: &Dir,
    root_path: &Path,
    bootstrap: &[String],
    relays: &[String],
    policy: GuardPolicy,
    depth: u32,
) -> anyhow::Result<()> {
    if depth == 0 {
        return Ok(());
    }
    let boot = if bootstrap.is_empty() {
        p2p::default_bootstrap()
    } else {
        bootstrap.to_vec()
    };
    let mut ancestors = HashSet::from([head.compute_hash()?]);
    let mut resolved: Vec<serde_json::Value> = Vec::new();
    let mut context = MountContext {
        ancestors: &mut ancestors,
        resolved: &mut resolved,
    };
    mount_dependencies(
        head,
        root,
        root_path,
        MountOptions {
            bootstrap: &boot,
            relays,
            policy,
            depth,
            prefix: Path::new(""),
        },
        &mut context,
    )
    .await?;

    worktree::write_file(
        root,
        Path::new(".p2pgit/deps.lock"),
        serde_json::to_vec_pretty(&resolved)?.as_slice(),
    )?;
    Ok(())
}

fn resolve_target(target: &str) -> anyhow::Result<PathBuf> {
    // 1. É um caminho de arquivo existente?
    let path = PathBuf::from(target);
    if path.exists() {
        return Ok(path);
    }

    // 2. Tenta resolver como alias no registro local.
    let registry = AliasRegistry::load(Path::new(ALIASES_FILE))?;
    if let Some(record) = registry.resolve(target, DEFAULT_CLIENT_NAMESPACE) {
        // No MVP local, procura qualquer commit cujo autor corresponda ao alias.
        let expected_pub = &record.pubkey_hex;
        if let Ok(entries) = fs::read_dir(".p2pgit") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if !name.starts_with("commit_") {
                    continue;
                }
                if let Ok(c) = serde_json::from_str::<Commit>(&fs::read_to_string(entry.path())?) {
                    if &c.author_pubkey == expected_pub {
                        return Ok(entry.path());
                    }
                }
            }
        }
        anyhow::bail!(
            "Alias '{}' -> {} resolvido, mas nenhum commit local desse autor foi encontrado (a DHT ainda não está conectada).",
            target, record.target_address
        );
    }

    // 3. Parece um endereço .p2pgit mas não há upload local.
    if target.ends_with(".p2pgit") {
        let key = RepoIdentity::verify_address(target)?;
        anyhow::bail!(
            "Endereço {} válido (pubkey {}). Aguardando peers na DHT — forneça um arquivo de commit para o MVP local.",
            target,
            hex::encode(key.to_bytes())
        );
    }

    anyhow::bail!("Não foi possível resolver '{target}'. Forneça um arquivo .json de commit ou um alias registrado.")
}

async fn service_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = terminate.recv() => {},
            },
            Err(error) => {
                tracing::warn!(%error, "não foi possível registrar SIGTERM; aguardando Ctrl-C");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(windows)]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
#[allow(clippy::large_stack_frames, clippy::too_many_lines)]
async fn main() -> anyhow::Result<()> {
    init_tracing();
    let cli = Cli::parse();

    match cli.command {
        Commands::Gui => desktop::launch()?,
        Commands::Profile { command } => match command {
            ProfileCommands::Create { .. } => profile::create()?,
            ProfileCommands::Protect => profile::protect()?,
            ProfileCommands::ProtectRepository => {
                let password = profile::new_password()?;
                let root = worktree::open_existing_root(Path::new("."))?
                    .context("Repositório inexistente")?;
                let _lock = worktree::lock_repository(&root)?;
                profile::protect_repository(Path::new(IDENTITY_FILE), &password)?;
            }
            ProfileCommands::Status => profile::status()?,
            ProfileCommands::Generate { raw } => profile::generate_words(raw)?,
            ProfileCommands::Restore { raw } => profile::restore(raw)?,
            ProfileCommands::Mnemonic { raw } => profile::show_words(raw)?,
            ProfileCommands::CheckWords { raw } => profile::check_words(raw)?,
            ProfileCommands::Export { out } => profile::export(&out)?,
            ProfileCommands::SaveWords { out, raw } => profile::save_words(&out, raw)?,
            ProfileCommands::Unlock => {
                profile::unlock()?;
            }
        },
        Commands::New { out } => desktop::create_repository(&out, None)?,
        Commands::Fork { source, out } => {
            let base = desktop::fork_base(&source, &out).await?;
            desktop::create_repository(&out, Some(base))?;
        }
        Commands::Service { command } => match command {
            ServiceCommands::Configure {
                kind,
                config,
                working_dir,
                data_dir,
                listen,
                tls_cert,
                tls_key,
                bootstrap,
                relays,
            } => {
                #[cfg(not(feature = "network"))]
                if matches!(kind, ServiceKindArg::Daemon) {
                    anyhow::bail!(
                        "configure o daemon com um binário compilado com --features network"
                    );
                }
                let kind = match kind {
                    ServiceKindArg::Registry => service::ServiceKind::Registry,
                    ServiceKindArg::Daemon => service::ServiceKind::Daemon,
                };
                let config_data = service::ServiceConfig {
                    version: 1,
                    kind,
                    working_dir,
                    data_dir,
                    listen,
                    tls_cert,
                    tls_key,
                    bootstrap,
                    relays,
                };
                config_data.write_restricted(&config)?;
                println!(
                    "Configuração de serviço privada gravada em {}",
                    config.display()
                );
            }
            ServiceCommands::Unit {
                config,
                format,
                binary,
                output,
            } => {
                let format = match format {
                    ServiceUnitFormat::Systemd => "systemd",
                    ServiceUnitFormat::Launchd => "launchd",
                };
                let binary = binary.unwrap_or(std::env::current_exe()?);
                let unit = service::render_unit(&config, &binary, format)?;
                if let Some(output) = output {
                    fs::write(&output, unit)?;
                    println!("Unit gravado em {}", output.display());
                } else {
                    print!("{unit}");
                }
            }
            ServiceCommands::Run { config } => {
                service::run(&config, service_shutdown_signal()).await?;
            }
            ServiceCommands::Host { config } => {
                #[cfg(windows)]
                service::windows::dispatch(&config)?;
                #[cfg(not(windows))]
                {
                    let _ = config;
                    anyhow::bail!("service host está disponível somente no Windows");
                }
            }
        },
        Commands::Registry { command } => match command {
            RegistryCommands::Serve {
                listen,
                data_dir,
                tls_cert,
                tls_key,
            } => {
                let data_dir = data_dir.unwrap_or_else(naming::default_data_dir);
                naming::serve(listen, &data_dir, tls_cert.as_deref(), tls_key.as_deref()).await?;
            }
            RegistryCommands::Resolve {
                name,
                registry,
                registry_key,
                registry_ca,
                registry_tls,
                namespace,
            } => {
                let record = naming::resolve_name(
                    &registry,
                    &registry_key,
                    registry_ca.as_deref(),
                    registry_tls,
                    &name,
                    &namespace,
                )
                .await?;
                println!("{} -> {}", record.qualified(), record.target_address);
            }
        },
        Commands::Server { command } => match command {
            ServerCommands::Setup {
                registry,
                registry_key,
                registry_ca,
                registry_tls,
                name,
                recovery_key,
                namespace,
            } => {
                setup_server(
                    registry,
                    registry_key,
                    registry_ca,
                    registry_tls,
                    recovery_key,
                    name,
                    namespace,
                )
                .await?;
            }
            ServerCommands::RecoveryKey { command } => match command {
                RecoveryKeyCommands::Generate { out } => {
                    let recovery = generate_recovery_key(&out)?;
                    println!("Chave de recuperação criada em {}", out.display());
                    println!("Chave pública: {}", recovery.public_key_hex);
                    println!("Faça backup offline seguro; não copie a chave privada para o dispositivo servidor.");
                }
            },
            ServerCommands::SetRecoveryKey {
                registry,
                registry_key,
                registry_ca,
                registry_tls,
                recovery_key,
                name,
                namespace,
            } => {
                let identity = read_server_identity()?;
                let recovery = read_recovery_identity(&recovery_key)?;
                let current = naming::resolve_name(
                    &registry,
                    &registry_key,
                    registry_ca.as_deref(),
                    registry_tls,
                    &name,
                    &namespace,
                )
                .await?;
                let updated = naming::set_recovery_key(
                    &registry,
                    &registry_key,
                    registry_ca.as_deref(),
                    registry_tls,
                    &identity,
                    &name,
                    &namespace,
                    &recovery.public_key_hex,
                    current.version,
                )
                .await?;
                persist_server_update(&identity, &updated, registry, registry_key)?;
                println!(
                    "Chave de recuperação associada à versão {}.",
                    updated.version
                );
            }
            ServerCommands::Recover {
                registry,
                registry_key,
                registry_ca,
                registry_tls,
                recovery_key,
                name,
                namespace,
            } => {
                let recovery = read_recovery_identity(&recovery_key)?;
                let _lock = lock_recovery()?;
                let pending_path = Path::new(PENDING_RECOVERY_FILE);
                let current = naming::resolve_name(
                    &registry,
                    &registry_key,
                    registry_ca.as_deref(),
                    registry_tls,
                    &name,
                    &namespace,
                )
                .await?;
                let existing_pending = PendingRecovery::read(pending_path)?;
                let is_retry = existing_pending.is_some();
                let pending = if let Some(pending) = existing_pending {
                    pending
                } else {
                    anyhow::ensure!(
                        current.recovery_pubkey_hex.as_deref()
                            == Some(recovery.public_key_hex.as_str()),
                        "a chave informada não é a chave de recuperação registrada"
                    );
                    confirm_server_recovery(&current.qualified(), cli.yes)?;
                    let pending = PendingRecovery {
                        registry: registry.clone(),
                        registry_key: registry_key.clone(),
                        name: current.qualified(),
                        previous_version: current.version,
                        previous_address: current.target_address.clone(),
                        recovery_pubkey: recovery.public_key_hex.clone(),
                        identity: RepoIdentity::generate(None),
                    };
                    fsutil::atomic_write(pending_path, &serde_json::to_vec(&pending)?)?;
                    pending
                };
                let updated = if pending.needs_registry_update(
                    &registry,
                    &registry_key,
                    &current,
                    &recovery,
                )? {
                    if is_retry {
                        confirm_server_recovery(&current.qualified(), cli.yes)?;
                    }
                    anyhow::ensure!(
                        pending.previous_version < u64::MAX,
                        "o registry atingiu o limite de versões"
                    );
                    naming::recover_name(
                        &registry,
                        &registry_key,
                        registry_ca.as_deref(),
                        registry_tls,
                        &recovery,
                        &pending.identity,
                        &current.alias,
                        &current.namespace,
                        pending.previous_version,
                    )
                    .await
                    .context("repita o mesmo comando para retomar a recuperação pendente")?
                } else {
                    current
                };
                persist_server_update(&pending.identity, &updated, registry, registry_key)
                    .context("repita o mesmo comando para concluir a gravação local")?;
                fs::remove_file(pending_path)?;
                println!("Recuperação concluída: {}", updated.target_address);
                println!("A identidade atual foi substituída; restaure/clone o conteúdo do repositório conforme necessário.");
            }
            ServerCommands::Transfer {
                registry,
                registry_key,
                registry_ca,
                registry_tls,
                new_identity: new_identity_path,
                recovery_key,
                name,
                namespace,
            } => {
                let identity = read_server_identity()?;
                let new_identity: RepoIdentity = fsutil::read_private_json(&new_identity_path)
                    .context("não foi possível ler a nova identidade")?;
                naming::validate_secret_identity(&new_identity)?;
                let recovery = read_recovery_identity(&recovery_key)?;
                let current = naming::resolve_name(
                    &registry,
                    &registry_key,
                    registry_ca.as_deref(),
                    registry_tls,
                    &name,
                    &namespace,
                )
                .await?;
                let updated = naming::transfer_name(
                    &registry,
                    &registry_key,
                    registry_ca.as_deref(),
                    registry_tls,
                    &identity,
                    &new_identity,
                    &recovery,
                    &name,
                    &namespace,
                    current.version,
                )
                .await?;
                persist_server_update(&new_identity, &updated, registry, registry_key)?;
                println!("Transferência concluída para {}.", updated.target_address);
            }
            ServerCommands::Status => {
                let config_path = server_config_path();
                if !config_path.exists() {
                    anyhow::bail!("Nó ainda não configurado. Execute `p2pgit server setup`.");
                }
                let config: ServerConfig = serde_json::from_slice(&fs::read(config_path)?)?;
                let identity = read_server_identity()?;
                if identity.onion_like_address != config.address {
                    anyhow::bail!("a identidade atual não corresponde ao registro do servidor");
                }
                println!("Nome: {}.{}", config.name, config.namespace);
                println!(
                    "Endereço p2pgit (formato inspirado no Tor): {}",
                    config.address
                );
                println!("Registry: {}", config.registry);
            }
        },
        Commands::Init { alias } => {
            if Path::new(IDENTITY_FILE).exists() {
                anyhow::bail!("Já existe um repositório deste diretório.");
            }

            let password = profile::new_password()?;
            let root = worktree::open_root(Path::new("."))?;
            let _operation_lock = worktree::lock_repository(&root)?;
            anyhow::ensure!(
                !Path::new(IDENTITY_FILE).exists(),
                "Já existe uma identidade neste repositório"
            );
            let previous = provenance::local_head(&root)?;
            let id = RepoIdentity::generate(alias.clone());
            let sealed = profile::seal_repository(&id, &password)?;
            provenance::ensure_origin(&root, &id, previous.as_ref())?;
            fs::create_dir_all(".p2pgit")?;
            prepare_state_directory(Path::new(".p2pgit"))?;
            fsutil::atomic_write(Path::new(IDENTITY_FILE), &sealed)?;
            fsutil::restrict_owner_readwrite(Path::new(IDENTITY_FILE))?;

            // Arquivos padrão `.binary` e `.p2pdeps`.
            let default_binaries = previous
                .as_ref()
                .map(|c| c.external_binaries.clone())
                .unwrap_or_default();
            let default_deps = previous
                .as_ref()
                .map(|c| c.linked_repos.clone())
                .unwrap_or_default();
            fs::write(
                BINARIES_FILE,
                serde_json::to_string_pretty(&default_binaries)?,
            )?;
            fs::write(DEPS_FILE, serde_json::to_string_pretty(&default_deps)?)?;

            info!("Repositório inicializado com sucesso!");
            info!("Endereço p2pgit (formato Tor): {}", id.onion_like_address);
            info!("Chave Pública      : {}", id.public_key_hex);
            info!("Chave Privada      : [CIFRADA EM {}]", IDENTITY_FILE);

            if let Some(a) = alias {
                let record = AliasRecord::new(&id, &a, DEFAULT_CLIENT_NAMESPACE)?;
                let mut registry = AliasRegistry::load(Path::new(ALIASES_FILE))?;
                registry.insert(record.clone())?;
                registry.save(Path::new(ALIASES_FILE))?;
                info!(
                    "Alias registrado   : {} -> {}",
                    record.qualified(),
                    record.target_address
                );
            }
        }

        Commands::RegisterAlias {
            alias,
            namespace,
            bootstrap,
            relays,
        } => {
            let id = read_identity()?;
            let record = AliasRecord::new(&id, &alias, &namespace)?;
            let mut registry = AliasRegistry::load(Path::new(ALIASES_FILE))?;
            registry.insert(record.clone())?;
            registry.save(Path::new(ALIASES_FILE))?;

            info!("Registro assinado pronto para propagação na DHT (BEP-44):");
            info!("{}", serde_json::to_string_pretty(&record)?);
            info!("\nSalvo localmente em {}", ALIASES_FILE);

            // Publica o registro mutável assinado na DHT (feature network).
            #[cfg(feature = "network")]
            {
                let boot = if bootstrap.is_empty() {
                    p2p::default_bootstrap()
                } else {
                    bootstrap
                };
                match p2p::publish_alias(&id, &alias, &namespace, &boot, &relays).await {
                    Ok(()) => {}
                    Err(e) => warn!("[DHT] alias não publicado agora: {}", e),
                }
            }
            #[cfg(not(feature = "network"))]
            let _ = (bootstrap, relays);
        }

        Commands::Commit {
            message,
            force_text,
        } => {
            let id = read_identity()?;

            let root_path = Path::new(".");
            let root = worktree::open_root(root_path)?;
            let _operation_lock = worktree::lock_repository(&root)?;
            // P0 #2: recupera transação interrompida antes de ler a árvore.
            transaction::recover_pending(&root, root_path)?;
            let previous = provenance::local_head(&root)?;
            let mut ancestry = match &previous {
                Some(head) => provenance::load_graph(&root, head)?,
                None => Vec::new(),
            };
            let origin = provenance::ensure_origin(&root, &id, previous.as_ref())?;
            // Varredura recursiva do diretório (respeita .p2pgitignore).
            let files =
                tokio::task::spawn_blocking(|| repo::collect_files(Path::new("."))).await??;

            let binaries: Vec<BinaryManifestEntry> = read_manifest(BINARIES_FILE)?;
            let linked_repos: Vec<LinkedRepository> = read_manifest(DEPS_FILE)?;

            let mut commit = Commit::create_signed(
                &id,
                previous.as_ref().map(Commit::compute_hash).transpose()?,
                message,
                files,
                binaries,
                linked_repos,
                force_text,
            )?;

            commit.set_provenance(&id, origin, vec![])?;
            if let Some(previous) = previous {
                ancestry.push(previous);
            }
            provenance::validate_graph(&commit, &ancestry)?;
            worktree::validate_commit_paths(&commit)?;
            let hash = save_commit(&root, root_path, &commit)?;
            info!("Commit criado e assinado! Hash: {}", hash);
            info!(
                "Pronto para semear (seed) via DHT/Torrent: .p2pgit/commit_{}.json",
                &hash[..12]
            );
        }

        Commands::Log => {
            let root_path = Path::new(".");
            let root = worktree::open_root(root_path)?;
            let _reader_lock = recover_for_readers(&root, root_path)?;
            let head = provenance::local_head(&root)?.context("Sem commits")?;
            let ancestry = provenance::load_graph(&root, &head)?;
            let graph = provenance::validate_graph(&head, &ancestry)?;
            let mut pending = vec![head.compute_hash()?];
            let mut visited = HashSet::new();
            while let Some(hash) = pending.pop() {
                if !visited.insert(hash.clone()) {
                    continue;
                }
                let commit = graph[&hash];
                info!(
                    "{}  {}  {}  autor={}",
                    &hash[..12],
                    commit.timestamp,
                    commit.message,
                    commit.author_pubkey
                );
                pending.extend(commit.parents().cloned());
            }
            info!("({} commit(s), cadeia completa validada)", visited.len());
        }

        Commands::Show { hash } => {
            let root_path = Path::new(".");
            let root = worktree::open_root(root_path)?;
            let _reader_lock = recover_for_readers(&root, root_path)?;
            let prefix = match hash {
                Some(h) => h,
                None => require_head()?,
            };
            let commit = load_commit(&prefix)?;
            info!("Hash     : {}", commit.compute_hash()?);
            info!("Autor    : {}", commit.author_pubkey);
            info!("Timestamp: {}", commit.timestamp);
            info!("Mensagem : {}", commit.message);
            info!(
                "Parent   : {}",
                commit.parent_hash.as_deref().unwrap_or("(raiz)")
            );
            info!("Arquivos ({}):", commit.files.len());
            for (path, content) in &commit.files {
                info!("  - {} ({} bytes)", path, content.len());
            }
        }

        Commands::Checkout { hash } => {
            let policy = resolve_policy(cli.strict, cli.yes);

            let root_path = Path::new(".");
            let root = worktree::open_root(root_path)?;
            let _operation_lock = worktree::lock_repository(&root)?;
            // P0 #2: recupera ANTES de resolver/carregar o commit. Um commit
            // gravado por transação interrompida pode ser removido pelo
            // rollback; carregá-lo antes deixaria HEAD apontando para objeto
            // inexistente.
            transaction::recover_pending(&root, root_path)?;

            // Só agora o hash pedido é resolvido e o objeto carregado.
            let commit = load_commit(&hash)?;
            provenance::load_graph(&root, &commit)?;
            // Restaura apenas código assinado e inspecionado.
            client_download_guard(&commit, policy)?;

            // HEAD atual (antes de qualquer mutação) para comparar trabalho local.
            let current = provenance::local_head(&root)?;

            // P0 #1: recusa conflitos com alterações locais ou arquivos não
            // rastreados ANTES de substituir/remover qualquer arquivo.
            checkout_safety(&root, current.as_ref(), &commit)?;

            let full = commit.compute_hash()?;
            let binary_manifest = serde_json::to_string_pretty(&commit.external_binaries)?;
            let deps_manifest = serde_json::to_string_pretty(&commit.linked_repos)?;

            // P0 #2: uma única transação global. Arquivos + manifestos +
            // `.binary`/`.p2pdeps` + `HEAD`. `HEAD` é a última operação.
            let mut ops: Vec<transaction::Op> = Vec::new();

            // Remoções primeiro (arquivos no HEAD atual ausentes no alvo).
            if let Some(previous) = current.as_ref() {
                for path in previous.files.keys() {
                    if !commit.files.contains_key(path)
                        && path != BINARIES_FILE
                        && path != DEPS_FILE
                        && safe_path::validate_relative_path(path).is_ok()
                    {
                        ops.push(transaction::Op::remove(path.clone()));
                    }
                }
            }

            // Arquivos de trabalho do commit. `validate_output_relative_path`
            // mantém a proteção de destino reservado (ex.: `.p2pgitignore`).
            worktree::validate_commit_paths(&commit)?;
            for (path, content) in &commit.files {
                safe_path::validate_output_relative_path(path)?;
                ops.push(transaction::Op::write(
                    path.clone(),
                    content.clone().into_bytes(),
                ));
            }

            // Manifestos. `.binary`/`.p2pdeps` não são validados como caminho
            // de commit; são metadados reservados do repositório.
            ops.push(transaction::Op::write(
                BINARIES_FILE,
                binary_manifest.into_bytes(),
            ));
            ops.push(transaction::Op::write(
                DEPS_FILE,
                deps_manifest.into_bytes(),
            ));

            // `HEAD` por último (ponto de commit).
            ops.push(transaction::Op::write(HEAD_FILE, full.clone().into_bytes()));

            transaction::apply_transaction(&root, root_path, &ops)?;

            info!(
                "Checkout do commit {} concluído (HEAD detached). Trabalho local protegido; operação atômica.",
                &full[..12]
            );
        }

        Commands::Clone {
            target,
            out,
            registry,
            registry_key,
            registry_ca,
            registry_tls,
            bootstrap,
            relays,
            depth,
        } => {
            let policy = resolve_policy(cli.strict, cli.yes);
            let out_path = Path::new(&out);

            // 1. Caminho local simples: commit assinado ou bundle completo.
            if Path::new(&target).exists() {
                let bundle = provenance::read_bundle(Path::new(&target))?;
                let commit = bundle.head.clone();
                let chain = bundle.ancestry.clone();
                client_download_guard_at(&commit, policy, out_path)?;
                let root = worktree::open_root(out_path)?;
                // Lock ANTES da recuperação: um processo concorrente pode ter
                // uma transação viva aqui; sem o lock a trataríamos como
                // interrompida e reverteríamos arquivos/journal dele.
                let _destination_lock = worktree::lock_repository(&root)?;
                transaction::recover_pending(&root, out_path)?;
                prepare_state_directory(&out_path.join(".p2pgit"))?;
                #[cfg(feature = "network")]
                if depth > 0 {
                    worktree::preflight_file(&root, Path::new(".p2pgit/deps.lock"))?;
                }
                write_clone(&root, out_path, &commit)?;
                // Preserve signed origin, complete ancestry, and auxiliary manifests.
                if let Some(origin) = &commit.origin {
                    worktree::write_file(
                        &root,
                        Path::new(".p2pgit/origin.json"),
                        serde_json::to_vec(origin)?.as_slice(),
                    )?;
                }
                for ancestor in &chain {
                    write_commit_record(&root, ancestor, &ancestor.compute_hash()?)?;
                }
                worktree::write_file(
                    &root,
                    Path::new(BINARIES_FILE),
                    serde_json::to_string_pretty(&commit.external_binaries)?.as_bytes(),
                )?;
                worktree::write_file(
                    &root,
                    Path::new(DEPS_FILE),
                    serde_json::to_string_pretty(&commit.linked_repos)?.as_bytes(),
                )?;
                save_commit(&root, out_path, &commit)?;

                // Fase 3: monta dependências (a DHT continua disponível).
                #[cfg(feature = "network")]
                mount_cloned_dependencies(
                    &commit, &root, out_path, &bootstrap, &relays, policy, depth,
                )
                .await?;
                #[cfg(not(feature = "network"))]
                let _ = (depth, relays);
                return Ok(());
            }

            let target = match (registry, registry_key) {
                (Some(registry), Some(registry_key))
                    if RepoIdentity::verify_address(&target).is_err() =>
                {
                    let record = naming::resolve_name(
                        &registry,
                        &registry_key,
                        registry_ca.as_deref(),
                        registry_tls,
                        &target,
                        DEFAULT_CLIENT_NAMESPACE,
                    )
                    .await?;
                    info!(
                        "Nome resolvido: {} -> {}",
                        record.qualified(),
                        record.target_address
                    );
                    record.target_address
                }
                (None, None) => target,
                _ if RepoIdentity::verify_address(&target).is_ok() => target,
                _ => anyhow::bail!(
                    "Informe --registry e --registry-key para resolver um nome amigável."
                ),
            };

            // 2. Feature network: tenta a DHT (endereço .p2pgit ou alias BEP-44).
            //    fetch_commit valida CADA registro com validate_commit_record.
            #[cfg(feature = "network")]
            {
                let boot = if bootstrap.is_empty() {
                    p2p::default_bootstrap()
                } else {
                    bootstrap
                };
                match p2p::fetch_commit(&target, &boot, &relays, policy).await {
                    Ok(fetched) => {
                        // Guard de segurança com base no diretório de saída.
                        client_download_guard_at(&fetched.head, policy, out_path)?;
                        let root = worktree::open_root(out_path)?;
                        // Lock antes da recuperação (mesmo motivo do caminho local).
                        let _destination_lock = worktree::lock_repository(&root)?;
                        transaction::recover_pending(&root, out_path)?;
                        let head_hash = fetched.head.compute_hash()?;
                        worktree::preflight_file(&root, Path::new(HEAD_FILE))?;
                        worktree::preflight_file(&root, &commit_record_path(&head_hash))?;
                        if depth > 0 {
                            worktree::preflight_file(&root, Path::new(".p2pgit/deps.lock"))?;
                        }
                        for commit in &fetched.chain {
                            worktree::preflight_file(
                                &root,
                                &commit_record_path(&commit.compute_hash()?),
                            )?;
                        }
                        write_clone(&root, out_path, &fetched.head)?;
                        for commit in fetched.chain.iter().rev() {
                            write_commit_record(&root, commit, &commit.compute_hash()?)?;
                        }
                        save_commit(&root, out_path, &fetched.head)?;
                        info!(
                            "Clonado da DHT: {} ({} commit(s) no histórico).",
                            fetched.address,
                            fetched.chain.len() + 1
                        );
                        // Fase 3: monta as dependências .p2pdeps (recursivo, com ciclo).
                        mount_cloned_dependencies(
                            &fetched.head,
                            &root,
                            out_path,
                            &boot,
                            &relays,
                            policy,
                            depth,
                        )
                        .await?;
                        return Ok(());
                    }
                    Err(e) => {
                        warn!("[DHT] não foi possível buscar '{}': {}", target, e);
                    }
                }
            }
            #[cfg(not(feature = "network"))]
            let _ = (bootstrap, relays);

            // 3. Fallback local: registro de aliases ou commits locais.
            let commit_path = resolve_target(&target)?;
            let bundle = provenance::read_bundle(&commit_path)?;
            client_download_guard_at(&bundle.head, policy, out_path)?;
            let root = worktree::open_root(out_path)?;
            let _destination_lock = worktree::lock_repository(&root)?;
            // Recupera ANTES de qualquer escrita (como nos outros caminhos),
            // senão o recovery poderia desfazer os arquivos recém-clonados.
            transaction::recover_pending(&root, out_path)?;
            for ancestor in &bundle.ancestry {
                write_commit_record(&root, ancestor, &ancestor.compute_hash()?)?;
            }
            write_clone(&root, out_path, &bundle.head)?;
            save_commit(&root, out_path, &bundle.head)?;
        }

        Commands::CreatePr {
            target_address,
            out,
            bootstrap,
            relays,
        } => {
            let root_path = Path::new(".");
            let root = worktree::open_root(root_path)?;
            let (id, local_target, head, proposed, ancestry) = {
                let _reader_lock = recover_for_readers(&root, root_path)?;
                let id = read_identity()?;
                let registry = AliasRegistry::load(Path::new(ALIASES_FILE))?;
                let local_target = if provenance::address_key(&target_address).is_ok() {
                    Some(target_address.clone())
                } else if let Some(record) =
                    registry.resolve(&target_address, DEFAULT_CLIENT_NAMESPACE)
                {
                    anyhow::ensure!(record.is_valid(), "Alias local inválido");
                    Some(record.target_address.clone())
                } else {
                    None
                };
                let head = require_head()?;
                let proposed = load_commit(&head)?;
                anyhow::ensure!(
                    proposed.author_pubkey == id.public_key_hex && proposed.origin.is_some(),
                    "Faça um commit no fork com o protocolo atual antes de criar o PR"
                );
                let ancestry = provenance::load_graph(&root, &proposed)?;
                (id, local_target, head, proposed, ancestry)
            };
            let target_address = if let Some(target_address) = local_target {
                target_address
            } else {
                #[cfg(feature = "network")]
                {
                    let boot = if bootstrap.is_empty() {
                        p2p::default_bootstrap()
                    } else {
                        bootstrap.clone()
                    };
                    p2p::resolve_target_address(&target_address, &boot, &relays).await?
                }
                #[cfg(not(feature = "network"))]
                anyhow::bail!("Destino não é um endereço ou alias local válido");
            };
            let base = fork_point(
                &proposed,
                &ancestry,
                &provenance::address_key(&target_address)?,
            )?;
            let pr = PullRequest::create(
                &id,
                &target_address,
                proposed,
                head.clone(),
                Some(base),
                ancestry,
            )?;

            let default_out = out.is_none();
            let out_file = out.unwrap_or_else(|| format!(".p2pgit/outbox/pr_{}.json", pr.pr_id));
            let bytes = serde_json::to_vec(&pr)?;
            if default_out {
                worktree::write_file(&root, Path::new(&out_file), bytes.as_slice())?;
            } else {
                fsutil::atomic_write(Path::new(&out_file), &bytes)?;
            }

            info!(
                "Pull Request {} assinado por {}",
                pr.pr_id, id.onion_like_address
            );
            info!("Para: {}", target_address);
            info!("Salvo em: {}", out_file);
            info!("Nota: se o autor original recusar/ignorar, seu repositório permanece como Fork válido.");

            // Fase 4: publica o PR na rede (registro na DHT + gossipsub).
            #[cfg(feature = "network")]
            {
                let boot = if bootstrap.is_empty() {
                    p2p::default_bootstrap()
                } else {
                    bootstrap
                };
                match p2p::resolve_target_address(&target_address, &boot, &relays).await {
                    Ok(address) => match p2p::publish_pr(&address, &pr, &boot, &relays).await {
                        Ok(()) => info!(
                            "PR publicado na rede: registro '{}' + tópico '{}'",
                            p2p::pr_record_key(&address, &pr.pr_id),
                            p2p::pr_topic(&address)
                        ),
                        Err(e) => warn!(
                            "[pr] não foi possível publicar agora: {} (PR salvo localmente)",
                            e
                        ),
                    },
                    Err(e) => warn!(
                        "[pr] alvo não resolvido na DHT ({}); PR salvo apenas localmente",
                        e
                    ),
                }
            }
            #[cfg(not(feature = "network"))]
            let _ = (bootstrap, relays);
        }

        Commands::ApprovePr { pr_file } => {
            let id = read_identity()?;
            let pr: PullRequest =
                provenance::read_json(fs::File::open(&pr_file)?, provenance::MAX_PROOF_BYTES)?;
            anyhow::ensure!(
                pr.target_repo_address == id.onion_like_address,
                "PR destinado a outro repositório"
            );
            pr.validate()?;
            let policy = resolve_policy(cli.strict, cli.yes);
            for object in std::iter::once(&pr.proposed_commit).chain(&pr.ancestry) {
                network::validate_commit_content(object, policy)?;
            }
            client_download_guard(&pr.proposed_commit, policy)?;

            let root_path = Path::new(".");
            let root = worktree::open_root(root_path)?;
            let _operation_lock = worktree::lock_repository(&root)?;
            transaction::recover_pending(&root, root_path)?;
            let current =
                provenance::local_head(&root)?.context("Repositório de destino sem HEAD")?;
            anyhow::ensure!(
                current.author_pubkey == id.public_key_hex,
                "HEAD de destino não pertence ao mantenedor"
            );
            let head_hash = current.compute_hash()?;
            let up_to_date = Some(&head_hash) == pr.base_commit_hash.as_ref();
            if !up_to_date {
                warn!(
                    "Fork desatualizado: base {} vs HEAD atual {} (o original avançou desde então).",
                    pr.base_commit_hash
                        .as_deref()
                        .map_or("desconhecida", |h| &h[..12.min(h.len())]),
                    &head_hash[..12.min(head_hash.len())]
                );
            }
            let ours = provenance::load_graph(&root, &current)?;
            anyhow::ensure!(
                !provenance::contains_ancestor(
                    &current,
                    &ours,
                    &pr.proposed_commit.compute_hash()?
                )?,
                "Este PR já foi integrado"
            );
            let base_hash = pr.base_commit_hash.as_ref().context("PR sem base")?;
            anyhow::ensure!(
                provenance::contains_ancestor(&current, &ours, base_hash)?,
                "Base do PR não pertence ao histórico atual do destino"
            );
            let base = provenance::load_object(&root, base_hash)?;
            let conflicts = detect_conflicts(&current, &base, &pr.proposed_commit);
            anyhow::ensure!(
                conflicts.is_empty(),
                "Conflito de arquivos: {}",
                conflicts.join(", ")
            );
            let merged_files = merge_trees(&base, &current, &pr.proposed_commit);
            let binaries = merge_manifest(
                &base.external_binaries,
                &current.external_binaries,
                &pr.proposed_commit.external_binaries,
                ".binary",
            )?;
            let deps = merge_manifest(
                &base.linked_repos,
                &current.linked_repos,
                &pr.proposed_commit.linked_repos,
                ".p2pdeps",
            )?;
            let origin = provenance::ensure_origin(&root, &id, Some(&current))?;
            let mut merged_commit = Commit::create_signed(
                &id,
                Some(current.compute_hash()?),
                format!(
                    "Merge PR de {}: {}",
                    pr.fork_author_pubkey, pr.proposed_commit.message
                ),
                merged_files,
                binaries,
                deps,
                false,
            )?;
            merged_commit.set_provenance(&id, origin, vec![pr.proposed_commit.compute_hash()?])?;
            let objects: BTreeMap<String, Commit> = ours
                .into_iter()
                .chain(pr.ancestry.iter().cloned())
                .chain([current.clone(), pr.proposed_commit.clone()])
                .map(|c| Ok((c.compute_hash()?, c)))
                .collect::<anyhow::Result<BTreeMap<_, _>>>()?;
            let ancestry: Vec<_> = objects.values().cloned().collect();
            provenance::validate_graph(&merged_commit, &ancestry)?;

            worktree::validate_commit_paths(&merged_commit)?;
            let root = worktree::open_root(Path::new("."))?;
            worktree::preflight_file(&root, Path::new(HEAD_FILE))?;
            worktree::preflight_file(&root, &commit_record_path(&merged_commit.compute_hash()?))?;
            worktree::preflight_commit(&root, &merged_commit)?;
            let hash = merged_commit.compute_hash()?;
            let record = serde_json::to_vec_pretty(&merged_commit)?;
            // Refuse to discard uncommitted tracked contents or manifest edits.
            for (path, content) in &current.files {
                let mut file = worktree::read_existing_file(&root, Path::new(path))?
                    .context("Arquivo local removido sem commit")?;
                let mut bytes = Vec::new();
                std::io::Read::take(&mut file, repo::MAX_COMMIT_SIZE_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)?;
                anyhow::ensure!(
                    bytes == content.as_bytes(),
                    "Alteração local sem commit em {path}"
                );
            }
            let local_bins: Vec<BinaryManifestEntry> = provenance::read_json(
                fs::File::open(BINARIES_FILE)?,
                provenance::MAX_OBJECT_BYTES,
            )?;
            let local_deps: Vec<LinkedRepository> =
                provenance::read_json(fs::File::open(DEPS_FILE)?, provenance::MAX_OBJECT_BYTES)?;
            anyhow::ensure!(
                local_bins == current.external_binaries && local_deps == current.linked_repos,
                "Manifestos locais alterados sem commit"
            );
            for path in merged_commit.files.keys() {
                if !current.files.contains_key(path) {
                    anyhow::ensure!(
                        worktree::read_existing_file(&root, Path::new(path))?.is_none(),
                        "Arquivo local não rastreado seria substituído: {path}"
                    );
                }
            }

            // P0 #2: uma única transação global. Ancestrais + objeto + arquivos
            // + `.binary`/`.p2pdeps` + remoções + `HEAD`. `HEAD` por último.
            let mut ops: Vec<transaction::Op> = Vec::new();
            for (ancestor_hash, ancestor) in &objects {
                ops.push(transaction::Op::write(
                    commit_record_path(ancestor_hash)
                        .to_string_lossy()
                        .to_string(),
                    serde_json::to_vec(ancestor)?,
                ));
            }
            ops.push(transaction::Op::write(
                commit_record_path(&hash).to_string_lossy().to_string(),
                record,
            ));
            for (path, content) in &merged_commit.files {
                ops.push(transaction::Op::write(
                    path.clone(),
                    content.clone().into_bytes(),
                ));
            }
            ops.push(transaction::Op::write(
                BINARIES_FILE,
                serde_json::to_vec(&merged_commit.external_binaries)?,
            ));
            ops.push(transaction::Op::write(
                DEPS_FILE,
                serde_json::to_vec(&merged_commit.linked_repos)?,
            ));
            for path in current
                .files
                .keys()
                .filter(|path| !merged_commit.files.contains_key(*path))
            {
                worktree::preflight_file(&root, Path::new(path))?;
                ops.push(transaction::Op::remove(path.clone()));
            }
            ops.push(transaction::Op::write(HEAD_FILE, hash.clone().into_bytes()));
            transaction::apply_transaction(&root, root_path, &ops)?;
            info!("PR aprovado! Novo commit oficial assinado: {}", hash);
            info!(
                "Merge aplicado ao diretório de trabalho ({} arquivo(s)).",
                merged_commit.files.len()
            );
        }

        Commands::ListPrs {
            bootstrap,
            relays,
            after,
            limit,
        } => {
            let id = read_identity()?;

            // 1. Inbox local (PRs recebidos pelo daemon via gossipsub).
            let inbox: Vec<PullRequest> =
                match fs::read_to_string(Path::new(".p2pgit/inbox-prs.json")) {
                    Ok(raw) => serde_json::from_str(&raw)?,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                    Err(error) => return Err(error.into()),
                };

            // 2. Índice de PRs na DHT (caminho determinístico), paginado.
            // `after` é consumido num dos ramos cfg abaixo; a mensagem de
            // paginação precisa saber se já havia cursor.
            let had_after_cursor = after.is_some();
            #[cfg(feature = "network")]
            let (from_dht, dht_has_more, dht_next_cursor, dht_failed_ids, dht_index_incomplete): (
                Vec<PullRequest>,
                bool,
                Option<String>,
                Vec<String>,
                bool,
            ) = {
                let boot = if bootstrap.is_empty() {
                    p2p::default_bootstrap()
                } else {
                    bootstrap
                };
                match p2p::list_prs_page(
                    &id.onion_like_address,
                    &boot,
                    &relays,
                    after.as_deref(),
                    limit,
                )
                .await
                {
                    Ok(page) => (
                        page.prs,
                        page.has_more,
                        page.next_cursor,
                        page.failed_ids,
                        page.index_incomplete,
                    ),
                    Err(e) => {
                        warn!("[pr] índice de PRs não consultado: {}", e);
                        (Vec::new(), false, None, Vec::new(), false)
                    }
                }
            };
            #[cfg(not(feature = "network"))]
            let (from_dht, dht_has_more, dht_next_cursor, dht_failed_ids, dht_index_incomplete): (
                Vec<PullRequest>,
                bool,
                Option<String>,
                Vec<String>,
                bool,
            ) = {
                let _ = (bootstrap, relays, after, limit);
                (Vec::new(), false, None, Vec::new(), false)
            };

            // Revalida TUDO (nada da rede entra sem validação).
            let print_pr = |p: &PullRequest| {
                info!(
                    "  {} | fork {} | HEAD do fork {} | \"{}\"",
                    p.pr_id,
                    &p.fork_author_pubkey[..12.min(p.fork_author_pubkey.len())],
                    &p.fork_head_hash[..12.min(p.fork_head_hash.len())],
                    p.proposed_commit.message
                );
                for path in p.proposed_commit.files.keys() {
                    info!("      arquivo: {}", path);
                }
            };

            // P2: output da DHT PAGINADO (`--after`/`--limit`)...
            let mut seen_dht: HashSet<&str> = HashSet::new();
            let mut dht_valid: Vec<&PullRequest> = Vec::new();
            for p in &from_dht {
                if seen_dht.insert(p.pr_id.as_str())
                    && p.target_repo_address == id.onion_like_address
                    && p.is_valid()
                {
                    dht_valid.push(p);
                }
            }
            if dht_valid.is_empty() {
                info!(
                    "Nenhum PR válido nesta página (DHT) para {} (o daemon precisa estar ouvindo 'p2pgit/pr/{}/v2').",
                    id.onion_like_address, id.onion_like_address
                );
            } else {
                info!(
                    "{} PR(s) (DHT, página) para {}:",
                    dht_valid.len(),
                    id.onion_like_address
                );
                for p in &dht_valid {
                    print_pr(p);
                }
            }
            // P2: não esconder resultado truncado — indica se há outra página.
            // Uma página pode vir vazia mesmo com mais páginas adiante.
            if dht_has_more {
                if let Some(cursor) = &dht_next_cursor {
                    if had_after_cursor {
                        // O comando atual JÁ tem `--after`: instruir a "adicionar"
                        // outro faria o Clap rejeitar a linha de comando.
                        info!(
                            "Mais PRs disponíveis; repita seu comando `list-prs` trocando o valor de `--after` por {cursor} (mantenha `--bootstrap`/`--relay`)."
                        );
                    } else {
                        info!(
                            "Mais PRs disponíveis; repita seu comando `list-prs` original                          adicionando `--after {cursor}` (mantenha `--bootstrap`/`--relay`)."
                        );
                    }
                } else {
                    info!("Mais PRs disponíveis na próxima página.");
                }
            }
            // P2: IDs cuja busca falhou/indisponível NÃO são silenciosamente
            // perdidos; re-tentáveis individualmente sem só seguir o cursor.
            if !dht_failed_ids.is_empty() {
                info!(
                    "{} ID(s) com falha de busca nesta página (re-tente individualmente): {}",
                    dht_failed_ids.len(),
                    dht_failed_ids.join(", ")
                );
            }
            // Uma versão do índice ou uma raiz shardada pode estar indisponível.
            if dht_index_incomplete {
                warn!(
                    "[pr] índice de PRs incompleto na DHT: uma versão ou raiz do índice está indisponível; esta página pode omitir PRs."
                );
            }

            // P2#2: inbox local SEPARADO da saída paginada da DHT; NÃO filtrado
            // por `--after`/`--limit` nem repetido como parte da paginação DHT.
            let mut inbox_valid: Vec<&PullRequest> = Vec::new();
            let mut seen_inbox: HashSet<&str> = seen_dht;
            for p in &inbox {
                if seen_inbox.insert(p.pr_id.as_str())
                    && p.target_repo_address == id.onion_like_address
                    && p.is_valid()
                {
                    inbox_valid.push(p);
                }
            }
            if !inbox_valid.is_empty() {
                info!(
                    "+ {} PR(s) do inbox local (não paginado; separado da DHT) para {}:",
                    inbox_valid.len(),
                    id.onion_like_address
                );
                for p in &inbox_valid {
                    print_pr(p);
                }
            }
        }

        Commands::Status { json } => {
            let root_path = Path::new(".");
            let root = worktree::open_root(root_path)?;
            let _reader_lock = recover_for_readers(&root, root_path)?;
            let id = profile::read_public_identity(Path::new(IDENTITY_FILE))
                .context("Esta pasta não contém um repositório GitTorrent inicializado.")?;
            anyhow::ensure!(
                provenance::address_key(&id.onion_like_address)? == id.public_key_hex,
                "Identidade local adulterada"
            );
            let origin = provenance::load_origin(&root)?;
            if let Some(origin) = &origin {
                anyhow::ensure!(
                    origin.author_pubkey == id.public_key_hex,
                    "Origem diverge da identidade local"
                );
            }
            let head = provenance::local_head(&root)?;
            if let (Some(origin), Some(head)) = (&origin, &head) {
                if head.author_pubkey == id.public_key_hex && head.origin.is_some() {
                    anyhow::ensure!(
                        head.origin.as_ref() == Some(origin),
                        "Declaração local de origem diverge do HEAD assinado"
                    );
                }
            }

            if json {
                let upstream = origin
                    .as_ref()
                    .and_then(|o| o.upstream.as_ref())
                    .map(|s| &s.address);
                println!(
                    "{}",
                    serde_json::json!({"address": id.onion_like_address,
                    "head": head.as_ref().map(Commit::compute_hash).transpose()?, "upstream": upstream,
                    "origin_verified": origin.is_some()})
                );
                return Ok(());
            }

            info!("Endereço : {}", id.onion_like_address);
            info!("Pubkey   : {}", id.public_key_hex);
            if let Some(h) = read_head()? {
                info!("HEAD     : {}", h);
            } else {
                info!("HEAD     : (sem commits)");
            }
            let registry = AliasRegistry::load(Path::new(ALIASES_FILE))?;
            if !registry.records.is_empty() {
                info!("Aliases  :");
                for key in registry.records.keys() {
                    info!("  - {}", key);
                }
            }
        }

        Commands::Verify {
            target,
            owner,
            chain,
        } => {
            let policy = resolve_policy(cli.strict, cli.yes);
            if target.ends_with(".p2pgit") && !Path::new(&target).exists() {
                anyhow::ensure!(
                    !chain,
                    "Para verificar a cadeia, forneça uma pasta ou bundle local"
                );
                let key = RepoIdentity::verify_address(&target)?;
                if let Some(expected) = owner {
                    anyhow::ensure!(
                        target == expected,
                        "Endereço difere do proprietário esperado"
                    );
                }
                info!(
                    "Endereço VÁLIDO: {} (chave pública {})",
                    target,
                    hex::encode(key.to_bytes())
                );
            } else {
                let path = Path::new(&target);
                let bundle = if path.is_dir() {
                    let root = worktree::open_existing_root(path)?.context("Pasta ausente")?;
                    let _reader_lock = recover_for_readers(&root, path)?;
                    let head = provenance::local_head(&root)?.context("Sem HEAD")?;
                    let ancestry = provenance::load_graph(&root, &head)?;
                    provenance::CommitBundle { head, ancestry }
                } else if chain {
                    provenance::read_bundle(path)?
                } else {
                    let head: Commit =
                        provenance::read_json(fs::File::open(path)?, provenance::MAX_OBJECT_BYTES)?;
                    provenance::CommitBundle {
                        head,
                        ancestry: vec![],
                    }
                };
                if let Some(expected) = owner {
                    anyhow::ensure!(
                        provenance::address_key(&expected)? == bundle.head.author_pubkey,
                        "Autor não corresponde ao proprietário esperado"
                    );
                }
                for commit in std::iter::once(&bundle.head).chain(&bundle.ancestry) {
                    network::validate_commit_content(commit, policy)?;
                }
                info!("Commit VÁLIDO: {}", bundle.head.compute_hash()?);
                info!("Autor: {}", bundle.head.author_pubkey);
                if chain || path.is_dir() {
                    info!(
                        "Cadeia completa validada: {} objeto(s)",
                        bundle.ancestry.len() + 1
                    );
                }
            }
        }
        Commands::Export { out } => {
            let root_path = Path::new(".");
            let root = worktree::open_root(root_path)?;
            let _reader_lock = recover_for_readers(&root, root_path)?;
            let head = provenance::local_head(&root)?.context("Sem HEAD para exportar")?;
            let ancestry = provenance::load_graph(&root, &head)?;
            let bundle = provenance::CommitBundle { head, ancestry };
            anyhow::ensure!(!out.exists(), "Destino já existe");
            let bytes = serde_json::to_vec(&bundle)?;
            anyhow::ensure!(
                bytes.len() <= provenance::MAX_PROOF_BYTES,
                "Bundle excede 8 MiB"
            );
            let parent = out
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let mut file = tempfile::NamedTempFile::new_in(parent)?;
            file.write_all(&bytes)?;
            file.as_file().sync_all()?;
            file.persist_noclobber(&out)?;
            info!("Histórico assinado exportado: {}", out.display());
        }

        Commands::CheckBinary {
            file,
            expected_md5,
            expected_sha256,
        } => {
            let explicit_md5 = expected_md5.is_some();
            let (content, matching_entry) = if explicit_md5 {
                // Independent verification: don't read `.binary` or the fetch
                // lock at all — neither can affect the supplied checksum.
                (fs::read(&file)?, None)
            } else {
                let repo_root = worktree::open_root(Path::new("."))?;
                let _reader_lock = recover_for_readers(&repo_root, Path::new("."))?;
                let content = fs::read(&file)?;
                let binaries: Vec<BinaryManifestEntry> = read_manifest(BINARIES_FILE)?;
                let lock = read_fetch_lock(".p2pgit/binaries.lock")?;
                worktree::validate_binary_paths(&binaries)?;
                let file_path = Path::new(&file);
                let repo_root = std::env::current_dir()?.canonicalize()?;
                let entry = find_check_binary_entry(
                    &binaries, file_path, &repo_root, &lock, false, &content,
                )?
                .cloned();
                (content, entry)
            };
            let manifest_sha256 = matching_entry
                .as_ref()
                .and_then(|entry| entry.sha256_hash.clone());
            let expected_md5 = if let Some(expected_md5) = expected_md5 {
                expected_md5
            } else {
                matching_entry
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "nenhuma entrada correspondente em {BINARIES_FILE} para '{file}'; informe MD5 explícito"
                        )
                    })?
                    .md5_hash
            };
            repo::verify_md5(&content, &expected_md5)?;
            verify_check_binary_sha256(
                &content,
                manifest_sha256.as_deref(),
                expected_sha256.as_deref(),
            )?;
            info!("MD5/SHA-256 OK: '{file}' confere com o manifesto '.binary'.");
        }

        Commands::AddBinary {
            file,
            description,
            torrent_infohash,
        } => {
            let file_path = file.replace('\\', "/").trim_start_matches("./").to_owned();
            worktree::validate_relative_path(&file_path)?;
            let file_path = Path::new(&file)
                .to_string_lossy()
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_string();
            safe_path::validate_relative_path(&file_path).map_err(|e| {
                anyhow::anyhow!(
                    "file_path inválido em add-binary ('{file}'): {e}. \
                     Use um caminho RELATIVO ao repositório, ex: assets/app.exe"
                )
            })?;
            if let Some(infohash) = torrent_infohash.as_ref() {
                repo::magnet_from_infohash(infohash)?;
            }
            // Lock + recuperação ANTES de ler/gravar `.binary`: se um
            // checkout/PR anterior foi interrompido depois de gravar o
            // manifesto, a transação pendente precisa ser revertida antes, ou
            // o próximo commit/checkout restauraria o backup e descartaria
            // esta atualização sem aviso.
            let root_path = Path::new(".");
            let root = worktree::open_root(root_path)?;
            let _manifest_lock = worktree::lock_repository(&root)?;
            transaction::recover_pending(&root, root_path)?;

            let content = fs::read(&file)?;
            let md5 = repo::compute_md5_hex(&content);
            let sha256 = repo::compute_sha256_hex(&content);
            let entry = BinaryManifestEntry {
                file_path: file_path.clone(),
                md5_hash: md5.clone(),
                sha256_hash: Some(sha256.clone()),
                torrent_infohash: torrent_infohash.clone(),
                description: description.unwrap_or_else(|| "binário externo".to_string()),
            };
            entry.validate()?;
            let mut binaries: Vec<BinaryManifestEntry> = read_manifest(BINARIES_FILE)?;
            worktree::validate_binary_paths(&binaries)?;
            if let Some(existing) = binaries.iter_mut().find(|b| b.file_path == entry.file_path) {
                *existing = entry;
                info!("Binário ATUALIZADO no '.binary': {}", file_path);
            } else {
                binaries.push(entry);
                info!("Binário ADICIONADO ao '.binary': {}", file_path);
            }
            fsutil::atomic_write(
                Path::new(BINARIES_FILE),
                serde_json::to_string_pretty(&binaries)?.as_bytes(),
            )?;

            info!("MD5   : {}", md5);
            info!("SHA256: {}", sha256);
            if let Some(info) = &torrent_infohash {
                info!("InfoHash: {}", info);
            }
            info!(
                "\nO binário NÃO entra no commit de código puro — o commit referencia via '.binary'."
            );
        }

        Commands::FetchBinaries { out_dir } => {
            let repo_root = worktree::open_root(Path::new("."))?;
            let binaries: Vec<BinaryManifestEntry> = {
                let _reader_lock = recover_for_readers(&repo_root, Path::new("."))?;
                read_manifest(BINARIES_FILE)?
            };
            if binaries.is_empty() {
                info!("Nenhum binário em {} — nada a baixar.", BINARIES_FILE);
            }
            let mut results: Vec<serde_json::Value> = Vec::new();

            worktree::validate_binary_paths(&binaries)?;
            for bin in &binaries {
                bin.validate()?;
            }
            let lock_path = Path::new(".p2pgit/binaries.lock");
            worktree::preflight_file(&repo_root, lock_path)?;
            let root = worktree::open_root(Path::new(&out_dir))?;
            for bin in binaries.iter().filter(|bin| bin.torrent_infohash.is_some()) {
                worktree::preflight_file(&root, Path::new(&bin.file_path))?;
            }

            for bin in &binaries {
                let Some(infohash) = &bin.torrent_infohash else {
                    results.push(serde_json::json!({
                        "file_path": bin.file_path,
                        "status": "skipped",
                        "reason": "sem torrent_infohash",
                    }));
                    continue;
                };

                let result = match download_via_magnet(infohash, &root, bin).await {
                    Ok(()) => serde_json::json!({
                        "file_path": bin.file_path,
                        "status": "ok",
                        "output_path": Path::new(&out_dir).join(&bin.file_path),
                        "md5": bin.md5_hash,
                        "sha256": bin.sha256_hash.clone().unwrap_or_default(),
                    }),
                    Err(error) => serde_json::json!({
                        "file_path": bin.file_path,
                        "status": "failed",
                        "reason": format!("{error:#}"),
                    }),
                };
                results.push(result);
            }

            worktree::write_file(
                &repo_root,
                lock_path,
                encode_fetch_lock(&results, &out_dir)?.as_slice(),
            )?;
            info!("Resultados de fetch-binaries salvos em .p2pgit/binaries.lock");

            let mut failed = 0usize;
            let mut skipped = 0usize;
            for r in &results {
                let status = r["status"].as_str().unwrap_or("unknown");
                let path = r["file_path"].as_str().unwrap_or("?");
                if status == "ok" {
                    info!(
                        "OK      : {} (download + validação MD5/SHA-256 concluídos)",
                        path
                    );
                } else if status == "skipped" {
                    skipped += 1;
                    info!(
                        "IGNORADO: {} ({})",
                        path,
                        r["reason"].as_str().unwrap_or("sem infohash")
                    );
                } else {
                    failed += 1;
                    info!(
                        "FALHOU  : {} ({})",
                        path,
                        r["reason"].as_str().unwrap_or("erro")
                    );
                }
            }
            // O lock é escrito antes de reportar erro; scripts não confundem sucesso.
            anyhow::ensure!(
                failed == 0,
                "fetch-binaries falhou em {failed} binário(s); resultados em .p2pgit/binaries.lock"
            );
            if cli.strict {
                anyhow::ensure!(
                    skipped == 0,
                    "fetch-binaries em modo strict não aceita binários ignorados; resultados em .p2pgit/binaries.lock"
                );
            }
        }

        Commands::AddDep {
            target,
            pin,
            mount,
            name,
            bootstrap,
            relays,
        } => {
            read_identity()?; // precisa de repositório inicializado

            // 1. O mount_path é relativo, sem traversal e não pode colidir com metadados.
            safe_path::validate_relative_path(&mount).map_err(|_| {
                anyhow::anyhow!(
                    "mount_path inválido: '{mount}' (use caminho relativo, ex: deps/crypto)"
                )
            })?;

            // 2. Endereço: válido localmente → alias local → DHT (feature network).
            // Endereços .p2pgit reais são canonicalizados para chaves DHT determinísticas.
            let target_address = if let Ok(canonical) = RepoIdentity::canonical_address(&target) {
                canonical
            } else {
                let registry = AliasRegistry::load(Path::new(ALIASES_FILE))?;
                if let Some(rec) = registry.resolve(&target, DEFAULT_CLIENT_NAMESPACE) {
                    rec.target_address.clone()
                } else {
                    #[cfg(feature = "network")]
                    {
                        let boot = if bootstrap.is_empty() {
                            p2p::default_bootstrap()
                        } else {
                            bootstrap.clone()
                        };
                        p2p::resolve_target_address(&target, &boot, &relays).await?
                    }
                    #[cfg(not(feature = "network"))]
                    {
                        let _ = (&bootstrap, &relays);
                        anyhow::bail!(
                                "'{target}' não é endereço válido nem alias local — resolva alias pela DHT compilando com --features network (ou informe o endereço)."
                            );
                    }
                }
            };
            let target_address =
                RepoIdentity::canonical_address(&target_address).unwrap_or(target_address);

            // 3. Hash fixado: informado ou HEAD atual do alvo na DHT.
            let pinned_hash = match pin {
                Some(p) => {
                    anyhow::ensure!(
                        provenance::valid_hash(&p),
                        "use o hash completo (64 hex minúsculo) em --pin (veja 'p2pgit log')."
                    );
                    p
                }
                None => {
                    #[cfg(feature = "network")]
                    {
                        let policy = resolve_policy(cli.strict, cli.yes);
                        let boot = if bootstrap.is_empty() {
                            p2p::default_bootstrap()
                        } else {
                            bootstrap.clone()
                        };
                        let fetched =
                            p2p::fetch_commit(&target_address, &boot, &relays, policy).await?;
                        let head_hash = fetched.head.compute_hash()?;
                        info!(
                            "HEAD atual de {} resolvido: {}",
                            target_address,
                            &head_hash[..12]
                        );
                        head_hash
                    }
                    #[cfg(not(feature = "network"))]
                    {
                        let _ = (&bootstrap, &relays);
                        anyhow::bail!(
                            "sem --pin é preciso resolver o HEAD do alvo na DHT — compile com --features network."
                        );
                    }
                }
            };

            // 4. Grava (upsert por nome) em `.p2pdeps`.
            let dep_name = name.unwrap_or_else(|| {
                mount
                    .rsplit('/')
                    .next()
                    .unwrap_or(mount.as_str())
                    .to_string()
            });
            let entry = LinkedRepository {
                name: dep_name.clone(),
                target_address_or_alias: target_address.clone(),
                pinned_commit_hash: pinned_hash.clone(),
                mount_path: mount.clone(),
            };
            entry.validate()?;

            // Lock + recuperação ANTES de ler/gravar `.p2pdeps` (mesmo motivo
            // de `add-binary`).
            let root_path = Path::new(".");
            let root = worktree::open_root(root_path)?;
            let _manifest_lock = worktree::lock_repository(&root)?;
            transaction::recover_pending(&root, root_path)?;

            let mut deps: Vec<LinkedRepository> = read_manifest(DEPS_FILE)?;
            for dep in &deps {
                dep.validate()?;
            }
            if let Some(existing) = deps.iter_mut().find(|d| d.name == dep_name) {
                *existing = entry;
                info!("Dependência '{}' ATUALIZADA em {}.", dep_name, DEPS_FILE);
            } else {
                deps.push(entry);
                info!("Dependência '{}' adicionada a {}.", dep_name, DEPS_FILE);
            }
            {
                let mut mounts = std::collections::BTreeSet::new();
                for dep in &deps {
                    anyhow::ensure!(
                        mounts.insert(dep.mount_path.to_lowercase()),
                        "mount_path duplicado em {DEPS_FILE}: {}",
                        dep.mount_path
                    );
                }
            }
            fsutil::atomic_write(
                Path::new(DEPS_FILE),
                serde_json::to_string_pretty(&deps)?.as_bytes(),
            )?;

            info!(
                "{} # {} -> {} (será montada no clone)",
                target_address,
                &pinned_hash[..12.min(pinned_hash.len())],
                mount
            );
        }

        #[cfg(feature = "network")]
        Commands::Daemon { bootstrap, relays } => {
            // Bootstrap padrão: ~/.p2pgit/bootstrap.txt quando não informado.
            let boot = if bootstrap.is_empty() {
                p2p::default_bootstrap()
            } else {
                bootstrap
            };
            p2p::run_dht(boot, relays).await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[cfg(feature = "network")]
    fn assert_dependency_mount(
        directory: &Path,
        depth: u32,
        leaf_hash: &str,
    ) -> anyhow::Result<()> {
        let lock: Vec<serde_json::Value> =
            serde_json::from_slice(&fs::read(directory.join(".p2pgit/deps.lock"))?)?;
        assert!(lock.iter().all(|entry| entry["status"] == "ok"), "{lock:?}");
        assert_eq!(
            fs::read_to_string(directory.join("deps/middle/data.txt"))?,
            "middle pinned revision"
        );
        assert_eq!(
            fs::read_to_string(directory.join("deps/direct/data.txt"))?,
            "leaf pinned revision"
        );
        let nested = directory.join("deps/middle/vendor/leaf");
        if depth == 1 {
            assert!(!nested.exists());
            assert_eq!(lock.len(), 2);
        } else {
            assert_eq!(
                fs::read_to_string(nested.join("data.txt"))?,
                "leaf pinned revision"
            );
            assert_eq!(
                fs::read_to_string(nested.join(HEAD_FILE))?.trim(),
                leaf_hash
            );
            assert_eq!(lock.len(), 3);
            assert_eq!(lock[1]["mount_path"], "deps/middle/vendor/leaf");
            assert_eq!(lock[1]["pinned_commit_hash"], leaf_hash);
        }
        Ok(())
    }

    #[cfg(feature = "network")]
    #[tokio::test]
    async fn recursively_mounts_pinned_dependencies_from_dht() -> anyhow::Result<()> {
        fn signed(
            id: &RepoIdentity,
            text: &str,
            deps: Vec<LinkedRepository>,
        ) -> anyhow::Result<Commit> {
            Commit::create_signed(
                id,
                None,
                text.into(),
                BTreeMap::from([("data.txt".into(), text.into())]),
                Vec::new(),
                deps,
                false,
            )
        }

        fn link(name: &str, mount: &str, id: &RepoIdentity, commit: &Commit) -> LinkedRepository {
            LinkedRepository {
                name: name.into(),
                target_address_or_alias: id.onion_like_address.clone(),
                pinned_commit_hash: commit.compute_hash().expect("test helper commit hash"),
                mount_path: mount.into(),
            }
        }

        let leaf_id = RepoIdentity::generate(None);
        let middle_id = RepoIdentity::generate(None);
        let leaf = signed(&leaf_id, "leaf pinned revision", vec![])?;
        let middle = signed(
            &middle_id,
            "middle pinned revision",
            vec![link("leaf", "vendor/leaf", &leaf_id, &leaf)],
        )?;
        let remote = p2p::P2pNode::new(vec![], vec![]).await?;
        let address = remote
            .dialable_addrs()
            .into_iter()
            .find(|addr| addr.to_string().starts_with("/ip4/127.0.0.1/"))
            .context("O nó DHT de teste não publicou endereço de loopback")?;
        let mut publisher = p2p::P2pNode::new(vec![address.clone()], vec![]).await?;
        for (identity, commit) in [(&leaf_id, &leaf), (&middle_id, &middle)] {
            publisher
                .put_record(
                    &network::commit_record_key(
                        &identity.onion_like_address,
                        Some(&commit.compute_hash()?),
                    ),
                    serde_json::to_vec(commit)?,
                )
                .await?;
        }

        let head = signed(
            &RepoIdentity::generate(None),
            "root",
            vec![
                link("middle", "deps/middle", &middle_id, &middle),
                link("direct", "deps/direct", &leaf_id, &leaf),
            ],
        )?;
        let temp = tempfile::tempdir()?;
        let roots = [temp.path().join("shallow"), temp.path().join("deep")];
        for (directory, depth) in roots.iter().zip([1, 2]) {
            let root = worktree::open_root(directory)?;
            mount_cloned_dependencies(
                &head,
                &root,
                directory,
                &[address.to_string()],
                &[],
                GuardPolicy::DenyAll,
                depth,
            )
            .await?;
            assert_dependency_mount(directory, depth, &leaf.compute_hash()?)?;
        }
        Ok(())
    }

    #[test]
    fn list_prs_cli_exposes_pagination_flags() {
        use clap::Parser;

        // Sem flags: primeira página (sem cursor, teto interno).
        let cli = Cli::parse_from(["p2pgit", "list-prs"]);
        match cli.command {
            Commands::ListPrs { after, limit, .. } => {
                assert_eq!(after, None);
                assert_eq!(limit, 256);
            }
            _ => panic!("esperado ListPrs"),
        }

        // Com flags: página seguinte reachable pela CLI via cursor `--after`.
        let cli = Cli::parse_from([
            "p2pgit",
            "list-prs",
            "--after",
            &"a".repeat(64),
            "--limit",
            "256",
        ]);
        match cli.command {
            Commands::ListPrs { after, limit, .. } => {
                assert_eq!(after.as_deref(), Some("a".repeat(64).as_str()));
                assert_eq!(limit, 256);
            }
            _ => panic!("esperado ListPrs"),
        }
    }

    #[test]
    fn readers_share_lock_after_recovery_when_no_recovery_is_needed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = worktree::open_root(tmp.path()).unwrap();
        drop(worktree::lock_repository(&root).unwrap());

        let reader = recover_for_readers(&root, tmp.path()).unwrap();
        let second_reader = recover_for_readers(&root, tmp.path()).unwrap();
        assert!(!transaction::has_pending(&root).unwrap());
        drop((reader, second_reader));
    }

    #[test]
    fn readers_fall_back_to_shared_lock_when_exclusive_lock_is_busy() {
        let tmp = tempfile::tempdir().unwrap();
        let root = worktree::open_root(tmp.path()).unwrap();
        drop(worktree::lock_repository(&root).unwrap());
        let existing_reader = worktree::lock_repository_read_only(&root).unwrap().unwrap();

        let reader = recover_for_readers(&root, tmp.path()).unwrap();
        assert!(!transaction::has_pending(&root).unwrap());
        drop((reader, existing_reader));
    }

    #[test]
    fn read_only_reader_rejects_pending_recovery() {
        let tmp = tempfile::tempdir().unwrap();
        let root = worktree::open_root(tmp.path()).unwrap();
        drop(worktree::lock_repository(&root).unwrap());
        std::fs::create_dir_all(tmp.path().join(".p2pgit/transactions/pending")).unwrap();
        let existing_reader = worktree::lock_repository_read_only(&root).unwrap().unwrap();

        assert!(recover_for_readers(&root, tmp.path()).is_err());
        drop(existing_reader);
    }

    /// Commit de teste com os arquivos informados.
    fn commit_with(id: &RepoIdentity, files: &[(&str, &str)]) -> Commit {
        let mut map = BTreeMap::new();
        for (path, content) in files {
            map.insert((*path).to_string(), (*content).to_string());
        }
        Commit::create_signed(id, None, "m".into(), map, vec![], vec![], false).unwrap()
    }

    #[test]
    fn checkout_safety_refuses_local_changes_and_untracked() {
        let id = RepoIdentity::generate(None);
        let tmp = tempfile::tempdir().unwrap();
        let root = worktree::open_root(tmp.path()).unwrap();
        std::fs::create_dir(tmp.path().join(".p2pgit")).unwrap();

        // HEAD atual: a.txt="hello"; alvo: a.txt="hello" + b.txt="world".
        let current = commit_with(&id, &[("a.txt", "hello")]);
        let target = commit_with(&id, &[("a.txt", "hello"), ("b.txt", "world")]);
        // Árvore de trabalho limpa (a.txt + manifestos vazios + .binary/.p2pdeps).
        std::fs::write(tmp.path().join("a.txt"), b"hello").unwrap();
        std::fs::write(tmp.path().join(".binary"), b"[]").unwrap();
        std::fs::write(tmp.path().join(".p2pdeps"), b"[]").unwrap();
        checkout_safety(&root, Some(&current), &target).unwrap();

        // Alteração local em arquivo rastreado que seria sobrescrito.
        std::fs::write(tmp.path().join("a.txt"), b"local edit").unwrap();
        assert!(checkout_safety(&root, Some(&current), &target).is_err());
        std::fs::write(tmp.path().join("a.txt"), b"hello").unwrap();

        // Arquivo não rastreado no caminho que o checkout criaria.
        std::fs::write(tmp.path().join("b.txt"), b"untracked").unwrap();
        let err = checkout_safety(&root, Some(&current), &target).unwrap_err();
        assert!(err.to_string().contains("não rastreados"), "{err}");
        assert_eq!(
            std::fs::read(tmp.path().join("b.txt")).unwrap(),
            b"untracked"
        );
    }

    #[test]
    fn checkout_safety_accepts_missing_manifests_when_head_has_no_entries() {
        // `read_manifest` trata manifesto ausente como lista vazia, então um
        // repositório sem binários/dependências commita sem `.binary`.
        let id = RepoIdentity::generate(None);
        let tmp = tempfile::tempdir().unwrap();
        let root = worktree::open_root(tmp.path()).unwrap();
        std::fs::create_dir(tmp.path().join(".p2pgit")).unwrap();

        let current = commit_with(&id, &[("a.txt", "hello")]);
        let target = commit_with(&id, &[("a.txt", "hello"), ("b.txt", "world")]);
        std::fs::write(tmp.path().join("a.txt"), b"hello").unwrap();
        // Nenhum manifesto no disco.
        checkout_safety(&root, Some(&current), &target).unwrap();

        // Com entradas no HEAD, a ausência passa a ser conflito.
        let mut with_binaries = commit_with(&id, &[("a.txt", "hello")]);
        with_binaries.external_binaries = vec![binary_entry("assets/app.exe")];
        let manifest = serde_json::to_string_pretty(&with_binaries.external_binaries).unwrap();
        std::fs::write(tmp.path().join(".binary"), manifest).unwrap();
        checkout_safety(&root, Some(&with_binaries), &target).unwrap();
        std::fs::remove_file(tmp.path().join(".binary")).unwrap();
        assert!(checkout_safety(&root, Some(&with_binaries), &target).is_err());
    }

    #[test]
    fn checkout_safety_refuses_removing_locally_modified_file() {
        let id = RepoIdentity::generate(None);
        let tmp = tempfile::tempdir().unwrap();
        let root = worktree::open_root(tmp.path()).unwrap();
        std::fs::create_dir(tmp.path().join(".p2pgit")).unwrap();

        // HEAD atual tem a.txt + old.txt; alvo só a.txt. old.txt seria removido.
        let current = commit_with(&id, &[("a.txt", "hello"), ("old.txt", "old")]);
        let target = commit_with(&id, &[("a.txt", "hello")]);
        std::fs::write(tmp.path().join("a.txt"), b"hello").unwrap();
        std::fs::write(tmp.path().join("old.txt"), b"old").unwrap();
        std::fs::write(tmp.path().join(".binary"), b"[]").unwrap();
        std::fs::write(tmp.path().join(".p2pdeps"), b"[]").unwrap();
        checkout_safety(&root, Some(&current), &target).unwrap();

        // Modificar old.txt localmente bloqueia remoção.
        std::fs::write(tmp.path().join("old.txt"), b"local").unwrap();
        assert!(checkout_safety(&root, Some(&current), &target).is_err());
        // E nada foi removido pela verificação.
        assert!(tmp.path().join("old.txt").exists());
    }

    #[test]
    fn checkout_safety_bounds_reads_of_oversized_working_files() {
        let id = RepoIdentity::generate(None);
        let tmp = tempfile::tempdir().unwrap();
        let root = worktree::open_root(tmp.path()).unwrap();
        std::fs::create_dir(tmp.path().join(".p2pgit")).unwrap();
        let current = commit_with(&id, &[("large.txt", "expected")]);
        let target = commit_with(&id, &[("large.txt", "new")]);
        std::fs::write(
            tmp.path().join("large.txt"),
            vec![b'x'; provenance::MAX_OBJECT_BYTES + 1024],
        )
        .unwrap();

        assert!(checkout_safety(&root, Some(&current), &target).is_err());
    }

    fn binary_entry(file_path: &str) -> BinaryManifestEntry {
        BinaryManifestEntry {
            file_path: file_path.to_string(),
            md5_hash: "d41d8cd98f00b204e9800998ecf8427e".to_string(),
            sha256_hash: None,
            torrent_infohash: None,
            description: "test".to_string(),
        }
    }

    #[test]
    fn check_binary_rejects_ambiguous_overlapping_manifest_paths() {
        let directory = tempfile::tempdir().unwrap();
        let repo_root = directory.path().canonicalize().unwrap();
        let file = repo_root.join("binaries/foo");
        let binaries = vec![binary_entry("foo"), binary_entry("binaries/foo")];

        assert!(find_check_binary_entry(&binaries, &file, &repo_root, &[], false, b"").is_err());
        assert!(
            find_check_binary_entry(&binaries, &file, &repo_root, &[], true, b"")
                .unwrap()
                .is_none()
        );

        let lock = vec![serde_json::json!({
            "file_path": "binaries/foo",
            "status": "ok",
            "output_path": file,
        })];
        let selected = find_check_binary_entry(&binaries, &file, &repo_root, &lock, false, b"")
            .unwrap()
            .expect("lock resolves ambiguity");
        assert_eq!(selected.file_path, "binaries/foo");
    }

    #[test]
    fn check_binary_rejects_strong_match_overlapping_custom_output() {
        let directory = tempfile::tempdir().unwrap();
        let repo_root = directory.path().canonicalize().unwrap();
        let file = repo_root.join("binaries/bar/foo");
        // `bar/foo` matches the download layout, while `foo` could be the same
        // file downloaded into the custom output directory `binaries/bar`.
        let binaries = vec![binary_entry("bar/foo"), binary_entry("foo")];

        assert!(find_check_binary_entry(&binaries, &file, &repo_root, &[], false, b"").is_err());
        assert!(
            find_check_binary_entry(&binaries, &file, &repo_root, &[], true, b"")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn check_binary_does_not_associate_absolute_paths_outside_repository() {
        let repository = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let repo_root = repository.path().canonicalize().unwrap();
        let file = outside.path().canonicalize().unwrap().join("app.exe");
        let binaries = vec![binary_entry("tmp/app.exe"), binary_entry("app.exe")];
        let lock = Vec::new();

        assert!(
            find_check_binary_entry(&binaries, &file, &repo_root, &lock, false, b"")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn check_binary_finds_custom_download_root_from_fetch_lock() {
        let directory = tempfile::tempdir().unwrap();
        let repo_root = directory.path().canonicalize().unwrap();
        let file = repo_root.join("downloads/app.exe");
        let binaries = vec![binary_entry("app.exe")];
        let lock = vec![serde_json::json!({
            "file_path": "app.exe",
            "status": "ok",
            "output_path": file,
        })];

        let selected = find_check_binary_entry(&binaries, &file, &repo_root, &lock, false, b"")
            .unwrap()
            .expect("custom download root");
        assert_eq!(selected.file_path, "app.exe");
    }

    #[test]
    fn check_binary_case_sensitivity_follows_filesystem() {
        let directory = tempfile::tempdir().unwrap();
        let repo_root = directory.path().canonicalize().unwrap();
        let upper = repo_root.join("Assets/app.exe");
        fs::create_dir_all(upper.parent().unwrap()).unwrap();
        fs::write(&upper, b"app").unwrap();
        let lower = repo_root.join("assets/app.exe");
        let binaries = vec![binary_entry("Assets/app.exe")];
        let lock = Vec::new();

        let selected_upper =
            find_check_binary_entry(&binaries, &upper, &repo_root, &lock, false, b"").unwrap();
        assert!(selected_upper.is_some());
        let selected_lower =
            find_check_binary_entry(&binaries, &lower, &repo_root, &lock, false, b"").unwrap();
        assert_eq!(
            selected_lower.is_some(),
            canonical_check_path(&lower) == canonical_check_path(&upper)
        );
    }

    #[test]
    fn check_binary_rejects_ambiguous_custom_output_suffixes() {
        let directory = tempfile::tempdir().unwrap();
        let repo_root = directory.path().canonicalize().unwrap();
        let file = repo_root.join("downloads/assets/app");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        let binaries = vec![binary_entry("app"), binary_entry("assets/app")];

        assert!(find_check_binary_entry(&binaries, &file, &repo_root, &[], false, b"").is_err());
        assert!(
            find_check_binary_entry(&binaries, &file, &repo_root, &[], true, b"")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn check_binary_detects_case_insensitivity_for_numeric_filename() {
        let directory = tempfile::tempdir().unwrap();
        let repo_root = directory.path().canonicalize().unwrap();
        let file = repo_root.join("downloads/ASSETS/123");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, b"123").unwrap();
        let binaries = vec![binary_entry("assets/123")];

        let selected =
            find_check_binary_entry(&binaries, &file, &repo_root, &[], false, b"").unwrap();
        assert_eq!(
            selected.is_some(),
            filesystem_is_case_insensitive(&canonical_check_path(&file))
        );
    }

    #[test]
    fn check_binary_custom_download_suffix_respects_filesystem_case() {
        let directory = tempfile::tempdir().unwrap();
        let repo_root = directory.path().canonicalize().unwrap();
        let file = repo_root.join("downloads/ASSETS/app.exe");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, b"app").unwrap();
        let binaries = vec![binary_entry("assets/app.exe")];

        let selected =
            find_check_binary_entry(&binaries, &file, &repo_root, &[], false, b"").unwrap();
        assert_eq!(
            selected.is_some(),
            filesystem_is_case_insensitive(&canonical_check_path(&file))
        );
    }

    #[test]
    fn check_binary_explicit_md5_does_not_associate_by_unrelated_suffix() {
        let directory = tempfile::tempdir().unwrap();
        let repo_root = directory.path().canonicalize().unwrap();
        let file = repo_root.join("docs/app");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, b"app").unwrap();
        let binaries = vec![binary_entry("app")];

        assert!(
            find_check_binary_entry(&binaries, &file, &repo_root, &[], true, b"")
                .unwrap()
                .is_none()
        );
        // Sem checksum explícito, o sufixo de saída personalizada continua válido.
        assert!(
            find_check_binary_entry(&binaries, &file, &repo_root, &[], false, b"")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn check_binary_detects_case_insensitivity_for_consecutive_numeric_components() {
        let directory = tempfile::tempdir().unwrap();
        let repo_root = directory.path().canonicalize().unwrap();
        let file = repo_root.join("downloads/ASSETS/123/456");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, b"456").unwrap();
        let binaries = vec![binary_entry("assets/123/456")];

        let selected =
            find_check_binary_entry(&binaries, &file, &repo_root, &[], false, b"").unwrap();
        assert_eq!(
            selected.is_some(),
            filesystem_is_case_insensitive(&canonical_check_path(&file))
        );
    }

    #[test]
    #[cfg(unix)]
    fn check_binary_case_probe_ignores_differently_cased_symlink() {
        let directory = tempfile::tempdir().unwrap();
        let repo_root = directory.path().canonicalize().unwrap();
        let real_dir = repo_root.join("ASSETS");
        fs::create_dir_all(&real_dir).unwrap();
        let file = real_dir.join("123");
        fs::write(&file, b"123").unwrap();

        // A case-insensitive filesystem resolves the toggle target to the
        // same directory, so this false positive cannot be reproduced there.
        if filesystem_is_case_insensitive(&canonical_check_path(&file)) {
            return;
        }
        std::os::unix::fs::symlink(&real_dir, repo_root.join("aSSETS")).unwrap();

        assert!(!filesystem_is_case_insensitive(&canonical_check_path(
            &file
        )));
        let binaries = vec![binary_entry("assets/123")];
        assert!(
            find_check_binary_entry(&binaries, &file, &repo_root, &[], false, b"")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn check_binary_ignores_lock_that_no_longer_describes_output() {
        let directory = tempfile::tempdir().unwrap();
        let repo_root = directory.path().canonicalize().unwrap();
        let file = repo_root.join("binaries/bar/foo");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        let replaced = b"bar/foo";
        fs::write(&file, replaced).unwrap();

        let old_content = b"old foo";
        let stale = vec![serde_json::json!({
            "file_path": "foo",
            "status": "ok",
            "output_path": file,
            "md5": repo::compute_md5_hex(old_content),
            "sha256": repo::compute_sha256_hex(old_content),
        })];
        let binaries = vec![
            BinaryManifestEntry {
                md5_hash: repo::compute_md5_hex(old_content),
                ..binary_entry("foo")
            },
            BinaryManifestEntry {
                md5_hash: repo::compute_md5_hex(replaced),
                ..binary_entry("bar/foo")
            },
        ];

        let selected =
            find_check_binary_entry(&binaries, &file, &repo_root, &stale, false, replaced)
                .unwrap()
                .expect("stale lock must not select foo");
        assert_eq!(selected.file_path, "bar/foo");

        let fresh = vec![serde_json::json!({
            "file_path": "bar/foo",
            "status": "ok",
            "output_path": file,
            "md5": repo::compute_md5_hex(replaced),
            "sha256": repo::compute_sha256_hex(replaced),
        })];
        let selected =
            find_check_binary_entry(&binaries, &file, &repo_root, &fresh, false, replaced)
                .unwrap()
                .expect("fresh lock is authoritative");
        assert_eq!(selected.file_path, "bar/foo");
    }

    #[test]
    fn check_binary_indexes_large_fetch_lock() {
        const ENTRIES: usize = 5000;
        let directory = tempfile::tempdir().unwrap();
        let repo_root = directory.path().canonicalize().unwrap();
        let output_dir = repo_root.join("downloads");
        fs::create_dir_all(&output_dir).unwrap();
        let target_name = format!("file-{}", ENTRIES - 1);
        let file = output_dir.join(&target_name);
        fs::write(&file, b"").unwrap();

        let binaries: Vec<BinaryManifestEntry> = (0..ENTRIES)
            .map(|index| {
                let name = format!("file-{index}");
                BinaryManifestEntry {
                    md5_hash: repo::compute_md5_hex(b""),
                    ..binary_entry(&name)
                }
            })
            .collect();
        let lock: Vec<serde_json::Value> = (0..ENTRIES)
            .map(|index| {
                let name = format!("file-{index}");
                serde_json::json!({
                    "file_path": name,
                    "status": "ok",
                    "output_path": output_dir.join(&name),
                    "md5": repo::compute_md5_hex(b""),
                    "sha256": repo::compute_sha256_hex(b""),
                })
            })
            .collect();

        let selected = find_check_binary_entry(&binaries, &file, &repo_root, &lock, false, b"")
            .unwrap()
            .expect("lock record must match indexed manifest entry");
        assert_eq!(selected.file_path, target_name);
    }

    #[test]
    fn fetch_lock_compacts_output_dirs_within_reader_limit() {
        let long_dir = format!("{}/", "x".repeat(4000));
        let results: Vec<serde_json::Value> = (0..3000)
            .map(|index| {
                let name = format!("app{index}");
                serde_json::json!({
                    "file_path": name,
                    "status": "ok",
                    "output_path": Path::new(&long_dir).join(&name),
                    "md5": "0".repeat(32),
                    "sha256": "0".repeat(64),
                })
            })
            .collect();
        assert!(serde_json::to_vec_pretty(&results).unwrap().len() > provenance::MAX_PROOF_BYTES);

        let encoded = encode_fetch_lock(&results, &long_dir).unwrap();
        assert!(encoded.len() <= provenance::MAX_PROOF_BYTES);
        let decoded = decode_fetch_lock(&String::from_utf8(encoded).unwrap()).unwrap();
        assert_eq!(decoded.len(), results.len());
        assert_eq!(decoded[0]["output_path"], results[0]["output_path"]);
        assert_eq!(decoded[2999]["output_path"], results[2999]["output_path"]);
    }

    #[test]
    fn fetch_lock_reader_accepts_locks_above_object_limit() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("binaries.lock");
        let padding = "x".repeat(provenance::MAX_OBJECT_BYTES + 1024);
        let json = serde_json::to_string(&vec![serde_json::json!({
            "file_path": "app",
            "status": "ok",
            "padding": padding,
        })])
        .unwrap();
        assert!(json.len() > provenance::MAX_OBJECT_BYTES);
        fs::write(&path, &json).unwrap();

        let raw =
            read_manifest_text_file(fs::File::open(&path).unwrap(), provenance::MAX_PROOF_BYTES)
                .unwrap();
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed.len(), 1);
        assert!(read_manifest_text_file(
            fs::File::open(&path).unwrap(),
            provenance::MAX_OBJECT_BYTES
        )
        .is_err());
    }

    #[test]
    fn manifest_distinguishes_missing_from_existing_empty_file() {
        // Arquivo ausente vira lista vazia.
        assert!(parse_manifest(None).is_ok_and(|v: Vec<BinaryManifestEntry>| v.is_empty()));
        // Arquivo presente e lista vazia válida é OK.
        assert!(
            parse_manifest::<BinaryManifestEntry>(Some("[]".to_string()))
                .is_ok_and(|v| v.is_empty())
        );
        // Arquivo presente com zero bytes é erro de parse, não lista vazia.
        assert!(parse_manifest::<BinaryManifestEntry>(Some(String::new())).is_err());
        // Arquivo presente corrompido é erro de parse.
        assert!(parse_manifest::<BinaryManifestEntry>(Some("corrompido".to_string())).is_err());
    }

    #[test]
    fn check_binary_verifies_manifest_and_explicit_sha256() {
        let content = b"payload";
        let actual = repo::compute_sha256_hex(content);
        let other = "0".repeat(64);

        assert!(verify_check_binary_sha256(content, None, None).is_ok());
        assert!(verify_check_binary_sha256(content, Some(&actual), Some(&actual)).is_ok());
        assert!(verify_check_binary_sha256(content, Some(&actual), Some(&other)).is_err());
        assert!(verify_check_binary_sha256(content, Some(&other), Some(&actual)).is_err());
        assert!(verify_check_binary_sha256(content, Some(&other), None).is_err());
        assert!(verify_check_binary_sha256(content, None, Some(&actual)).is_ok());
    }

    #[test]
    fn invalid_snapshot_is_rejected_before_writing_any_files() {
        let directory = tempfile::tempdir().unwrap();
        let root = worktree::open_root(directory.path()).unwrap();
        let id = RepoIdentity::generate(None);
        let commit = commit_with(&id, &[("a.txt", "novo"), ("z.txt", "conflito")]);
        fs::create_dir(directory.path().join("z.txt")).unwrap();

        assert!(write_commit_files(&root, &commit).is_err());
        assert!(!directory.path().join("a.txt").exists());
    }

    #[test]
    fn snapshot_does_not_check_unused_dependency_mounts() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("deps"), b"local").unwrap();
        let root = worktree::open_root(directory.path()).unwrap();
        let id = RepoIdentity::generate(None);
        let mut commit = commit_with(&id, &[("a.txt", "content")]);
        commit.linked_repos.push(LinkedRepository {
            name: "dep".into(),
            target_address_or_alias: "target".into(),
            pinned_commit_hash: "a".repeat(64),
            mount_path: "deps".into(),
        });
        write_commit_files(&root, &commit).unwrap();
        assert_eq!(fs::read(directory.path().join("deps")).unwrap(), b"local");
    }

    #[test]
    fn binary_is_replaced_only_after_both_hashes_match() {
        let directory = tempfile::tempdir().unwrap();
        let root = worktree::open_root(directory.path()).unwrap();
        let target = directory.path().join("binary.dat");
        fs::write(&target, b"old").unwrap();
        let payload = b"new";
        let mut binary = BinaryManifestEntry {
            file_path: "binary.dat".into(),
            md5_hash: repo::compute_md5_hex(payload),
            sha256_hash: Some("00".repeat(32)),
            ..BinaryManifestEntry::default()
        };

        let mut staged = std::io::Cursor::new(payload);
        assert!(install_verified_binary(&root, &binary, &mut staged).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"old");

        staged.set_position(0);
        binary.sha256_hash = Some(repo::compute_sha256_hex(payload));
        install_verified_binary(&root, &binary, &mut staged).unwrap();
        assert_eq!(fs::read(&target).unwrap(), payload);
    }

    #[test]
    fn staged_recovery_recognizes_the_committed_identity() {
        let directory = tempfile::tempdir().unwrap();
        let staged_path = directory.path().join("pending.json");
        let previous = RepoIdentity::generate(None);
        let recovery = RepoIdentity::generate(None);
        let identity = RepoIdentity::generate(None);
        let alias = "projeto";
        let namespace = DEFAULT_CLIENT_NAMESPACE;
        let mut current =
            naming::RegistryRecord::from(AliasRecord::new(&previous, alias, namespace).unwrap());
        current.version = 1;
        current.recovery_pubkey_hex = Some(recovery.public_key_hex.clone());
        let pending = PendingRecovery {
            registry: "registry.example:7788".into(),
            registry_key: "test-key".into(),
            name: current.qualified(),
            previous_version: current.version,
            previous_address: current.target_address.clone(),
            recovery_pubkey: recovery.public_key_hex.clone(),
            identity,
        };
        fsutil::atomic_write(&staged_path, &serde_json::to_vec(&pending).unwrap()).unwrap();
        let pending = PendingRecovery::read(&staged_path).unwrap().unwrap();
        let needs_update = |record: &naming::RegistryRecord| {
            pending.needs_registry_update(
                &pending.registry,
                &pending.registry_key,
                record,
                &recovery,
            )
        };
        assert!(needs_update(&current).unwrap());
        current.version += 1;
        assert!(needs_update(&current).is_err());
        current.target_address = pending.identity.onion_like_address.clone();
        current.pubkey_hex = pending.identity.public_key_hex.clone();
        assert!(!needs_update(&current).unwrap());
    }

    #[test]
    fn merge_trees_takes_independent_changes_from_both_sides() {
        let id = RepoIdentity::generate(None);
        let base = commit_with(&id, &[("a", "1"), ("b", "1")]);
        let ours = commit_with(&id, &[("a", "2"), ("b", "1")]); // mudamos "a"
        let theirs = commit_with(&id, &[("a", "1"), ("b", "2")]); // fork mudou "b"

        let merged = merge_trees(&base, &ours, &theirs);
        assert_eq!(merged.get("a").map(String::as_str), Some("2")); // nosso
        assert_eq!(merged.get("b").map(String::as_str), Some("2")); // do fork
    }

    #[test]
    fn merge_trees_does_not_revert_untouched_files() {
        // O fork nasceu de uma base antiga: a árvore dele está "velha" em
        // arquivos que nós mudamos e ele não tocou. O merge não pode voltar
        // esses arquivos para trás.
        let id = RepoIdentity::generate(None);
        let base = commit_with(&id, &[("a", "1"), ("b", "1")]);
        let ours = commit_with(&id, &[("a", "9"), ("b", "9")]);
        let theirs = commit_with(&id, &[("a", "1"), ("b", "1"), ("c", "3")]); // só acrescenta c

        let merged = merge_trees(&base, &ours, &theirs);
        assert_eq!(merged.get("a").map(String::as_str), Some("9"));
        assert_eq!(merged.get("b").map(String::as_str), Some("9"));
        assert_eq!(merged.get("c").map(String::as_str), Some("3")); // veio do fork
    }

    #[test]
    fn merge_trees_respects_fork_deletion() {
        let id = RepoIdentity::generate(None);
        let base = commit_with(&id, &[("a", "1"), ("b", "1")]);
        let ours = commit_with(&id, &[("a", "1"), ("b", "1")]);
        let theirs = commit_with(&id, &[("a", "1")]); // removeu b

        let merged = merge_trees(&base, &ours, &theirs);
        assert!(!merged.contains_key("b"));
        assert_eq!(merged.get("a").map(String::as_str), Some("1"));
    }

    #[test]
    fn detect_conflicts_ignores_disjoint_changes() {
        let id = RepoIdentity::generate(None);
        let base = commit_with(&id, &[("a", "1"), ("b", "1")]);
        let head = commit_with(&id, &[("a", "1"), ("b", "2")]); // fork mudou só b
        let proposed = commit_with(&id, &[("a", "2"), ("b", "1")]); // PR mudou só a
        assert_eq!(detect_conflicts(&head, &base, &proposed), [] as [String; 0]);
    }

    #[test]
    fn detect_conflicts_flags_same_file_both_sides() {
        let id = RepoIdentity::generate(None);
        let base = commit_with(&id, &[("a", "1"), ("b", "1")]);
        let head = commit_with(&id, &[("a", "2"), ("b", "1")]);
        let proposed = commit_with(&id, &[("a", "3"), ("b", "1")]);
        assert_eq!(detect_conflicts(&head, &base, &proposed), vec!["a"]);
    }

    #[test]
    fn detect_conflicts_accepts_identical_change_on_both_sides() {
        let id = RepoIdentity::generate(None);
        let base = commit_with(&id, &[("a", "1")]);
        let head = commit_with(&id, &[("a", "2")]);
        let proposed = commit_with(&id, &[("a", "2")]); // mesma mudança
        assert_eq!(detect_conflicts(&head, &base, &proposed), [] as [String; 0]);
    }

    #[test]
    fn detect_conflicts_treats_missing_file_as_change() {
        let id = RepoIdentity::generate(None);
        let base = commit_with(&id, &[("a", "1"), ("b", "1")]);
        let head = commit_with(&id, &[("a", "1")]); // removeu b
        let proposed = commit_with(&id, &[("a", "1"), ("b", "9")]); // mudou b
        assert_eq!(detect_conflicts(&head, &base, &proposed), vec!["b"]);
    }
}
