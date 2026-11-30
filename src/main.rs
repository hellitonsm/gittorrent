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
use std::collections::{BTreeMap, HashSet};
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

/// Inicializa o subscriber de logging com base em P2PGIT_LOG ou padrão.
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
    /// Lista o histórico (HEAD -> raiz) seguindo parent_hash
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
    /// Valida o MD5 de um arquivo baixado do manifesto '.binary'
    CheckBinary { file: String, expected_md5: String },
    /// Adiciona um arquivo binário ao manifesto '.binary' (MD5/SHA-256 + infohash opcional)
    AddBinary {
        file: String,
        #[arg(long)]
        description: Option<String>,
        /// BitTorrent infohash (40 hex) para busca/download via rede
        #[arg(long)]
        torrent_infohash: Option<String>,
    },
    /// Busca na rede BitTorrent os binários referenciados no `.binary` (via magnet) e valida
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
        #[arg(long)]
        encrypt: bool,
    },
    Status,
    Unlock,
    /// Gera 24 palavras sem persistir uma chave (JSON privado na saída padrão).
    Generate,
    /// Restaura a chave a partir de JSON com mnemonic e password pela entrada padrão.
    Restore,
    /// Mostra as palavras da chave existente (senha pela entrada padrão).
    Mnemonic,
    /// Exporta uma cópia do perfil, preservando sua criptografia.
    Export {
        #[arg(long)]
        out: PathBuf,
    },
    /// Valida e normaliza as 24 palavras recebidas pela entrada padrão.
    CheckWords,
    /// Salva as palavras recebidas pela entrada padrão em um arquivo privado.
    SaveWords {
        #[arg(long)]
        out: PathBuf,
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
    let root = Path::new(".p2pgit");
    fs::create_dir_all(root)?;
    anyhow::ensure!(
        fs::symlink_metadata(root)?.is_dir(),
        ".p2pgit deve ser um diretório local"
    );
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(root.join("recovery.lock"))?;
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
    fsutil::atomic_write(path, &serde_json::to_vec_pretty(&identity)?)?;
    fsutil::restrict_owner_readwrite(path)?;
    Ok(identity)
}

fn persist_server_update(
    identity: &RepoIdentity,
    record: &naming::RegistryRecord,
    registry: String,
    registry_key: String,
) -> anyhow::Result<()> {
    fs::create_dir_all(".p2pgit")?;
    let root = worktree::open_root(Path::new("."))?;
    let _operation_lock = worktree::lock_repository(&root)?;
    provenance::transition_identity(&root, identity)?;
    fsutil::atomic_write(
        &server_identity_path(),
        &serde_json::to_vec_pretty(identity)?,
    )?;
    fsutil::restrict_owner_readwrite(&server_identity_path())?;
    let mut aliases = AliasRegistry::load(Path::new(ALIASES_FILE))?;
    aliases.insert(record.alias_record())?;
    fsutil::atomic_write(
        Path::new(ALIASES_FILE),
        &serde_json::to_vec_pretty(&aliases)?,
    )?;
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
    let config = ServerConfig {
        name: record.alias.clone(),
        namespace: record.namespace.clone(),
        address: record.target_address.clone(),
        registry,
        registry_key,
    };
    fsutil::atomic_write(&server_config_path(), &serde_json::to_vec_pretty(&config)?)?;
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

fn read_head() -> Option<String> {
    fs::read_to_string(HEAD_FILE)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn require_head() -> anyhow::Result<String> {
    read_head()
        .ok_or_else(|| anyhow::anyhow!("Nenhum commit local. Execute 'p2pgit commit' primeiro."))
}

fn write_head(hash: &str) -> anyhow::Result<()> {
    fsutil::atomic_write(Path::new(HEAD_FILE), hash.as_bytes())
}

/// Lê um manifesto JSON (`.binary`, `.p2pdeps`, ...). Arquivo ausente vira
/// lista vazia; JSON corrompido é erro explícito — nunca `unwrap_or_default`,
/// que apagaria o manifesto na próxima gravação.
fn read_manifest<T: serde::de::DeserializeOwned>(path: &str) -> anyhow::Result<Vec<T>> {
    match fs::read_to_string(path) {
        Ok(raw) => Ok(serde_json::from_str(&raw)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

/// Salva o commit indexado pelo hash COMPLETO e atualiza o HEAD.
/// Escrita atômica: salva em .tmp, renomeia, depois atualiza o HEAD.
fn save_commit(root: &Dir, commit: &Commit) -> anyhow::Result<String> {
    let hash = commit.compute_hash();
    worktree::preflight_file(root, Path::new(HEAD_FILE))?;
    write_commit_record(root, commit, &hash)?;
    worktree::write_file(root, Path::new(HEAD_FILE), hash.as_bytes())?;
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
        {
            if provenance::valid_hash(hash) && hash.starts_with(prefix) {
                matches.push(hash.to_string());
            }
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
    let name = path.file_name().unwrap().to_str().unwrap();
    let hash = name
        .strip_prefix("commit_")
        .unwrap()
        .strip_suffix(".json")
        .unwrap();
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
    info!("Commit clonado: {}", commit.compute_hash());
    Ok(())
}

#[allow(dead_code)]
fn is_ancestor(ancestor_hash: &str, head_hash: &str) -> bool {
    let mut current = head_hash.to_string();
    let mut visited = HashSet::new();
    while visited.insert(current.clone()) {
        if current == ancestor_hash {
            return true;
        }
        let Ok(commit) = load_commit(&current) else {
            return false;
        };
        if !commit.is_signature_valid() {
            return false;
        }
        match commit.parent_hash {
            Some(parent) => current = parent,
            None => return false,
        }
    }
    false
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
            return Ok(current.compute_hash());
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

/// Merge 3-way para listas auxiliares (`.binary`, `.p2pdeps`) como um único valor.
#[allow(dead_code)]
fn merge_auxiliary<T: Clone + PartialEq>(
    name: &str,
    base: &[T],
    ours: &[T],
    theirs: &[T],
) -> anyhow::Result<Vec<T>> {
    let ours_changed = ours != base;
    let theirs_changed = theirs != base;
    if ours_changed && theirs_changed && ours != theirs {
        anyhow::bail!("conflito em {name}: alterado no HEAD e no PR");
    }
    Ok(if theirs_changed && !ours_changed {
        theirs.to_vec()
    } else {
        ours.to_vec()
    })
}

/// Aplica arquivos em staging e restaura arquivos anteriores em caso de falha.
fn apply_files_transactionally(
    root: &Path,
    files: &BTreeMap<String, String>,
    previous_files: Option<&BTreeMap<String, String>>,
    remove_removed: bool,
) -> anyhow::Result<()> {
    #[derive(Debug)]
    enum Change {
        Written {
            dest: PathBuf,
            previous: Option<Vec<u8>>,
        },
        Removed {
            dest: PathBuf,
            previous: Vec<u8>,
        },
    }

    fs::create_dir_all(root)?;
    safe_path::ensure_no_symlink(root)?;
    let root = root.canonicalize()?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let staging =
        std::env::temp_dir().join(format!("p2pgit-stage-{}-{}", std::process::id(), stamp));
    fs::create_dir_all(&staging)?;

    let result = (|| -> anyhow::Result<()> {
        // 1. Escreve tudo em staging antes de tocar a árvore real.
        for (path, content) in files {
            safe_path::validate_relative_path(path)?;
            let dest = safe_path::safe_join(&staging, path)?;
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
                safe_path::ensure_no_symlink(parent)?;
            }
            fs::write(dest, content)?;
        }

        let mut applied: Vec<Change> = Vec::new();
        let apply_result = (|| -> anyhow::Result<()> {
            // 2. Aplica escritas.
            for (path, content) in files {
                let dest = safe_path::safe_output_join(&root, path)?;
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                    safe_path::ensure_no_symlink(parent)?;
                }
                safe_path::ensure_no_symlink(&dest)?;
                let previous = fs::read(&dest).ok();
                fs::write(&dest, content)?;
                applied.push(Change::Written { dest, previous });
            }

            // 3. Remove arquivos que existiam antes e não estão mais no commit.
            if remove_removed {
                if let Some(previous_files) = previous_files {
                    for path in previous_files.keys() {
                        if files.contains_key(path) {
                            continue;
                        }
                        let dest = safe_path::safe_output_join(&root, path)?;
                        safe_path::ensure_no_symlink(&dest)?;
                        if let Ok(previous) = fs::read(&dest) {
                            fs::remove_file(&dest)?;
                            applied.push(Change::Removed { dest, previous });
                        }
                    }
                }
            }
            Ok(())
        })();

        if let Err(error) = apply_result {
            // rollback best-effort
            for change in applied.iter().rev() {
                match change {
                    Change::Written { dest, previous } => {
                        if let Some(previous) = previous {
                            let _ = fs::write(dest, previous);
                        } else {
                            let _ = fs::remove_file(dest);
                        }
                    }
                    Change::Removed { dest, previous } => {
                        let _ = fs::write(dest, previous);
                    }
                }
            }
            return Err(error);
        }

        Ok(())
    })();

    let _ = fs::remove_dir_all(&staging);
    result
}

/// Grava manifestos `.binary`/`.p2pdeps` com rollback em caso de falha.
#[allow(dead_code)]
fn apply_manifest_transactionally(root: &Path, manifests: &[(&str, String)]) -> anyhow::Result<()> {
    let root = root.canonicalize()?;
    let mut applied: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
    let result = (|| -> anyhow::Result<()> {
        for (name, content) in manifests {
            let dest = root.join(name);
            safe_path::ensure_no_symlink(&dest)?;
            let previous = fs::read(&dest).ok();
            fsutil::atomic_write(&dest, content.as_bytes())?;
            applied.push((dest, previous));
        }
        Ok(())
    })();
    if let Err(error) = result {
        for (dest, previous) in applied.iter().rev() {
            if let Some(previous) = previous {
                let _ = fs::write(dest, previous);
            } else {
                let _ = fs::remove_file(dest);
            }
        }
        return Err(error);
    }
    Ok(())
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
    Ok(if theirs != base {
        theirs.clone()
    } else {
        ours.clone()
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
///
/// Cada dependência é resolvida na DHT (`fetch_pinned_commit`, que valida
/// assinatura, autor e o **hash fixado**) e gravada no `mount_path`.
/// A recursão respeita `depth` e detecta ciclos pela dupla
/// (alvo, hash fixado) já visitada — um ciclo é ignorado, não trava.
/// Falhas de resolução individual são registradas em `resolved`; falhas de escrita propagam.
#[cfg(feature = "network")]
#[allow(clippy::too_many_arguments)]
async fn mount_dependencies(
    head: &Commit,
    root: &Dir,
    boot: &[String],
    relays: &[String],
    policy: GuardPolicy,
    depth: u32,
    visited: &mut HashSet<String>,
    resolved: &mut Vec<serde_json::Value>,
) -> anyhow::Result<()> {
    if depth == 0 {
        return Ok(());
    }
    for dep in &head.linked_repos {
        let id = network::dep_identity_key(&dep.target_address_or_alias, &dep.pinned_commit_hash);
        if !visited.insert(id) {
            warn!(
                "[deps] ciclo detectado em '{}' — dependência ignorada",
                dep.target_address_or_alias
            );
            continue;
        }

        match p2p::fetch_pinned_commit(
            &dep.target_address_or_alias,
            &dep.pinned_commit_hash,
            boot,
            relays,
            policy,
        )
        .await
        {
            Ok((address, commit)) => {
                let mounted = (|| -> anyhow::Result<Dir> {
                    let mount = worktree::open_mount(root, Path::new(&dep.mount_path))?;
                    network::validate_existing_binaries(&commit, Some(&mount))?;
                    let hash = commit.compute_hash();
                    worktree::preflight_file(&mount, Path::new(HEAD_FILE))?;
                    worktree::preflight_file(&mount, &commit_record_path(&hash))?;
                    write_commit_files(&mount, &commit)?;
                    save_commit(&mount, &commit)?;
                    Ok(mount)
                })();
                let mount = match mounted {
                    Ok(mount) => mount,
                    Err(error) => {
                        resolved.push(serde_json::json!({
                            "name": dep.name,
                            "target": dep.target_address_or_alias,
                            "pinned_commit_hash": dep.pinned_commit_hash,
                            "mount_path": dep.mount_path,
                            "status": "failed",
                            "reason": format!("{error:#}"),
                        }));
                        warn!("[deps] falha ao montar '{}': {error:#}", dep.name);
                        continue;
                    }
                };
                resolved.push(serde_json::json!({
                    "name": dep.name,
                    "target": dep.target_address_or_alias,
                    "address": address,
                    "pinned_commit_hash": dep.pinned_commit_hash,
                    "mount_path": dep.mount_path,
                    "status": "ok",
                }));
                info!(
                    "Dependência '{}' montada em '{}' ({} arquivo(s)).",
                    dep.name,
                    dep.mount_path,
                    commit.files.len()
                );
                // Recursão: deps da dep (um nível menos).
                if depth > 1 {
                    Box::pin(mount_dependencies(
                        &commit,
                        &mount,
                        boot,
                        relays,
                        policy,
                        depth - 1,
                        visited,
                        resolved,
                    ))
                    .await?;
                }
            }
            Err(e) => {
                resolved.push(serde_json::json!({
                    "name": dep.name,
                    "target": dep.target_address_or_alias,
                    "pinned_commit_hash": dep.pinned_commit_hash,
                    "mount_path": dep.mount_path,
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
async fn mount_cloned_dependencies(
    head: &Commit,
    root: &Dir,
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
    let mut visited = HashSet::new();
    let mut resolved: Vec<serde_json::Value> = Vec::new();
    mount_dependencies(
        head,
        root,
        &boot,
        relays,
        policy,
        depth,
        &mut visited,
        &mut resolved,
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

    anyhow::bail!("Não foi possível resolver '{}'. Forneça um arquivo .json de commit ou um alias registrado.", target)
}

async fn service_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate()).expect("registrando SIGTERM");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
    }
    #[cfg(windows)]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_tracing();
    let cli = Cli::parse();

    match cli.command {
        Commands::Gui => desktop::launch()?,
        Commands::Profile { command } => match command {
            ProfileCommands::Create { encrypt } => profile::create(encrypt)?,
            ProfileCommands::Status => profile::status()?,
            ProfileCommands::Generate => profile::generate_words()?,
            ProfileCommands::Restore => profile::restore()?,
            ProfileCommands::Mnemonic => profile::show_words()?,
            ProfileCommands::CheckWords => profile::check_words()?,
            ProfileCommands::Export { out } => profile::export(&out)?,
            ProfileCommands::SaveWords { out } => profile::save_words(&out)?,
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
                .await?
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
                let pending = match existing_pending {
                    Some(pending) => pending,
                    None => {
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
                    }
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

            let root = worktree::open_root(Path::new("."))?;
            let _operation_lock = worktree::lock_repository(&root)?;
            anyhow::ensure!(
                !Path::new(IDENTITY_FILE).exists(),
                "Já existe uma identidade neste repositório"
            );
            let previous = provenance::local_head(&root)?;
            let id = RepoIdentity::generate(alias.clone());
            provenance::ensure_origin(&root, &id, previous.as_ref())?;
            fs::create_dir_all(".p2pgit")?;
            prepare_state_directory(Path::new(".p2pgit"))?;
            fsutil::atomic_write(Path::new(IDENTITY_FILE), &serde_json::to_vec_pretty(&id)?)?;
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
            info!(
                "Chave Privada      : [SALVA EM {} - NÃO COMPARTILHE]",
                IDENTITY_FILE
            );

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

            let root = worktree::open_root(Path::new("."))?;
            let _operation_lock = worktree::lock_repository(&root)?;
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
                previous.as_ref().map(Commit::compute_hash),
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
            let hash = save_commit(&root, &commit)?;
            info!("Commit criado e assinado! Hash: {}", hash);
            info!(
                "Pronto para semear (seed) via DHT/Torrent: .p2pgit/commit_{}.json",
                &hash[..12]
            );
        }

        Commands::Log => {
            let root = worktree::open_root(Path::new("."))?;
            let head = provenance::local_head(&root)?.context("Sem commits")?;
            let ancestry = provenance::load_graph(&root, &head)?;
            let graph = provenance::validate_graph(&head, &ancestry)?;
            let mut pending = vec![head.compute_hash()];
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
            let prefix = match hash {
                Some(h) => h,
                None => require_head()?,
            };
            let commit = load_commit(&prefix)?;
            info!("Hash     : {}", commit.compute_hash());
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
            let commit = load_commit(&hash)?;

            let root = worktree::open_root(Path::new("."))?;
            let _operation_lock = worktree::lock_repository(&root)?;
            provenance::load_graph(&root, &commit)?;
            // Restaura apenas código assinado e inspecionado.
            client_download_guard(&commit, policy)?;

            let files = commit.files.clone();
            let write_root = std::env::current_dir()?;
            let previous_files = read_head()
                .and_then(|h| load_commit(&h).ok())
                .map(|c| c.files);
            tokio::task::spawn_blocking(move || {
                apply_files_transactionally(&write_root, &files, previous_files.as_ref(), true)
            })
            .await??;
            let full = commit.compute_hash();
            write_head(&full)?;
            info!(
                "Checkout do commit {} concluído (HEAD detached). Arquivos não commitados podem ter sido sobrescritos.",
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

            // 1. Caminho local simples: arquivo de commit existente.
            if Path::new(&target).exists() {
                let commit: Commit = serde_json::from_str(&fs::read_to_string(&target)?)?;
                client_download_guard_at(&commit, policy, out_path)?;
                let root = worktree::open_root(out_path)?;
                #[cfg(feature = "network")]
                if depth > 0 {
                    worktree::preflight_file(&root, Path::new(".p2pgit/deps.lock"))?;
                }
                write_clone(&root, out_path, &commit)?;

                // Fase 3: monta dependências (a DHT continua disponível).
                #[cfg(feature = "network")]
                mount_cloned_dependencies(&commit, &root, &bootstrap, &relays, policy, depth)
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
                        let head_hash = fetched.head.compute_hash();
                        worktree::preflight_file(&root, Path::new(HEAD_FILE))?;
                        worktree::preflight_file(&root, &commit_record_path(&head_hash))?;
                        if depth > 0 {
                            worktree::preflight_file(&root, Path::new(".p2pgit/deps.lock"))?;
                        }
                        for commit in &fetched.chain {
                            worktree::preflight_file(
                                &root,
                                &commit_record_path(&commit.compute_hash()),
                            )?;
                        }
                        write_clone(&root, out_path, &fetched.head)?;
                        for commit in fetched.chain.iter().rev() {
                            write_commit_record(&root, commit, &commit.compute_hash())?;
                        }
                        save_commit(&root, &fetched.head)?;
                        info!(
                            "Clonado da DHT: {} ({} commit(s) no histórico).",
                            fetched.address,
                            fetched.chain.len() + 1
                        );
                        // Fase 3: monta as dependências .p2pdeps (recursivo, com ciclo).
                        mount_cloned_dependencies(
                            &fetched.head,
                            &root,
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
            for ancestor in &bundle.ancestry {
                write_commit_record(&root, ancestor, &ancestor.compute_hash())?;
            }
            write_clone(&root, out_path, &bundle.head)?;
            save_commit(&root, &bundle.head)?;
        }

        Commands::CreatePr {
            target_address,
            out,
            bootstrap,
            relays,
        } => {
            let id = read_identity()?;

            let registry = AliasRegistry::load(Path::new(ALIASES_FILE))?;
            let target_address = if provenance::address_key(&target_address).is_ok() {
                target_address
            } else if let Some(record) = registry.resolve(&target_address, DEFAULT_CLIENT_NAMESPACE)
            {
                anyhow::ensure!(record.is_valid(), "Alias local inválido");
                record.target_address.clone()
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
            let head = require_head()?;
            let proposed = load_commit(&head)?;
            anyhow::ensure!(
                proposed.author_pubkey == id.public_key_hex && proposed.origin.is_some(),
                "Faça um commit no fork com o protocolo atual antes de criar o PR"
            );
            let root = worktree::open_root(Path::new("."))?;
            let ancestry = provenance::load_graph(&root, &proposed)?;
            let base = fork_point(
                &proposed,
                &ancestry,
                &provenance::address_key(&target_address)?,
            )?;
            let pr = PullRequest::create(
                &id,
                target_address.clone(),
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

            let root = worktree::open_root(Path::new("."))?;
            let _operation_lock = worktree::lock_repository(&root)?;
            let current =
                provenance::local_head(&root)?.context("Repositório de destino sem HEAD")?;
            anyhow::ensure!(
                current.author_pubkey == id.public_key_hex,
                "HEAD de destino não pertence ao mantenedor"
            );
            let head_hash = current.compute_hash();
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
                    &pr.proposed_commit.compute_hash()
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
                Some(current.compute_hash()),
                format!(
                    "Merge PR de {}: {}",
                    pr.fork_author_pubkey, pr.proposed_commit.message
                ),
                merged_files,
                binaries,
                deps,
                false,
            )?;
            merged_commit.set_provenance(&id, origin, vec![pr.proposed_commit.compute_hash()])?;
            let objects: BTreeMap<String, Commit> = ours
                .into_iter()
                .chain(pr.ancestry.iter().cloned())
                .chain([current.clone(), pr.proposed_commit.clone()])
                .map(|c| (c.compute_hash(), c))
                .collect();
            let ancestry: Vec<_> = objects.values().cloned().collect();
            provenance::validate_graph(&merged_commit, &ancestry)?;

            worktree::validate_commit_paths(&merged_commit)?;
            let root = worktree::open_root(Path::new("."))?;
            worktree::preflight_file(&root, Path::new(HEAD_FILE))?;
            worktree::preflight_file(&root, &commit_record_path(&merged_commit.compute_hash()))?;
            worktree::preflight_commit(&root, &merged_commit)?;
            let hash = merged_commit.compute_hash();
            let record = serde_json::to_vec_pretty(&merged_commit)?;
            let mut staged_ancestors = Vec::new();
            for (ancestor_hash, ancestor) in &objects {
                staged_ancestors.push(worktree::stage_file(
                    &root,
                    &commit_record_path(ancestor_hash),
                    serde_json::to_vec(ancestor)?.as_slice(),
                )?);
            }
            let staged_record =
                worktree::stage_file(&root, &commit_record_path(&hash), record.as_slice())?;
            let staged_head = worktree::stage_file(&root, Path::new(HEAD_FILE), hash.as_bytes())?;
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
            let mut staged_files = Vec::new();
            for (path, content) in &merged_commit.files {
                if !current.files.contains_key(path) {
                    anyhow::ensure!(
                        worktree::read_existing_file(&root, Path::new(path))?.is_none(),
                        "Arquivo local não rastreado seria substituído: {path}"
                    );
                }
                staged_files.push(worktree::stage_file(
                    &root,
                    Path::new(path),
                    content.as_bytes(),
                )?);
            }
            staged_files.push(worktree::stage_file(
                &root,
                Path::new(BINARIES_FILE),
                serde_json::to_vec(&merged_commit.external_binaries)?.as_slice(),
            )?);
            staged_files.push(worktree::stage_file(
                &root,
                Path::new(DEPS_FILE),
                serde_json::to_vec(&merged_commit.linked_repos)?.as_slice(),
            )?);
            for path in current
                .files
                .keys()
                .filter(|path| !merged_commit.files.contains_key(*path))
            {
                worktree::preflight_file(&root, Path::new(path))?;
            }
            for staged in staged_ancestors {
                staged.publish()?;
            }
            staged_record.publish()?;
            for staged in staged_files {
                staged.publish()?;
            }
            for path in current
                .files
                .keys()
                .filter(|path| !merged_commit.files.contains_key(*path))
            {
                worktree::remove_file(&root, Path::new(path))?;
            }
            staged_head.publish()?;
            info!("PR aprovado! Novo commit oficial assinado: {}", hash);
            info!(
                "Merge aplicado ao diretório de trabalho ({} arquivo(s)).",
                merged_commit.files.len()
            );
        }

        Commands::ListPrs { bootstrap, relays } => {
            let id = read_identity()?;

            // 1. Inbox local (PRs recebidos pelo daemon via gossipsub).
            let inbox: Vec<PullRequest> =
                match fs::read_to_string(Path::new(".p2pgit/inbox-prs.json")) {
                    Ok(raw) => serde_json::from_str(&raw)?,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                    Err(error) => return Err(error.into()),
                };

            // 2. Índice de PRs na DHT (caminho determinístico).
            #[cfg(feature = "network")]
            let from_dht: Vec<PullRequest> = {
                let boot = if bootstrap.is_empty() {
                    p2p::default_bootstrap()
                } else {
                    bootstrap
                };
                match p2p::list_prs(&id.onion_like_address, &boot, &relays).await {
                    Ok(prs) => prs,
                    Err(e) => {
                        warn!("[pr] índice de PRs não consultado: {}", e);
                        Vec::new()
                    }
                }
            };
            #[cfg(not(feature = "network"))]
            let from_dht: Vec<PullRequest> = {
                let _ = (bootstrap, relays);
                Vec::new()
            };

            // 3. Mescla e revalida TUDO (nada da rede entra sem validação).
            let mut seen: HashSet<&str> = HashSet::new();
            let mut valid: Vec<&PullRequest> = Vec::new();
            for p in from_dht.iter().chain(inbox.iter()) {
                if seen.insert(p.pr_id.as_str())
                    && p.target_repo_address == id.onion_like_address
                    && p.is_valid()
                {
                    valid.push(p);
                }
            }

            if valid.is_empty() {
                info!(
                    "Nenhum PR válido para {} (o daemon precisa estar ouvindo 'p2pgit/pr/{}/v2').",
                    id.onion_like_address, id.onion_like_address
                );
                return Ok(());
            }
            info!("{} PR(s) para {}:", valid.len(), id.onion_like_address);
            for p in &valid {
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
            }
        }

        Commands::Status { json } => {
            let root = worktree::open_root(Path::new("."))?;
            let file = worktree::read_existing_file(&root, Path::new(IDENTITY_FILE))?
                .context("Esta pasta não contém um repositório GitTorrent inicializado.")?;
            let id: RepoIdentity = serde_json::from_reader(file)?;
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
                    "head": head.as_ref().map(Commit::compute_hash), "upstream": upstream,
                    "origin_verified": origin.is_some()})
                );
                return Ok(());
            }

            info!("Endereço : {}", id.onion_like_address);
            info!("Pubkey   : {}", id.public_key_hex);
            match read_head() {
                Some(h) => info!("HEAD     : {}", h),
                None => info!("HEAD     : (sem commits)"),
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
                info!("Commit VÁLIDO: {}", bundle.head.compute_hash());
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
            let root = worktree::open_root(Path::new("."))?;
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
                .unwrap_or(Path::new("."));
            let mut file = tempfile::NamedTempFile::new_in(parent)?;
            file.write_all(&bytes)?;
            file.as_file().sync_all()?;
            file.persist_noclobber(&out)?;
            info!("Histórico assinado exportado: {}", out.display());
        }

        Commands::CheckBinary { file, expected_md5 } => {
            let content = fs::read(&file)?;
            repo::verify_md5(&content, &expected_md5)?;
            info!("MD5 OK: '{}' confere com o manifesto '.binary'.", file);
        }

        Commands::AddBinary {
            file,
            description,
            torrent_infohash,
        } => {
            let file_path = file.replace('\\', "/").trim_start_matches("./").to_owned();
            worktree::validate_relative_path(&file_path)?;
            let content = fs::read(&file)?;
            let md5 = repo::compute_md5_hex(&content);
            let sha256 = repo::compute_sha256_hex(&content);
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
            let entry = BinaryManifestEntry {
                file_path: file_path.clone(),
                md5_hash: md5.clone(),
                sha256_hash: Some(sha256.clone()),
                torrent_infohash: torrent_infohash.clone(),
                description: description.unwrap_or_else(|| "binário externo".to_string()),
            };

            let mut binaries: Vec<BinaryManifestEntry> = read_manifest(BINARIES_FILE)?;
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
            let binaries: Vec<BinaryManifestEntry> = read_manifest(BINARIES_FILE)?;
            if binaries.is_empty() {
                info!("Nenhum binário em {} — nada a baixar.", BINARIES_FILE);
            }
            let mut results: Vec<serde_json::Value> = Vec::new();

            worktree::validate_binary_paths(&binaries)?;
            let repo_root = worktree::open_root(Path::new("."))?;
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
                serde_json::to_vec_pretty(&results)?.as_slice(),
            )?;
            info!("Resultados de fetch-binaries salvos em .p2pgit/binaries.lock");

            for r in &results {
                let status = r["status"].as_str().unwrap_or("unknown");
                let path = r["file_path"].as_str().unwrap_or("?");
                if status == "ok" {
                    info!(
                        "OK      : {} (download + validação MD5/SHA-256 concluídos)",
                        path
                    );
                } else if status == "skipped" {
                    info!(
                        "IGNORADO: {} ({})",
                        path,
                        r["reason"].as_str().unwrap_or("sem infohash")
                    );
                } else {
                    info!(
                        "FALHOU  : {} ({})",
                        path,
                        r["reason"].as_str().unwrap_or("erro")
                    );
                }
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
            let target_address = if RepoIdentity::verify_address(&target).is_ok() {
                target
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

            // 3. Hash fixado: informado ou HEAD atual do alvo na DHT.
            let pinned_hash = match pin {
                Some(p) => {
                    anyhow::ensure!(
                        p.len() == 64 && p.bytes().all(|b| b.is_ascii_hexdigit()),
                        "use o hash completo (64 hex) em --pin (veja 'p2pgit log')."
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
                        let head_hash = fetched.head.compute_hash();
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
            let mut deps: Vec<LinkedRepository> = read_manifest(DEPS_FILE)?;
            if let Some(existing) = deps.iter_mut().find(|d| d.name == dep_name) {
                *existing = entry;
                info!("Dependência '{}' ATUALIZADA em {}.", dep_name, DEPS_FILE);
            } else {
                deps.push(entry);
                info!("Dependência '{}' adicionada a {}.", dep_name, DEPS_FILE);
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

    /// Commit de teste com os arquivos informados.
    fn commit_with(id: &RepoIdentity, files: &[(&str, &str)]) -> Commit {
        let mut map = BTreeMap::new();
        for (path, content) in files {
            map.insert((*path).to_string(), (*content).to_string());
        }
        Commit::create_signed(id, None, "m".into(), map, vec![], vec![], false).unwrap()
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
            pinned_commit_hash: "hash".into(),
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
        assert!(detect_conflicts(&head, &base, &proposed).is_empty());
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
        assert!(detect_conflicts(&head, &base, &proposed).is_empty());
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
