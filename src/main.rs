mod fsutil;
mod identity;
mod naming;
mod network;
#[cfg(feature = "network")]
mod p2p;
mod repo;
mod sanitizer;
mod service;

use anyhow::Context;
use clap::{Parser, Subcommand};
use identity::RepoIdentity;
use network::{
    client_download_guard, client_download_guard_at, AliasRecord, AliasRegistry, GuardPolicy,
    DEFAULT_NAMESPACE,
};
use repo::{BinaryManifestEntry, Commit, LinkedRepository, PullRequest};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
// `warn` só é usado nos caminhos com feature 'network'.
#[cfg_attr(not(feature = "network"), allow(unused_imports))]
use tracing::{info, warn, Level};
use tracing_subscriber::EnvFilter;

const DEFAULT_CLIENT_NAMESPACE: &str = DEFAULT_NAMESPACE;

const IDENTITY_FILE: &str = ".p2pgit/identity.json";
const HEAD_FILE: &str = ".p2pgit/HEAD";
const ALIASES_FILE: &str = ".p2pgit/aliases.json";
const BINARIES_FILE: &str = ".binary";
const DEPS_FILE: &str = ".p2pdeps";

/// Inicializa o subscriber de logging com base em P2PGIT_LOG ou padrão.
fn init_tracing() {
    let filter = EnvFilter::from_default_env().add_directive(Level::INFO.into());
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
    Status,
    /// Valida um endereço .p2pgit ou um arquivo de commit
    Verify { target: String },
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

fn server_identity_path() -> PathBuf {
    PathBuf::from(IDENTITY_FILE)
}

fn server_config_path() -> PathBuf {
    PathBuf::from(".p2pgit/server.json")
}

fn read_server_identity() -> anyhow::Result<RepoIdentity> {
    let identity = read_identity()?;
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
    fsutil::read_private_json(Path::new(IDENTITY_FILE))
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
    fsutil::atomic_write(
        &server_identity_path(),
        &serde_json::to_vec_pretty(identity)?,
    )?;
    fsutil::restrict_owner_readwrite(&server_identity_path())?;
    let mut aliases = AliasRegistry::load(Path::new(ALIASES_FILE))?;
    aliases.insert(record.alias_record())?;
    aliases.save(Path::new(ALIASES_FILE))?;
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
    fs::write(HEAD_FILE, hash)?;
    Ok(())
}

/// Salva o commit indexado pelo hash COMPLETO e atualiza o HEAD.
/// Escrita atômica: salva em .tmp, renomeia, depois atualiza o HEAD.
fn save_commit(commit: &Commit) -> anyhow::Result<String> {
    let hash = commit.compute_hash();
    let tmp = format!(".p2pgit/.tmp_commit_{}.json", &hash[..8]);
    let final_path = format!(".p2pgit/commit_{}.json", hash);

    // Garante que o diretório .p2pgit existe.
    fs::create_dir_all(".p2pgit")?;

    // Escreve no arquivo temporário.
    fs::write(&tmp, serde_json::to_string_pretty(commit)?)?;

    // Rename atômico para o destino final.
    fs::rename(&tmp, &final_path)?;

    // Atualiza o HEAD por último — se falhar, o commit já está salvo.
    write_head(&hash)?;

    Ok(hash)
}

/// Localiza um commit pelo prefixo do hash (mínimo 4 caracteres).
fn find_commit_file(prefix: &str) -> anyhow::Result<PathBuf> {
    anyhow::ensure!(
        prefix.len() >= 4,
        "Prefixo de hash muito curto (mínimo 4 caracteres)."
    );
    if let Ok(entries) = fs::read_dir(".p2pgit") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(mid) = name
                .strip_prefix("commit_")
                .and_then(|s| s.strip_suffix(".json"))
            {
                if mid.starts_with(prefix) {
                    return Ok(entry.path());
                }
            }
        }
    }
    anyhow::bail!("Nenhum commit encontrado com o prefixo '{}'.", prefix)
}

fn load_commit(prefix: &str) -> anyhow::Result<Commit> {
    let path = find_commit_file(prefix)?;
    serde_json::from_str(&fs::read_to_string(&path)?)
        .map_err(|e| anyhow::anyhow!("Commit inválido em {}: {}", path.display(), e))
}

/// Escreve os arquivos do commit no diretório de saída do clone.
fn write_clone(out_path: &Path, commit: &Commit) -> anyhow::Result<()> {
    write_commit_files(out_path, commit)?;
    info!(
        "Código verificado e clonado em '{}' ({} arquivo(s)).",
        out_path.display(),
        commit.files.len()
    );
    info!("Commit clonado: {}", commit.compute_hash());
    Ok(())
}

/// Escreve apenas os arquivos do commit (sem log) — usado no `mount_path`
/// das dependências `.p2pdeps`.
/// Ponto de divergência do fork: o primeiro commit da cadeia (andando do HEAD
/// para trás) que NÃO foi assinado por esta identidade — ou seja, o commit do
/// repositório original de onde o fork partiu. `None` se a cadeia inteira é do
/// fork (repo nasceu aqui).
fn fork_point(head_hash: &str, my_pubkey: &str) -> Option<String> {
    let mut current = head_hash.to_string();
    let mut visited = HashSet::new();
    while !visited.contains(&current) {
        visited.insert(current.clone());
        let Ok(commit) = load_commit(&current) else {
            return None; // histórico incompleto: não dá para afirmar
        };
        if !commit.author_pubkey.eq_ignore_ascii_case(my_pubkey) {
            return Some(current); // primeiro commit que não é nosso = fork point
        }
        match commit.parent_hash {
            Some(parent) => current = parent,
            None => return None,
        }
    }
    None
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

/// Se o fork alterou o campo em relação à base, assume o dele; senão a base.
fn pick_changed<T: PartialEq + Clone>(base: T, forked: &T) -> T {
    if base == *forked {
        base
    } else {
        forked.clone()
    }
}

fn write_commit_files(out_path: &Path, commit: &Commit) -> anyhow::Result<()> {
    fs::create_dir_all(out_path)?;
    for (path, content) in &commit.files {
        let dest = out_path.join(path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(dest, content)?;
    }
    Ok(())
}

/// Monta as dependências `.p2pdeps` do commit em `<base>/<mount_path>`.
///
/// Cada dependência é resolvida na DHT (`fetch_pinned_commit`, que valida
/// assinatura, autor e o **hash fixado**) e gravada no `mount_path`.
/// A recursão respeita `depth` e detecta ciclos pela dupla
/// (alvo, hash fixado) já visitada — um ciclo é ignorado, não trava.
/// Falhas individuais são registradas em `resolved` sem abortar o clone.
#[cfg(feature = "network")]
#[allow(clippy::too_many_arguments)]
async fn mount_dependencies(
    head: &Commit,
    base: &Path,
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
                let mount = base.join(&dep.mount_path);
                write_commit_files(&mount, &commit)?;
                // Metadados da dep no mount point (permite `log` local ali).
                let meta = mount.join(".p2pgit");
                fs::create_dir_all(&meta)?;
                fs::write(
                    meta.join(format!("commit_{}.json", commit.compute_hash())),
                    serde_json::to_string_pretty(&commit)?,
                )?;
                fs::write(meta.join("HEAD"), commit.compute_hash())?;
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
                    mount.display(),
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

/// Baixa um magnet BitTorrent via cliente externo (`aria2c`).
/// Requer `aria2c` instalado no sistema (ou outro cliente compatível).
/// Faz download para um .tmp e só move para o destino após validação.
async fn download_via_magnet(magnet: &str, out_path: &Path) -> anyhow::Result<()> {
    let tmp_path = out_path.with_extension("tmp");

    // Garante que o diretório de destino existe.
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut cmd = tokio::process::Command::new("aria2c");
    cmd.arg(magnet).arg("-o").arg(&tmp_path);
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
        // Limpa o tmp em caso de falha.
        let _ = fs::remove_file(&tmp_path);
        anyhow::bail!("aria2c falhou com exit code {:?}", status.code());
    }
    if !tmp_path.exists() {
        anyhow::bail!("aria2c não produziu o arquivo em {}", tmp_path.display());
    }

    // Move para o destino final.
    fs::rename(&tmp_path, out_path)?;
    Ok(())
}

/// Resolve `bootstrap` (padrão `~/.p2pgit/bootstrap.txt`), monta as
/// dependências `.p2pdeps` do clone e grava `.p2pgit/deps.lock`.
#[cfg(feature = "network")]
async fn mount_cloned_dependencies(
    head: &Commit,
    out_path: &Path,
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
        out_path,
        &boot,
        relays,
        policy,
        depth,
        &mut visited,
        &mut resolved,
    )
    .await?;

    let meta = out_path.join(".p2pgit");
    fs::create_dir_all(&meta)?;
    fs::write(
        meta.join("deps.lock"),
        serde_json::to_string_pretty(&resolved)?,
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
                anyhow::bail!("service host está disponível somente no Windows");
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
                let current = naming::resolve_name(
                    &registry,
                    &registry_key,
                    registry_ca.as_deref(),
                    registry_tls,
                    &name,
                    &namespace,
                )
                .await?;
                confirm_server_recovery(&current.qualified(), cli.yes)?;
                let identity = RepoIdentity::generate(None);
                let updated = naming::recover_name(
                    &registry,
                    &registry_key,
                    registry_ca.as_deref(),
                    registry_tls,
                    &recovery,
                    &identity,
                    &name,
                    &namespace,
                    current.version,
                )
                .await?;
                persist_server_update(&identity, &updated, registry, registry_key)?;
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

            let id = RepoIdentity::generate(alias.clone());
            fs::create_dir_all(".p2pgit")?;
            fsutil::atomic_write(Path::new(IDENTITY_FILE), &serde_json::to_vec_pretty(&id)?)?;
            fsutil::restrict_owner_readwrite(Path::new(IDENTITY_FILE))?;

            // Arquivos padrão `.binary` e `.p2pdeps`.
            let default_binaries: Vec<BinaryManifestEntry> = vec![];
            let default_deps: Vec<LinkedRepository> = vec![];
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

            // Varredura recursiva do diretório (respeita .p2pgitignore).
            let files =
                tokio::task::spawn_blocking(|| repo::collect_files(Path::new("."))).await??;

            let binaries: Vec<BinaryManifestEntry> =
                serde_json::from_str(&fs::read_to_string(BINARIES_FILE)?)?;
            let linked_repos: Vec<LinkedRepository> =
                serde_json::from_str(&fs::read_to_string(DEPS_FILE)?)?;

            let commit = Commit::create_signed(
                &id,
                read_head(),
                message,
                files,
                binaries,
                linked_repos,
                force_text,
            )?;

            let hash = save_commit(&commit)?;
            info!("Commit criado e assinado! Hash: {}", hash);
            info!(
                "Pronto para semear (seed) via DHT/Torrent: .p2pgit/commit_{}.json",
                &hash[..12]
            );
        }

        Commands::Log => {
            let mut current = require_head()?;
            let mut visited = HashSet::new();
            let mut index = 0u64;

            while !visited.contains(&current) {
                visited.insert(current.clone());
                let commit = match load_commit(&current) {
                    Ok(c) => c,
                    Err(_) => {
                        // Commits vindos de forks podem não existir localmente.
                        info!(
                            "{}  (commit ausente localmente — histórico incompleto)",
                            &current[..12.min(current.len())]
                        );
                        break;
                    }
                };
                info!(
                    "{}  {}  {}",
                    &current[..12.min(current.len())],
                    commit.timestamp,
                    commit.message
                );
                index += 1;
                match commit.parent_hash {
                    Some(parent) => current = parent,
                    None => break,
                }
            }
            info!("({} commit(s) no histórico)", index);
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

            // Restaura apenas código assinado e inspecionado.
            client_download_guard(&commit, policy)?;

            let files: Vec<(String, String)> = commit.files.clone().into_iter().collect();
            let write_result = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                for (path, content) in &files {
                    let dest = Path::new(path);
                    if let Some(parent) = dest.parent() {
                        if !parent.as_os_str().is_empty() {
                            fs::create_dir_all(parent)?;
                        }
                    }
                    fs::write(dest, content)?;
                }
                Ok(())
            })
            .await?;
            write_result?;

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
                write_clone(out_path, &commit)?;

                // Fase 3: monta dependências (a DHT continua disponível).
                #[cfg(feature = "network")]
                let _ = mount_cloned_dependencies(
                    &commit, out_path, &bootstrap, &relays, policy, depth,
                )
                .await;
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
                        // Histórico completo primeiro (do mais antigo p/ o mais recente), e o
                        // HEAD também — sem ele `log`/`fork_point` não acham o
                        // commit localmente.
                        let meta = out_path.join(".p2pgit");
                        fs::create_dir_all(&meta)?;
                        for commit in fetched.chain.iter().rev() {
                            let h = commit.compute_hash();
                            fs::write(
                                meta.join(format!("commit_{}.json", h)),
                                serde_json::to_string_pretty(commit)?,
                            )?;
                        }
                        write_clone(out_path, &fetched.head)?;
                        let h = fetched.head.compute_hash();
                        fs::write(
                            meta.join(format!("commit_{}.json", h)),
                            serde_json::to_string_pretty(&fetched.head)?,
                        )?;
                        fs::write(meta.join("HEAD"), &h)?;
                        info!(
                            "Clonado da DHT: {} ({} commit(s) no histórico).",
                            fetched.address,
                            fetched.chain.len() + 1
                        );
                        // Fase 3: monta as dependências .p2pdeps (recursivo, com ciclo).
                        let _ = mount_cloned_dependencies(
                            &fetched.head,
                            out_path,
                            &boot,
                            &relays,
                            policy,
                            depth,
                        )
                        .await;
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
            let commit: Commit = serde_json::from_str(&fs::read_to_string(&commit_path)?)?;
            client_download_guard(&commit, policy)?;
            write_clone(out_path, &commit)?;
        }

        Commands::CreatePr {
            target_address,
            out,
            bootstrap,
            relays,
        } => {
            let id = read_identity()?;

            // O alvo precisa ser um endereço .p2pgit válido ou um alias
            // registrado. (Alias também terminam em ".p2pgit" — por isso o
            // registro local é consultado antes da validação de endereço.)
            let registry = AliasRegistry::load(Path::new(ALIASES_FILE))?;
            let is_address = RepoIdentity::verify_address(&target_address).is_ok();
            let is_alias = registry
                .resolve(&target_address, DEFAULT_CLIENT_NAMESPACE)
                .is_some();
            if !is_address && !is_alias {
                anyhow::bail!(
                    "Alvo '{}' não é um endereço .p2pgit válido nem um alias registrado.",
                    target_address
                );
            }

            let head = require_head()?;
            let proposed = load_commit(&head)?;
            let base = fork_point(&head, &id.public_key_hex);

            let pr = PullRequest::create(
                &id,
                target_address.clone(),
                proposed,
                head.clone(),
                base.clone(),
            )?;

            let out_file = out.unwrap_or_else(|| format!("pr_{}.json", pr.pr_id));
            fs::write(&out_file, serde_json::to_string_pretty(&pr)?)?;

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
            let pr: PullRequest = serde_json::from_str(&fs::read_to_string(&pr_file)?)?;

            // 1. O PR deve ser destinado a ESTE repositório.
            if pr.target_repo_address != id.onion_like_address {
                anyhow::bail!(
                    "Este PR é destinado a outro repositório ({}), não a este ({})",
                    pr.target_repo_address,
                    id.onion_like_address
                );
            }

            // 2. Verifica assinatura do fork E autor do commit (anti-reencaminhamento).
            if !pr.is_valid() {
                anyhow::bail!(
                    "ERRO CRÍTICO: PR com assinatura inválida ou autor do commit divergente do autor do PR. Recusado."
                );
            }

            // 3. Bloqueios de segurança do cliente sobre o código proposto.
            let policy = resolve_policy(cli.strict, cli.yes);
            client_download_guard(&pr.proposed_commit, policy)?;

            // 4/5. Base do fork = commit original de onde o fork divergiu (registrado no
            //      PR pelo fork). Se a base NÃO é o HEAD atual, o fork não tem
            //      os commits que fizemos desde então → desatualizado.
            let head_hash = read_head();
            let up_to_date = head_hash
                .as_ref()
                .is_some_and(|h| Some(h) == pr.base_commit_hash.as_ref());
            if !up_to_date {
                warn!(
                    "Fork desatualizado: base {} vs HEAD atual {} (o original avançou desde então).",
                    pr.base_commit_hash
                        .as_deref()
                        .map_or("desconhecida", |h| &h[..12.min(h.len())]),
                    head_hash
                        .as_deref()
                        .map_or("desconhecido", |h| &h[..12.min(h.len())])
                );
            }

            // 5. Conflitos: arquivos alterados dos DOIS lados desde a base.
            //    Precisa do conteúdo da base localmente; sem ela, segue com aviso.
            let base = pr
                .base_commit_hash
                .as_ref()
                .and_then(|p| load_commit(p).ok());
            let mut merged_files = pr.proposed_commit.files.clone();
            if let (Some(base), Some(head)) = (&base, &head_hash) {
                if let Ok(current) = load_commit(head) {
                    let conflicts = detect_conflicts(&current, base, &pr.proposed_commit);
                    if !conflicts.is_empty() {
                        anyhow::bail!(
                            "Conflito de arquivos (alterados no HEAD e no PR): {}. Resolva manualmente antes de aprovar.",
                            conflicts.join(", ")
                        );
                    }
                    merged_files = merge_trees(base, &current, &pr.proposed_commit);
                }
            } else {
                warn!(
                    "Conteúdo da base do fork indisponível localmente — conflitos não verificados."
                );
            }

            // Binários/deps: se o fork mexeu em relação à base, assume o dele.
            let base_bin = pick_changed(
                base.as_ref()
                    .map(|b| b.external_binaries.clone())
                    .unwrap_or_default(),
                &pr.proposed_commit.external_binaries,
            );
            let base_deps = pick_changed(
                base.as_ref()
                    .map(|b| b.linked_repos.clone())
                    .unwrap_or_default(),
                &pr.proposed_commit.linked_repos,
            );

            // Re-assina o código aprovado com a chave privada do repositório original.
            let merged_commit = Commit::create_signed(
                &id,
                Some(pr.proposed_commit.compute_hash()),
                format!(
                    "Merge PR de {}: {}",
                    pr.fork_author_pubkey, pr.proposed_commit.message
                ),
                merged_files,
                base_bin,
                base_deps,
                false,
            )?;

            let hash = save_commit(&merged_commit)?;
            // Aplica o merge no diretório de trabalho (como um `git merge`).
            for (path, content) in &merged_commit.files {
                let dest = Path::new(path);
                if let Some(parent) = dest.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                fs::write(dest, content)?;
            }
            info!("PR aprovado! Novo commit oficial assinado: {}", hash);
            info!(
                "Merge aplicado ao diretório de trabalho ({} arquivo(s)).",
                merged_commit.files.len()
            );
        }

        Commands::ListPrs { bootstrap, relays } => {
            let id = read_identity()?;

            // 1. Inbox local (PRs recebidos pelo daemon via gossipsub).
            let inbox: Vec<PullRequest> = fs::read_to_string(Path::new(".p2pgit/inbox-prs.json"))
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();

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
                    "Nenhum PR válido para {} (o daemon precisa estar ouvindo 'p2pgit/pr/{}/v1').",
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

        Commands::Status => {
            let id = read_identity()?;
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

        Commands::Verify { target } => {
            let policy = resolve_policy(cli.strict, cli.yes);
            if target.ends_with(".p2pgit") {
                let key = RepoIdentity::verify_address(&target)?;
                info!("Endereço VÁLIDO: {}", target);
                info!("Chave pública: {}", hex::encode(key.to_bytes()));
            } else {
                let commit: Commit = serde_json::from_str(&fs::read_to_string(&target)?)?;
                client_download_guard(&commit, policy)?;
                info!("Commit VÁLIDO: {}", commit.compute_hash());
                info!("Autor: {}", commit.author_pubkey);
            }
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
            let content = fs::read(&file)?;
            let md5 = repo::compute_md5_hex(&content);
            let sha256 = repo::compute_sha256_hex(&content);
            let entry = BinaryManifestEntry {
                file_path: Path::new(&file)
                    .to_string_lossy()
                    .replace('\\', "/")
                    .trim_start_matches("./")
                    .to_string(),
                md5_hash: md5.clone(),
                sha256_hash: Some(sha256.clone()),
                torrent_infohash: torrent_infohash.clone(),
                description: description.unwrap_or_else(|| "binário externo".to_string()),
            };

            let mut binaries: Vec<BinaryManifestEntry> =
                serde_json::from_str(&fs::read_to_string(BINARIES_FILE)?).unwrap_or_default();
            let file_path = entry.file_path.clone();
            if let Some(existing) = binaries.iter_mut().find(|b| b.file_path == entry.file_path) {
                *existing = entry;
                info!("Binário ATUALIZADO no '.binary': {}", file_path);
            } else {
                binaries.push(entry);
                info!("Binário ADICIONADO ao '.binary': {}", file_path);
            }
            fs::write(BINARIES_FILE, serde_json::to_string_pretty(&binaries)?)?;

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
            let binaries: Vec<BinaryManifestEntry> =
                serde_json::from_str(&fs::read_to_string(BINARIES_FILE)?).unwrap_or_default();
            let mut results: Vec<serde_json::Value> = Vec::new();

            for bin in &binaries {
                let Some(infohash) = bin.torrent_infohash.clone() else {
                    results.push(serde_json::json!({
                        "file_path": bin.file_path,
                        "status": "skipped",
                        "reason": "sem torrent_infohash",
                    }));
                    continue;
                };

                let magnet = repo::magnet_from_infohash(&infohash, &bin.file_path);
                let target = Path::new(&out_dir).join(&bin.file_path);
                let status = download_via_magnet(&magnet, &target).await;

                let result = if status.is_ok() {
                    let content = fs::read(&target)?;
                    let md5_ok = repo::verify_md5(&content, &bin.md5_hash).is_ok();
                    let sha_ok = bin
                        .sha256_hash
                        .as_ref()
                        .is_none_or(|s| repo::verify_sha256(&content, s).is_ok());
                    if md5_ok && sha_ok {
                        fs::write(&target, &content)?; // garante conteúdo verificado
                        serde_json::json!({
                            "file_path": bin.file_path,
                            "status": "ok",
                            "md5": bin.md5_hash,
                            "sha256": bin.sha256_hash.clone().unwrap_or_default(),
                        })
                    } else {
                        serde_json::json!({
                            "file_path": bin.file_path,
                            "status": "failed",
                            "reason": format!("integridade falhou (md5_ok={} sha_ok={})", md5_ok, sha_ok),
                        })
                    }
                } else {
                    serde_json::json!({
                        "file_path": bin.file_path,
                        "status": "failed",
                        "reason": status.err().map_or_else(|| "download error".into(), |e| e.to_string()),
                    })
                };
                results.push(result);
            }

            fs::create_dir_all(".p2pgit")?;
            fs::write(
                ".p2pgit/binaries.lock",
                serde_json::to_string_pretty(&results)?,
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

            // 1. O mount_path é relativo e não pode colidir com o metadata.
            anyhow::ensure!(
                !mount.starts_with('/')
                    && !mount.starts_with("../")
                    && mount != ".."
                    && !mount.starts_with(".p2pgit"),
                "mount_path inválido: '{mount}' (use caminho relativo, ex: deps/crypto)"
            );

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
            let mut deps: Vec<LinkedRepository> =
                serde_json::from_str(&fs::read_to_string(DEPS_FILE)?).unwrap_or_default();
            if let Some(existing) = deps.iter_mut().find(|d| d.name == dep_name) {
                *existing = entry;
                info!("Dependência '{}' ATUALIZADA em {}.", dep_name, DEPS_FILE);
            } else {
                deps.push(entry);
                info!("Dependência '{}' adicionada a {}.", dep_name, DEPS_FILE);
            }
            fs::write(DEPS_FILE, serde_json::to_string_pretty(&deps)?)?;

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
