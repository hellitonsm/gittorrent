//! Native service configuration and process lifecycle helpers.

use anyhow::{bail, Context};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use crate::fsutil::{atomic_write, restrict_owner_readwrite};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    Registry,
    Daemon,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ServiceConfig {
    pub version: u8,
    pub kind: ServiceKind,
    pub working_dir: PathBuf,
    pub data_dir: PathBuf,
    #[serde(default)]
    pub listen: Option<SocketAddr>,
    #[serde(default)]
    pub tls_cert: Option<PathBuf>,
    #[serde(default)]
    pub tls_key: Option<PathBuf>,
    #[serde(default)]
    pub bootstrap: Vec<String>,
    #[serde(default)]
    pub relays: Vec<String>,
}

impl ServiceConfig {
    pub fn write_restricted(&self, path: &Path) -> anyhow::Result<()> {
        if self.version != 1 {
            bail!("versão de configuração de serviço não suportada");
        }
        if !path.is_absolute() || !self.working_dir.is_absolute() || !self.data_dir.is_absolute() {
            bail!("caminhos de serviço devem ser absolutos");
        }
        std::fs::create_dir_all(&self.working_dir)?;
        std::fs::create_dir_all(&self.data_dir)?;
        validate_private_directory(&self.data_dir, &self.working_dir, self.kind)?;
        crate::fsutil::restrict_directory(&self.data_dir)?;
        if let Some(parent) = path.parent() {
            validate_config_directory(parent, self.kind)?;
            std::fs::create_dir_all(parent)?;
            crate::fsutil::restrict_directory(parent)?;
        }
        if self.kind == ServiceKind::Registry {
            if self.listen.is_some_and(|listen| !listen.ip().is_loopback())
                && self.tls_cert.is_none()
            {
                bail!("TLS é obrigatório para registry não-loopback");
            }
            if self.tls_cert.is_some() != self.tls_key.is_some() {
                bail!("informe certificado TLS e chave TLS juntos");
            }
            if self
                .tls_cert
                .as_ref()
                .is_some_and(|cert| !cert.is_absolute())
            {
                bail!("o caminho do certificado TLS deve ser absoluto");
            }
            if let Some(key) = &self.tls_key {
                if !key.is_absolute() {
                    bail!("o caminho da chave TLS deve ser absoluto");
                }
                restrict_owner_readwrite(key)
                    .with_context(|| format!("protegendo chave TLS {}", key.display()))?;
            }
        }
        atomic_write(path, &serde_json::to_vec_pretty(self)?)?;
        restrict_owner_readwrite(path)?;
        Ok(())
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        Self::load_inner(path, false)
    }

    #[cfg(windows)]
    fn load_for_windows_service(path: &Path) -> anyhow::Result<Self> {
        Self::load_inner(path, true)
    }

    fn load_inner(path: &Path, windows_service: bool) -> anyhow::Result<Self> {
        if !path.is_absolute() {
            bail!("o caminho da configuração de serviço deve ser absoluto");
        }
        #[cfg(not(windows))]
        let _ = windows_service;
        #[cfg(windows)]
        if !windows_service {
            restrict_owner_readwrite(path)?;
        }
        #[cfg(not(windows))]
        restrict_owner_readwrite(path)?;
        let config: Self = serde_json::from_slice(&std::fs::read(path)?)?;
        #[cfg(windows)]
        if windows_service {
            let account = format!("NT SERVICE\\p2pgit-{}", config.kind.as_str());
            crate::fsutil::set_service_account(&account)?;
        }
        restrict_owner_readwrite(path)?;
        if config.version != 1 {
            bail!("versão de configuração de serviço não suportada");
        }
        if !config.working_dir.is_absolute() || !config.data_dir.is_absolute() {
            bail!("caminhos de serviço devem ser absolutos");
        }
        if let Some(parent) = path.parent() {
            validate_config_directory(parent, config.kind)?;
            if parent
                .file_name()
                .is_some_and(|name| name == config.kind.as_str())
            {
                crate::fsutil::restrict_service_config_directory(parent)?;
            }
        }
        validate_private_directory(&config.data_dir, &config.working_dir, config.kind)?;
        crate::fsutil::restrict_directory(&config.data_dir)?;
        if config.kind == ServiceKind::Registry {
            if config
                .listen
                .is_some_and(|listen| !listen.ip().is_loopback())
                && config.tls_cert.is_none()
            {
                bail!("TLS é obrigatório para registry não-loopback");
            }
            if config.tls_cert.is_some() != config.tls_key.is_some() {
                bail!("informe certificado TLS e chave TLS juntos");
            }
            if config
                .tls_cert
                .as_ref()
                .is_some_and(|cert| !cert.is_absolute())
            {
                bail!("o caminho do certificado TLS deve ser absoluto");
            }
            if let Some(key) = &config.tls_key {
                if !key.is_absolute() {
                    bail!("o caminho da chave TLS deve ser absoluto");
                }
                restrict_owner_readwrite(key)
                    .with_context(|| format!("protegendo chave TLS {}", key.display()))?;
            }
        }
        Ok(config)
    }
}

fn validate_config_directory(path: &Path, kind: ServiceKind) -> anyhow::Result<()> {
    let is_service_directory = path.file_name().is_some_and(|name| name == kind.as_str())
        && path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == "services");
    let is_legacy_shared_directory = path.file_name().is_some_and(|name| name == "services");
    let p2pgit_directory = if is_service_directory {
        path.parent().and_then(Path::parent)
    } else if is_legacy_shared_directory {
        path.parent()
    } else {
        None
    };
    if !p2pgit_directory
        .and_then(Path::file_name)
        .is_some_and(|name| name == ".p2pgit" || name == "p2pgit")
    {
        bail!("o diretório 'services' deve ficar sob um diretório p2pgit dedicado");
    }
    let canonical = path.canonicalize().or_else(|_| {
        std::fs::create_dir_all(path)?;
        path.canonicalize()
    })?;
    let current = std::env::current_dir()?.canonicalize()?;
    if canonical.parent().is_none()
        || canonical == current
        || user_home().is_some_and(|home| canonical == home)
    {
        bail!("o diretório de configuração não pode ser raiz, home ou diretório atual");
    }
    Ok(())
}

fn validate_private_directory(
    data_dir: &Path,
    working_dir: &Path,
    kind: ServiceKind,
) -> anyhow::Result<()> {
    let data_dir = data_dir.canonicalize()?;
    let working_dir = working_dir.canonicalize()?;
    let expected_leaf = kind.as_str();
    if data_dir.parent().is_none()
        || data_dir
            .file_name()
            .is_none_or(|name| name != expected_leaf)
        || data_dir
            .parent()
            .and_then(Path::file_name)
            .is_none_or(|name| name != "p2pgit")
        || data_dir == working_dir
        || working_dir.starts_with(&data_dir)
        || std::env::current_dir()
            .is_ok_and(|current| current.canonicalize().ok().as_ref() == Some(&data_dir))
        || user_home().is_some_and(|home| home == data_dir)
    {
        bail!("o diretório de dados deve ser um diretório dedicado, não raiz/home/workdir");
    }
    Ok(())
}

fn user_home() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .and_then(|path| path.canonicalize().ok())
}

pub fn render_unit(config_path: &Path, binary: &Path, format: &str) -> anyhow::Result<String> {
    let config_path = config_path
        .canonicalize()
        .unwrap_or_else(|_| config_path.to_path_buf());
    let settings = ServiceConfig::load(&config_path)?;
    let binary = binary
        .canonicalize()
        .unwrap_or_else(|_| binary.to_path_buf());
    match format {
        "systemd" => {
            let working_dir = systemd_quote(&settings.working_dir.display().to_string())?;
            let binary = systemd_quote(&binary.display().to_string())?;
            let config = systemd_quote(&config_path.display().to_string())?;
            Ok(format!(
                "[Unit]\nDescription=p2pgit {} service\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nWorkingDirectory={working_dir}\nExecStart={binary} service run --config {config}\nRestart=on-failure\nRestartSec=5s\nKillSignal=SIGTERM\nTimeoutStopSec=45s\n\n[Install]\nWantedBy=default.target\n",
                settings.kind.as_str(),
            ))
        }
        "launchd" => {
            let label = format!("org.p2pgit.{}", settings.kind.as_str());
            Ok(format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>{label}</string>\n<key>ProgramArguments</key><array><string>{}</string><string>service</string><string>run</string><string>--config</string><string>{}</string></array>\n<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>\n<key>WorkingDirectory</key><string>{}</string>\n<key>StandardOutPath</key><string>{}</string><key>StandardErrorPath</key><string>{}</string>\n</dict></plist>\n",
                xml_escape(&binary.display().to_string()),
                xml_escape(&config_path.display().to_string()),
                xml_escape(&settings.working_dir.display().to_string()),
                xml_escape(&settings.data_dir.join("service.log").display().to_string()),
                xml_escape(&settings.data_dir.join("service-error.log").display().to_string())
            ))
        }
        _ => bail!("formato inválido: use systemd ou launchd"),
    }
}

impl ServiceKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Registry => "registry",
            Self::Daemon => "daemon",
        }
    }
}

fn systemd_quote(value: &str) -> anyhow::Result<String> {
    if value
        .chars()
        .any(|character| matches!(character, '\n' | '\r' | '\0'))
    {
        bail!("caminho não pode conter quebra de linha ou NUL");
    }
    Ok(format!(
        "\"{}\"",
        value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('$', "$$")
            .replace('%', "%%")
    ))
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub async fn run<F>(config_path: &Path, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()>,
{
    let config = ServiceConfig::load(config_path)?;
    match config.kind {
        ServiceKind::Registry => {
            let listen = config
                .listen
                .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 7788)));
            crate::naming::serve_with_shutdown(
                listen,
                &config.data_dir,
                config.tls_cert.as_deref(),
                config.tls_key.as_deref(),
                shutdown,
            )
            .await
        }
        ServiceKind::Daemon => {
            #[cfg(feature = "network")]
            {
                std::env::set_current_dir(&config.working_dir).with_context(|| {
                    format!(
                        "definindo diretório de trabalho {}",
                        config.working_dir.display()
                    )
                })?;
                let bootstrap = if config.bootstrap.is_empty() {
                    crate::p2p::default_bootstrap()
                } else {
                    config.bootstrap
                };
                crate::p2p::run_dht_until(bootstrap, config.relays, shutdown).await
            }
            #[cfg(not(feature = "network"))]
            {
                let _ = shutdown;
                bail!("o serviço daemon requer compilação com --features network")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn registry_service_starts_stops_and_restarts_with_same_identity() -> anyhow::Result<()> {
        use std::time::Duration;

        let temp = tempfile::tempdir()?;
        let working_dir = temp.path().join("work");
        let data_dir = temp.path().join("p2pgit/registry");
        let config_path = temp.path().join("p2pgit/services/registry/config.json");
        let reservation = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let listen = reservation.local_addr()?;
        drop(reservation);
        let config = ServiceConfig {
            version: 1,
            kind: ServiceKind::Registry,
            working_dir,
            data_dir: data_dir.clone(),
            listen: Some(listen),
            tls_cert: None,
            tls_key: None,
            bootstrap: vec![],
            relays: vec![],
        };
        config.write_restricted(&config_path)?;
        let identity_file = data_dir.join("registry-identity.json");
        let mut public_key = None;
        for _ in 0..2 {
            let (stop, shutdown) = tokio::sync::oneshot::channel();
            let config = config_path.clone();
            let service = tokio::spawn(async move {
                run(&config, async {
                    let _ = shutdown.await;
                })
                .await
            });
            let stream = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    if let Ok(stream) = tokio::net::TcpStream::connect(listen).await {
                        return Ok(stream);
                    }
                    if service.is_finished() {
                        anyhow::bail!("O registry saiu antes de aceitar conexões");
                    }
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
            })
            .await??;
            drop(stream);
            let identity: crate::identity::RepoIdentity =
                crate::fsutil::read_private_json(&identity_file)?;
            let key = identity.public_key_hex.clone();
            assert_eq!(public_key.get_or_insert_with(|| key.clone()).as_str(), key);
            let _ = stop.send(());
            tokio::time::timeout(Duration::from_secs(10), service).await???;
            assert!(tokio::net::TcpStream::connect(listen).await.is_err());
        }
        Ok(())
    }

    #[test]
    fn config_is_private_and_contains_paths_and_relays_not_key_material() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("p2pgit-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir
            .join(".p2pgit")
            .join("services")
            .join("registry")
            .join("registry.json");
        let tls_key = dir.join("tls-key.pem");
        std::fs::write(&tls_key, b"private-test-key").unwrap();
        let config = ServiceConfig {
            version: 1,
            kind: ServiceKind::Registry,
            working_dir: dir.clone(),
            data_dir: dir.join("p2pgit").join("registry"),
            listen: Some("0.0.0.0:7788".parse().unwrap()),
            tls_cert: Some(dir.join("cert.pem")),
            tls_key: Some(tls_key.clone()),
            bootstrap: vec!["/ip4/127.0.0.1/tcp/4001".into()],
            relays: vec!["/ip4/127.0.0.1/tcp/4002/p2p/peer".into()],
        };
        config.write_restricted(&config_path).unwrap();

        let serialized = std::fs::read_to_string(&config_path).unwrap();
        assert!(serialized.contains(&serde_json::to_string(&tls_key).unwrap()));
        assert!(serialized.contains("/ip4/127.0.0.1/tcp/4002/p2p/peer"));
        assert!(!serialized.contains("private-test-key"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(config_path.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            assert_eq!(
                std::fs::metadata(&config_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(tls_key).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn windows_installer_uses_per_service_accounts_and_scoped_acls() {
        let script = include_str!("../scripts/p2pgit-service.ps1");
        assert!(script.contains(r"NT SERVICE\$serviceName"));
        assert!(script.contains("'obj=' $serviceAccount"));
        assert!(script.contains(r#"Invoke-Icacls $ConfigPath "(R,WDAC)""#));
        assert!(script.contains(r#"Invoke-Icacls $dataDirectory "(OI)(CI)F" -Recursive"#));
        assert!(script.contains(r#"Invoke-Icacls $settings.tls_key "(R,WDAC)""#));
        assert!(script.contains(r#"Invoke-Icacls $settings.working_dir "(OI)(CI)(RX)" -Recursive"#));
        assert!(script.contains(r#"Invoke-Icacls $repositoryMetadata "(RX,WD,DC)""#));
        assert!(!script.contains(r#"Invoke-Icacls $repositoryMetadata "(OI)(CI)M""#));
        assert!(!script.contains("LocalSystem"));
        assert!(!script.contains("password="));
    }

    #[test]
    fn unit_contains_stable_command_and_restart_policy() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("p2pgit-unit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join(".p2pgit").join("services").join("registry.json");
        let config = ServiceConfig {
            version: 1,
            kind: ServiceKind::Registry,
            working_dir: dir.clone(),
            data_dir: dir.join("p2pgit").join("registry"),
            listen: Some("127.0.0.1:7788".parse().unwrap()),
            tls_cert: None,
            tls_key: None,
            bootstrap: vec![],
            relays: vec![],
        };
        config.write_restricted(&config_path).unwrap();
        let unit = render_unit(&config_path, Path::new("/usr/bin/p2pgit"), "systemd").unwrap();
        assert!(unit.contains("service run --config"));
        assert!(unit.contains("Restart=on-failure"));
        assert!(unit.contains("KillSignal=SIGTERM"));
        assert_eq!(systemd_quote("a$b%").unwrap(), "\"a$$b%%\"");
        assert!(systemd_quote("bad\npath").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(windows)]
pub mod windows {
    use super::{run, Context, Path, PathBuf, ServiceConfig, ServiceKind};
    use std::ffi::OsString;
    use std::sync::{Mutex, OnceLock};
    use std::time::Duration;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::ServiceStatusHandle;
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_dispatcher;

    static CONFIG_PATH: OnceLock<PathBuf> = OnceLock::new();

    windows_service::define_windows_service!(ffi_service_main, service_main);

    pub fn dispatch(config_path: &Path) -> anyhow::Result<()> {
        let config = ServiceConfig::load_for_windows_service(config_path)?;
        CONFIG_PATH
            .set(config_path.to_path_buf())
            .map_err(|_| anyhow::anyhow!("dispatcher de serviço já iniciado"))?;
        service_dispatcher::start(service_name(config.kind), ffi_service_main)
            .context("iniciando dispatcher do Windows Service")
    }

    fn service_main(_arguments: Vec<OsString>) {
        let Some(config_path) = CONFIG_PATH.get().cloned() else {
            return;
        };
        let Ok(config) = ServiceConfig::load_for_windows_service(&config_path) else {
            return;
        };
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let handler_sender = std::sync::Arc::new(Mutex::new(Some(stop_tx)));
        let handler_status = std::sync::Arc::new(Mutex::new(None::<ServiceStatusHandle>));
        let callback_status = handler_status.clone();
        let Ok(status_handle) =
            service_control_handler::register(service_name(config.kind), move |control| {
                match control {
                    ServiceControl::Stop | ServiceControl::Shutdown => {
                        if let Ok(status) = callback_status.lock() {
                            if let Some(status) = status.as_ref() {
                                let _ = status.set_service_status(ServiceStatus {
                                    service_type: ServiceType::OWN_PROCESS,
                                    current_state: ServiceState::StopPending,
                                    controls_accepted: ServiceControlAccept::empty(),
                                    exit_code: ServiceExitCode::Win32(0),
                                    checkpoint: 1,
                                    wait_hint: Duration::from_secs(30),
                                    process_id: None,
                                });
                            }
                        }
                        if let Ok(mut sender) = handler_sender.lock() {
                            if let Some(sender) = sender.take() {
                                let _ = sender.send(());
                            }
                        }
                        ServiceControlHandlerResult::NoError
                    }
                    ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                    _ => ServiceControlHandlerResult::NotImplemented,
                }
            })
        else {
            return;
        };
        if let Ok(mut status) = handler_status.lock() {
            *status = Some(status_handle);
        }
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        let result = runtime.block_on(run(&config_path, async move {
            let _ = stop_rx.await;
        }));
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(u32::from(result.is_err())),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    }

    const fn service_name(kind: ServiceKind) -> &'static str {
        match kind {
            ServiceKind::Registry => "p2pgit-registry",
            ServiceKind::Daemon => "p2pgit-daemon",
        }
    }
}

#[cfg(test)]
mod launchd_tests {
    use super::*;
    #[test]
    fn launchd_unit_escapes_paths_and_keeps_daemon_configuration_file_based() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("p2pgit-launchd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir
            .join(".p2pgit")
            .join("services")
            .join("daemon & one.json");
        let config = ServiceConfig {
            version: 1,
            kind: ServiceKind::Daemon,
            working_dir: dir.clone(),
            data_dir: dir.join("p2pgit").join("daemon"),
            listen: None,
            tls_cert: None,
            tls_key: None,
            bootstrap: vec![],
            relays: vec!["/ip4/127.0.0.1/tcp/4001/p2p/peer".into()],
        };
        config.write_restricted(&config_path).unwrap();
        let plist = render_unit(&config_path, Path::new("/usr/bin/p2pgit"), "launchd").unwrap();
        assert!(plist.contains("daemon &amp; one.json"));
        assert!(plist.contains("<key>KeepAlive</key><true/>"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
