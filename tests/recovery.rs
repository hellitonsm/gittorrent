use serde_json::Value;
use std::{fs, path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
};

fn p2pgit() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_git_torrent"));
    command.kill_on_drop(true);
    command
}

async fn run(dir: &Path, args: &[&str]) -> std::process::Output {
    tokio::time::timeout(
        Duration::from_secs(15),
        p2pgit().current_dir(dir).args(args).output(),
    )
    .await
    .expect("comando excedeu o tempo de teste")
    .unwrap()
}

fn assert_success(output: &std::process::Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[tokio::test]
async fn resumes_with_the_same_identity_after_the_registry_commits() {
    let scratch = tempfile::tempdir().unwrap();
    let registry_dir = scratch.path().join("registry");
    let repo = scratch.path().join("repo");
    fs::create_dir(&repo).unwrap();

    let mut registry = p2pgit()
        .args(["registry", "serve", "--listen", "127.0.0.1:0", "--data-dir"])
        .arg(&registry_dir)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(registry.stdout.take().unwrap()).lines();
    let (address, key) = tokio::time::timeout(Duration::from_secs(10), async {
        let address = lines.next_line().await.unwrap().unwrap();
        let key = lines.next_line().await.unwrap().unwrap();
        (
            address
                .strip_prefix("Registry ouvindo em ")
                .unwrap()
                .to_owned(),
            key.rsplit_once(": ").unwrap().1.to_owned(),
        )
    })
    .await
    .expect("registry não abriu a porta de teste");

    let offline_path = scratch.path().join("offline.json");
    let offline = offline_path.to_str().unwrap();
    assert_success(
        &run(
            &repo,
            &["server", "recovery-key", "generate", "--out", offline],
        )
        .await,
    );
    let params = [
        "--registry",
        &address,
        "--registry-key",
        &key,
        "--recovery-key",
        offline,
    ];
    let mut setup = vec!["server", "setup", "--name", "projeto"];
    setup.extend(params);
    assert_success(&run(&repo, &setup).await);

    let qualified = "projeto.open.p2pgit";
    let store = registry_dir.join("names.json");
    let initial = read_json(&store)["records"][qualified]["version"]
        .as_u64()
        .unwrap();
    let identity = repo.join(".p2pgit/identity.json");
    let pending = repo.join(".p2pgit/recovery.pending.json");
    fs::remove_file(&identity).unwrap();
    fs::create_dir(&identity).unwrap();

    let mut recover = vec!["server", "recover", "--yes", "--name", qualified];
    recover.extend(params);
    let interrupted = run(&repo, &recover).await;
    assert!(!interrupted.status.success());
    assert!(String::from_utf8_lossy(&interrupted.stderr).contains("concluir a gravação local"));
    let staged_address = read_json(&pending)["identity"]["onion_like_address"].clone();
    let committed = read_json(&store)["records"][qualified].clone();
    assert_eq!(committed["target_address"], staged_address);
    assert_eq!(committed["version"], initial + 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&pending).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    fs::remove_dir(&identity).unwrap();
    assert_success(&run(&repo, &recover).await);
    assert_eq!(read_json(&identity)["onion_like_address"], staged_address);
    assert_eq!(read_json(&store)["records"][qualified], committed);
    assert!(!pending.exists());
    registry.kill().await.unwrap();
}
