use serde_json::Value;
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

fn run(home: &Path, cwd: &Path, args: &[&str], password: &str) -> Output {
    let mut process = Command::new(env!("CARGO_BIN_EXE_git_torrent"))
        .args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    process
        .stdin
        .take()
        .unwrap()
        .write_all(password.as_bytes())
        .unwrap();
    process.wait_with_output().unwrap()
}

fn ok(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

#[test]
fn profile_without_password_creates_distinct_repositories_and_refuses_overwrite() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let cli = |args: &[&str]| run(home, home, args, "");
    ok(cli(&["profile", "create"]));
    ok(cli(&["new", "one"]));
    ok(cli(&["new", "two"]));
    assert!(!cli(&["profile", "create"]).status.success());
    assert!(!cli(&["new", "one"]).status.success());
    let status = |name: &str| -> Value {
        serde_json::from_slice(&ok(run(home, &home.join(name), &["status", "--json"], ""))).unwrap()
    };
    assert_ne!(status("one")["address"], status("two")["address"]);
    assert!(status("one")["head"].is_null());
}

// Exercise the local export path without attempting to publish a PR on the DHT.
#[cfg(not(feature = "network"))]
#[test]
fn encrypted_profile_forks_commits_and_delivers_a_verifiable_pr() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let pass = "senha de teste 123";
    let cli = |dir: &Path, args: &[&str]| ok(run(home, dir, args, pass));
    cli(home, &["profile", "create", "--encrypt"]);
    let vault: Value =
        serde_json::from_slice(&fs::read(home.join(".p2pgit/desktop/profile.json")).unwrap())
            .unwrap();
    assert!(vault.get("seed").is_none() && vault["ciphertext"].is_array());
    cli(home, &["new", "original"]);
    let original = home.join("original");
    fs::write(original.join("app.txt"), "primeiro").unwrap();
    assert!(!run(
        home,
        &original,
        &["commit", "-m", "não autorizado"],
        "errada"
    )
    .status
    .success());
    assert!(!original.join(".p2pgit/HEAD").exists());
    cli(&original, &["commit", "-m", "inicial"]);
    let first = fs::read_to_string(original.join(".p2pgit/HEAD")).unwrap();
    fs::write(original.join("app.txt"), "segundo").unwrap();
    cli(&original, &["commit", "-m", "segunda versão"]);
    let base = fs::read_to_string(original.join(".p2pgit/HEAD")).unwrap();
    cli(home, &["fork", "original", "--out", "fork"]);
    let fork = home.join("fork");
    assert!(fork.join(format!(".p2pgit/commit_{first}.json")).is_file());
    let meta: Value =
        serde_json::from_slice(&fs::read(fork.join(".p2pgit/identity.json")).unwrap()).unwrap();
    assert!(meta.get("private_key_hex").is_none());
    let upstream = fs::read_to_string(fork.join(".p2pgit/upstream")).unwrap();
    assert_ne!(meta["onion_like_address"], upstream);
    fs::write(fork.join("app.txt"), "alterado").unwrap();
    cli(&fork, &["commit", "-m", "alteração"]);
    let out = home.join("proposta.json");
    cli(
        &fork,
        &["create-pr", &upstream, "--out", out.to_str().unwrap()],
    );
    let pr: Value = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
    assert_eq!(pr["base_commit_hash"], base);
    cli(&original, &["approve-pr", out.to_str().unwrap()]);
    assert_eq!(
        fs::read_to_string(original.join("app.txt")).unwrap(),
        "alterado"
    );
}
