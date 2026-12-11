use serde_json::Value;
use sha2::{Digest, Sha256};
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
fn protected_profile_creates_distinct_repositories_and_refuses_overwrite() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let cli = |args: &[&str]| run(home, home, args, "senha de teste");
    assert!(!run(home, home, &["profile", "create"], "").status.success());
    assert!(!home.join(".p2pgit/desktop/profile.json").exists());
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

#[test]
fn protecting_legacy_profile_and_repository_preserves_signing_keys() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let profile = home.join(".p2pgit/desktop/profile.json");
    fs::create_dir_all(profile.parent().unwrap()).unwrap();
    let seed = [7u8; 32];
    fs::write(
        &profile,
        serde_json::to_vec(&serde_json::json!({"format": "plain-v1", "seed": seed})).unwrap(),
    )
    .unwrap();
    let words = ok(run(home, home, &["profile", "mnemonic"], ""));
    ok(run(home, home, &["profile", "protect"], "nova senha"));
    let protected: Value = serde_json::from_slice(&fs::read(&profile).unwrap()).unwrap();
    assert!(protected.get("seed").is_none());
    assert_eq!(
        words,
        ok(run(home, home, &["profile", "mnemonic"], "nova senha"))
    );
    assert!(!run(home, home, &["profile", "protect"], "outra senha")
        .status
        .success());

    let repo = home.join("legacy-repository");
    let identity_path = repo.join(".p2pgit/identity.json");
    fs::create_dir_all(identity_path.parent().unwrap()).unwrap();
    let public = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    let mut checksum = Sha256::new();
    checksum.update(b".p2pgit checksum");
    checksum.update(public);
    let mut address = public.to_vec();
    address.extend_from_slice(&checksum.finalize()[..2]);
    address.push(3);
    let address = format!(
        "{}.p2pgit",
        data_encoding::BASE32_NOPAD.encode(&address).to_lowercase()
    );
    let identity = serde_json::json!({
        "public_key_hex": hex::encode(public), "private_key_hex": hex::encode(seed),
        "onion_like_address": address,
    });
    fs::write(&identity_path, serde_json::to_vec(&identity).unwrap()).unwrap();
    fs::write(repo.join("a.txt"), "antes").unwrap();
    ok(run(home, &repo, &["commit", "-m", "antes"], ""));
    let status = ok(run(home, &repo, &["status", "--json"], ""));
    ok(run(
        home,
        &repo,
        &["profile", "protect-repository"],
        "senha do repositorio",
    ));
    let stored: Value = serde_json::from_slice(&fs::read(&identity_path).unwrap()).unwrap();
    assert_eq!(stored["public_key_hex"], identity["public_key_hex"]);
    assert!(stored.get("private_key_hex").is_none());
    assert!(stored["signing_vault"]["ciphertext"].is_array());
    assert_eq!(status, ok(run(home, &repo, &["status", "--json"], "")));
    fs::write(repo.join("a.txt"), "depois").unwrap();
    assert!(!run(home, &repo, &["commit", "-m", "negado"], "incorreta")
        .status
        .success());
    assert_eq!(status, ok(run(home, &repo, &["status", "--json"], "")));
    ok(run(
        home,
        &repo,
        &["commit", "-m", "depois"],
        "senha do repositorio",
    ));
    ok(run(
        home,
        &repo,
        &["verify", ".", "--owner", &address, "--chain"],
        "",
    ));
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

#[test]
#[allow(clippy::too_many_lines)] // Verifica recuperação completa: mnemonic, assinante e backups.
fn mnemonic_restores_existing_signer_and_exports_private_backups() {
    let scratch = tempfile::tempdir().unwrap();
    let home = scratch.path().join("home");
    let restored_home = scratch.path().join("restored");
    let invalid_home = scratch.path().join("invalid");
    for dir in [&home, &restored_home, &invalid_home] {
        fs::create_dir(dir).unwrap();
    }
    let generated: Value =
        serde_json::from_slice(&ok(run(&home, &home, &["profile", "generate"], ""))).unwrap();
    let phrase = generated["mnemonic"].as_str().unwrap();
    assert_eq!(phrase.split_whitespace().count(), 24);
    let profile = home.join(".p2pgit/desktop/profile.json");
    assert!(
        !profile.exists(),
        "a geração deve manter a chave apenas em memória"
    );
    let input = serde_json::json!({"mnemonic": phrase, "password": "senha local"}).to_string();
    ok(run(&home, &home, &["profile", "restore"], &input));
    let original_vault = fs::read(&profile).unwrap();
    let vault: Value = serde_json::from_slice(&original_vault).unwrap();
    assert!(vault.get("seed").is_none());
    let revealed: Value = serde_json::from_slice(&ok(run(
        &home,
        &home,
        &["profile", "mnemonic"],
        "senha local",
    )))
    .unwrap();
    assert_eq!(revealed["mnemonic"], phrase);
    let wrong = run(&home, &home, &["profile", "mnemonic"], "incorreta");
    assert!(!wrong.status.success());
    assert!(!String::from_utf8_lossy(&wrong.stderr).contains(phrase));
    assert!(!run(&home, &home, &["profile", "restore"], &input)
        .status
        .success());
    assert_eq!(fs::read(&profile).unwrap(), original_vault);

    let backup = scratch.path().join("key.json");
    ok(run(
        &home,
        &home,
        &["profile", "export", "--out", backup.to_str().unwrap()],
        "",
    ));
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&backup).unwrap()).unwrap(),
        vault
    );
    assert!(!run(
        &home,
        &home,
        &["profile", "export", "--out", backup.to_str().unwrap()],
        ""
    )
    .status
    .success());
    let words = scratch.path().join("words.txt");
    ok(run(
        &home,
        &home,
        &["profile", "save-words", "--out", words.to_str().unwrap()],
        &input,
    ));
    assert!(fs::read_to_string(&words).unwrap().contains(phrase));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in [&profile, &backup, &words] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
    ok(run(&home, &home, &["new", "original"], "senha local"));
    let repo = home.join("original");
    fs::write(repo.join("app.txt"), "primeiro").unwrap();
    ok(run(
        &home,
        &repo,
        &["commit", "-m", "inicial"],
        "senha local",
    ));
    let public: Value =
        serde_json::from_slice(&fs::read(repo.join(".p2pgit/identity.json")).unwrap()).unwrap();
    // The same words restore the master key without the old local password.
    let restored = serde_json::json!({"mnemonic": phrase, "password": "senha nova"}).to_string();
    ok(run(
        &restored_home,
        &restored_home,
        &["profile", "restore"],
        &restored,
    ));
    fs::write(repo.join("app.txt"), "depois da recuperação").unwrap();
    ok(run(
        &restored_home,
        &repo,
        &["commit", "-m", "recuperado"],
        "senha nova",
    ));
    let head = fs::read_to_string(repo.join(".p2pgit/HEAD")).unwrap();
    let commit: Value = serde_json::from_slice(
        &fs::read(repo.join(format!(".p2pgit/commit_{head}.json"))).unwrap(),
    )
    .unwrap();
    assert_eq!(commit["author_pubkey"], public["public_key_hex"]);
    let unsafe_export = repo.join("backup.json");
    assert!(!run(
        &home,
        &home,
        &[
            "profile",
            "export",
            "--out",
            unsafe_export.to_str().unwrap()
        ],
        ""
    )
    .status
    .success());
    assert!(!unsafe_export.exists());
    let invalid = serde_json::json!({"mnemonic": "abandon ".repeat(24)}).to_string();
    assert!(!run(
        &invalid_home,
        &invalid_home,
        &["profile", "restore"],
        &invalid
    )
    .status
    .success());
    for password in [String::new(), "senha\n".to_string(), "x".repeat(4097)] {
        let unsupported = serde_json::json!({"mnemonic": phrase, "password": password}).to_string();
        assert!(!run(
            &invalid_home,
            &invalid_home,
            &["profile", "restore"],
            &unsupported
        )
        .status
        .success());
    }
    assert!(!invalid_home.join(".p2pgit/desktop/profile.json").exists());
}
