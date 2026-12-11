//! P1: comandos que mutam manifestos recuperam transação pendente antes de
//! ler/gravar `.binary`/`.p2pdeps`.

use std::{fs, path::Path, process::Command};
mod support;

fn p2pgit() -> Command {
    Command::new(env!("CARGO_BIN_EXE_git_torrent"))
}

fn run(dir: &Path, args: &[&str]) -> std::process::Output {
    support::run_with_password(p2pgit().current_dir(dir).args(args))
}

fn ok(dir: &Path, args: &[&str]) -> std::process::Output {
    let out = run(dir, args);
    assert!(
        out.status.success(),
        "falha {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn read_json(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn interrupt_file_write(dir: &Path, id: &str, path: &str, original: &[u8], interrupted: &[u8]) {
    let journal = dir.join(format!(".p2pgit/transactions/{id}"));
    fs::create_dir_all(journal.join("backups")).unwrap();
    fs::write(journal.join("backups/0.bak"), original).unwrap();
    fs::write(dir.join(path), interrupted).unwrap();
    fs::write(
        journal.join("ops.json"),
        format!(
            r#"{{"version":1,"ops":[{{"kind":"Write","path":"{path}",
                "backup":"0.bak","mode":null}}]}}"#
        ),
    )
    .unwrap();
    fs::write(
        journal.join("state.json"),
        format!(
            r#"{{"version":1,"id":"{id}","phase":"Applying","applied":1,
                "in_progress":null}}"#
        ),
    )
    .unwrap();
}

#[test]
fn add_binary_recovers_pending_transaction_before_updating_manifest() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    ok(dir, &["init", "--alias", "test"]);
    fs::write(dir.join("a.txt"), b"hello").unwrap();
    ok(dir, &["commit", "-m", "c1"]);

    // Popula `.binary` com uma entrada legítima.
    fs::write(dir.join("bin1"), b"um").unwrap();
    ok(dir, &["add-binary", "bin1"]);
    let manifest_before = fs::read(dir.join(".binary")).unwrap();

    // Transação interrompida que mutou `.binary` sem confirmar.
    let journal = dir.join(".p2pgit/transactions/deadbeef");
    fs::create_dir_all(journal.join("backups")).unwrap();
    fs::write(journal.join("backups/0.bak"), &manifest_before).unwrap();
    fs::write(dir.join(".binary"), b"tx-new").unwrap();
    fs::write(
        journal.join("ops.json"),
        r#"{"version":1,"ops":[{"kind":"Write","path":".binary",
            "backup":"0.bak","mode":null}]}"#,
    )
    .unwrap();
    fs::write(
        journal.join("state.json"),
        r#"{"version":1,"id":"deadbeef","phase":"Applying","applied":1,
            "in_progress":null}"#,
    )
    .unwrap();

    // `add-binary` deve recuperar ANTES de ler/gravar o manifesto.
    fs::write(dir.join("bin2"), b"dois").unwrap();
    ok(dir, &["add-binary", "bin2"]);

    // Sem journal pendente e com o manifesto restaurado + nova entrada.
    let transactions = dir.join(".p2pgit/transactions");
    assert!(
        !transactions.exists() || fs::read_dir(&transactions).unwrap().next().is_none(),
        "journal deveria ter sido limpo pela recuperação"
    );
    let manifest = read_json(&dir.join(".binary"));
    let paths: Vec<&str> = manifest
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["file_path"].as_str().unwrap())
        .collect();
    assert!(
        paths.contains(&"bin1"),
        "entrada anterior perdida: {paths:?}"
    );
    assert!(paths.contains(&"bin2"), "entrada nova ausente: {paths:?}");
}

#[test]
fn add_binary_hashes_file_after_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    ok(dir, &["init", "--alias", "test"]);
    let original = b"committed bytes";
    fs::write(dir.join("payload.bin"), original).unwrap();
    interrupt_file_write(
        dir,
        "deadbeef",
        "payload.bin",
        original,
        b"interrupted contents",
    );

    ok(dir, &["add-binary", "payload.bin"]);

    assert_eq!(fs::read(dir.join("payload.bin")).unwrap(), original);
    ok(dir, &["check-binary", "payload.bin"]);
}

#[test]
fn check_binary_reads_file_after_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    ok(dir, &["init", "--alias", "test"]);
    let original = b"committed bytes";
    fs::write(dir.join("payload.bin"), original).unwrap();
    ok(dir, &["add-binary", "payload.bin"]);
    interrupt_file_write(
        dir,
        "feedface",
        "payload.bin",
        original,
        b"interrupted contents",
    );

    ok(dir, &["check-binary", "payload.bin"]);

    assert_eq!(fs::read(dir.join("payload.bin")).unwrap(), original);
}

#[test]
fn add_dep_recovers_pending_transaction_before_updating_manifest() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    ok(dir, &["init", "--alias", "test"]);
    fs::write(dir.join("a.txt"), b"hello").unwrap();
    ok(dir, &["commit", "-m", "c1"]);

    let deps_before = fs::read(dir.join(".p2pdeps")).unwrap();
    let journal = dir.join(".p2pgit/transactions/feedface");
    fs::create_dir_all(journal.join("backups")).unwrap();
    fs::write(journal.join("backups/0.bak"), &deps_before).unwrap();
    fs::write(dir.join(".p2pdeps"), b"tx-new").unwrap();
    let identity = fs::read_to_string(dir.join(".p2pgit/identity.json")).unwrap();
    let address = serde_json::from_str::<serde_json::Value>(&identity).unwrap()
        ["onion_like_address"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(
        journal.join("ops.json"),
        r#"{"version":1,"ops":[{"kind":"Write","path":".p2pdeps",
            "backup":"0.bak","mode":null}]}"#,
    )
    .unwrap();
    fs::write(
        journal.join("state.json"),
        r#"{"version":1,"id":"feedface","phase":"Applying","applied":1,
            "in_progress":null}"#,
    )
    .unwrap();

    // `add-dep` com endereço local e `--pin` dispensa DHT.
    ok(
        dir,
        &[
            "add-dep",
            &address,
            "--pin",
            &"a".repeat(64),
            "--mount",
            "deps/local",
        ],
    );

    let transactions = dir.join(".p2pgit/transactions");
    assert!(
        !transactions.exists() || fs::read_dir(&transactions).unwrap().next().is_none(),
        "journal deveria ter sido limpo pela recuperação"
    );
    let deps = read_json(&dir.join(".p2pdeps"));
    assert_eq!(deps.as_array().unwrap().len(), 1);
    assert_eq!(deps[0]["target_address_or_alias"], address);
}
