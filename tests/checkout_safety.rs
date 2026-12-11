//! P0 #1: `checkout` recusa conflitos com alterações locais / não rastreados.
//! P0 #2: operação atômica; nada é modificado quando há conflito.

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

fn init_repo() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    ok(tmp.path(), &["init", "--alias", "test"]);
    tmp
}

fn head(dir: &Path) -> String {
    fs::read_to_string(dir.join(".p2pgit/HEAD"))
        .unwrap()
        .trim()
        .to_string()
}

#[test]
fn checkout_refuses_local_modification_and_changes_nothing() {
    let tmp = init_repo();
    let dir = tmp.path();
    fs::write(dir.join("a.txt"), b"hello").unwrap();
    ok(dir, &["commit", "-m", "initial"]);
    let hash = head(dir);

    // Alteração local sem commit no arquivo que seria sobrescrito.
    fs::write(dir.join("a.txt"), b"local edit").unwrap();
    let before = fs::read(dir.join("a.txt")).unwrap();

    let out = run(dir, &["checkout", &hash]);
    assert!(!out.status.success(), "checkout deveria recusar");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("não rastreados") || stderr.contains("alterações locais"),
        "{stderr}"
    );
    // Nada foi modificado pela operação recusada.
    assert_eq!(fs::read(dir.join("a.txt")).unwrap(), before);
    assert_eq!(head(dir), hash);
}

#[test]
fn checkout_refuses_untracked_file_at_target_path() {
    let tmp = init_repo();
    let dir = tmp.path();
    fs::write(dir.join("a.txt"), b"hello").unwrap();
    ok(dir, &["commit", "-m", "initial"]);
    let first = head(dir);

    // Segundo commit adiciona b.txt.
    fs::write(dir.join("b.txt"), b"world").unwrap();
    ok(dir, &["commit", "-m", "second"]);
    let second = head(dir);

    // Volta para o primeiro commit (limpa) e cria b.txt não rastreado.
    ok(dir, &["checkout", &first]);
    assert_eq!(head(dir), first);
    fs::write(dir.join("b.txt"), b"untracked").unwrap();

    let out = run(dir, &["checkout", &second]);
    assert!(!out.status.success(), "checkout deveria recusar untracked");
    assert_eq!(fs::read(dir.join("b.txt")).unwrap(), b"untracked");
    assert_eq!(head(dir), first);
}

#[test]
fn checkout_clean_tree_succeeds_atomically() {
    let tmp = init_repo();
    let dir = tmp.path();
    fs::write(dir.join("a.txt"), b"hello").unwrap();
    ok(dir, &["commit", "-m", "initial"]);
    let first = head(dir);

    fs::write(dir.join("a.txt"), b"changed").unwrap();
    ok(dir, &["commit", "-m", "second"]);
    let second = head(dir);

    ok(dir, &["checkout", &first]);
    assert_eq!(fs::read(dir.join("a.txt")).unwrap(), b"hello");
    assert_eq!(head(dir), first);

    ok(dir, &["checkout", &second]);
    assert_eq!(fs::read(dir.join("a.txt")).unwrap(), b"changed");
    assert_eq!(head(dir), second);
    // Sem journal pendente.
    let transactions = dir.join(".p2pgit/transactions");
    assert!(
        !transactions.exists() || fs::read_dir(&transactions).unwrap().next().is_none(),
        "não deve sobrar journal"
    );
}
