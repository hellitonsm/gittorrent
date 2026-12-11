//! P0 #2: recuperação de transação interrompida antes do próximo comando.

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

fn head(dir: &Path) -> String {
    fs::read_to_string(dir.join(".p2pgit/HEAD"))
        .unwrap()
        .trim()
        .to_string()
}

fn write_two_op_journal(
    dir: &Path,
    id: &str,
    phase: &str,
    applied: usize,
    in_progress: Option<usize>,
) -> std::path::PathBuf {
    let journal = dir.join(format!(".p2pgit/transactions/{id}"));
    fs::create_dir_all(journal.join("backups")).unwrap();
    fs::write(journal.join("backups/0.bak"), b"first-original").unwrap();
    fs::write(journal.join("backups/1.bak"), b"second-original").unwrap();
    fs::write(
        journal.join("ops.json"),
        r#"{"version":1,"ops":[
            {"kind":"Write","path":"first.txt","backup":"0.bak","mode":null},
            {"kind":"Remove","path":"second.txt","backup":"1.bak","mode":null}
        ]}"#,
    )
    .unwrap();
    fs::write(
        journal.join("state.json"),
        format!(
            r#"{{"version":1,"id":"{id}","phase":"{phase}","applied":{applied},
                "in_progress":{}}}"#,
            in_progress.map_or_else(|| "null".to_owned(), |index| index.to_string())
        ),
    )
    .unwrap();
    journal
}

/// Simula interrupção: escreve um journal `applying` apontando para um arquivo
/// já mutado, com backup do original. O próximo comando deve reverter.
#[test]
fn checkout_recovers_an_interrupted_transaction_before_loading_target() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    ok(dir, &["init", "--alias", "test"]);

    // Dois commits: o primeiro como alvo estável do checkout.
    fs::write(dir.join("a.txt"), b"v1").unwrap();
    ok(dir, &["commit", "-m", "c1"]);
    let first = head(dir);
    fs::write(dir.join("a.txt"), b"v2").unwrap();
    ok(dir, &["commit", "-m", "c2"]);
    let second = head(dir);

    // Volta ao primeiro commit (estado consistente) e cria uma transação
    // pendente que "mutou" a.txt para `tx-new` sem confirmar.
    ok(dir, &["checkout", &first]);
    assert_eq!(fs::read(dir.join("a.txt")).unwrap(), b"v1");

    let journal = dir.join(".p2pgit/transactions/deadbeef");
    fs::create_dir_all(journal.join("backups")).unwrap();
    // A transação interrompida mutou a.txt e removeu o objeto do commit alvo.
    fs::write(dir.join("a.txt"), b"tx-new").unwrap();
    let object = format!(".p2pgit/commit_{second}.json");
    let object_bytes = fs::read(dir.join(&object)).unwrap();
    fs::remove_file(dir.join(&object)).unwrap();
    fs::write(journal.join("backups/0.bak"), b"v1").unwrap();
    fs::write(journal.join("backups/1.bak"), &object_bytes).unwrap();
    fs::write(
        journal.join("ops.json"),
        format!(
            r#"{{"version":1,"ops":[
            {{"kind":"Write","path":"a.txt","backup":"0.bak","mode":null}},
            {{"kind":"Remove","path":"{object}","backup":"1.bak","mode":null}}]}}"#
        ),
    )
    .unwrap();
    fs::write(
        journal.join("state.json"),
        r#"{"version":1,"id":"deadbeef","phase":"Applying","applied":2,
        "in_progress":null}"#,
    )
    .unwrap();

    // O próximo comando recupera a transação ANTES de carregar o alvo:
    // o objeto do commit é restaurado, a.txt volta a `v1`, o journal é limpo
    // e só então o checkout prossegue. Se o commit fosse carregado antes da
    // recuperação, `checkout` falharia (objeto inexistente) — e poderia
    // publicar um HEAD apontando para nada.
    ok(dir, &["checkout", &second]);
    assert_eq!(fs::read(dir.join("a.txt")).unwrap(), b"v2");
    assert_eq!(head(dir), second);
    assert!(
        !journal.exists() || fs::read_dir(&journal).unwrap().next().is_none(),
        "journal de transação revertida deve ser limpo"
    );
}

#[test]
fn new_process_recovers_each_persisted_transaction_boundary() {
    let cases = [
        ("Prepared", 0, None, false, false, false),
        ("Applying", 0, None, false, false, false),
        ("Applying", 0, Some(0), true, false, false),
        ("Applying", 1, None, true, false, false),
        ("Applying", 1, Some(1), true, true, false),
        ("Committed", 2, None, true, true, true),
    ];

    for (index, (phase, applied, in_progress, first_changed, second_removed, committed)) in
        cases.into_iter().enumerate()
    {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        ok(dir, &["init", "--alias", "test"]);
        fs::write(dir.join("seed.txt"), b"seed").unwrap();
        ok(dir, &["commit", "-m", "seed"]);
        fs::write(dir.join("first.txt"), b"first-original").unwrap();
        fs::write(dir.join("second.txt"), b"second-original").unwrap();
        let id = format!("crash{index:04}");
        let journal = write_two_op_journal(dir, &id, phase, applied, in_progress);

        if first_changed {
            fs::write(dir.join("first.txt"), b"first-interrupted").unwrap();
        }
        if second_removed {
            fs::remove_file(dir.join("second.txt")).unwrap();
        }

        // This is a separate CLI process, as after restarting the application.
        ok(dir, &["status"]);

        if committed {
            assert_eq!(
                fs::read(dir.join("first.txt")).unwrap(),
                b"first-interrupted"
            );
            assert!(!dir.join("second.txt").exists());
        } else {
            assert_eq!(fs::read(dir.join("first.txt")).unwrap(), b"first-original");
            assert_eq!(
                fs::read(dir.join("second.txt")).unwrap(),
                b"second-original"
            );
        }
        assert!(
            !journal.exists() || fs::read_dir(&journal).unwrap().next().is_none(),
            "journal {phase} boundary {index} should be cleaned"
        );
    }
}

#[test]
fn new_process_preserves_pending_journal_when_backup_is_unavailable() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    ok(dir, &["init", "--alias", "test"]);
    fs::write(dir.join("seed.txt"), b"seed").unwrap();
    ok(dir, &["commit", "-m", "seed"]);
    fs::write(dir.join("first.txt"), b"interrupted").unwrap();
    let journal = write_two_op_journal(dir, "backupmissing", "Applying", 1, None);
    fs::remove_file(journal.join("backups/0.bak")).unwrap();

    let result = run(dir, &["status"]);
    assert!(
        !result.status.success(),
        "recovery without backup must fail"
    );
    assert!(
        journal.join("ops.json").exists() && journal.join("state.json").exists(),
        "unrecoverable transaction journal must be preserved"
    );
    assert_eq!(
        fs::read(dir.join("first.txt")).unwrap(),
        b"interrupted",
        "recovery must not silently replace data when its backup is unavailable"
    );
}
