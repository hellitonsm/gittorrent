//! End-to-end checks for the provenance guarantees already implemented.
//! Remaining protocol gaps are documented in docs/AUDITORIA-PROVENIENCIA.md.

use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};
mod support;

fn run(home: &Path, cwd: &Path, args: &[&str]) -> std::process::Output {
    support::run_with_password(
        Command::new(env!("CARGO_BIN_EXE_git_torrent"))
            .args(args)
            .env("HOME", home)
            .env("USERPROFILE", home)
            .current_dir(cwd),
    )
}

fn ok(home: &Path, cwd: &Path, args: &[&str]) {
    let output = run(home, cwd, args);
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn head(root: &Path) -> String {
    fs::read_to_string(root.join(".p2pgit/HEAD"))
        .unwrap()
        .trim()
        .into()
}

fn record(root: &Path, hash: &str) -> std::path::PathBuf {
    root.join(format!(".p2pgit/commit_{hash}.json"))
}

#[test]
fn commit_signature_rejects_changes_to_each_signed_field() {
    let scratch = tempfile::tempdir().unwrap();
    let home = scratch.path();
    ok(home, home, &["profile", "create"]);
    ok(home, home, &["new", "original"]);
    ok(home, home, &["new", "other"]);
    let root = home.join("original");
    let identity = read_json(&root.join(".p2pgit/identity.json"));
    let other = read_json(&home.join("other/.p2pgit/identity.json"));
    fs::write(root.join("app.txt"), "conteúdo original").unwrap();
    fs::write(
        root.join(".binary"),
        json!([{"file_path":"asset.dat", "md5_hash":"11".repeat(16),
            "sha256_hash":"22".repeat(32), "torrent_infohash":"33".repeat(20),
            "description":"arquivo externo"}])
        .to_string(),
    )
    .unwrap();
    fs::write(
        root.join(".p2pdeps"),
        json!([{"name":"library", "target_address_or_alias":other["onion_like_address"],
            "pinned_commit_hash":"44".repeat(32), "mount_path":"deps/library"}])
        .to_string(),
    )
    .unwrap();
    ok(home, &root, &["commit", "-m", "assinado"]);
    let path = record(&root, &head(&root));
    let commit = read_json(&path);
    let unknown = home.join("unknown.json");
    let mut extended = commit.clone();
    extended["unsigned_origin_claim"] = json!("another project");
    fs::write(&unknown, extended.to_string()).unwrap();
    assert!(!run(home, home, &["verify", unknown.to_str().unwrap()])
        .status
        .success());
    assert_eq!(commit["author_pubkey"], identity["public_key_hex"]);
    assert_eq!(commit["signature"].as_str().unwrap().len(), 128);
    ok(home, home, &["verify", path.to_str().unwrap()]);

    let changes = [
        ("/parent_hash", json!("aa".repeat(32))),
        ("/author_pubkey", other["public_key_hex"].clone()),
        (
            "/timestamp",
            json!(commit["timestamp"].as_u64().unwrap() + 1),
        ),
        ("/message", json!("outra mensagem")),
        ("/files/app.txt", json!("conteúdo adulterado")),
        ("/external_binaries/0/file_path", json!("other.dat")),
        ("/external_binaries/0/md5_hash", json!("55".repeat(16))),
        ("/external_binaries/0/sha256_hash", json!("66".repeat(32))),
        (
            "/external_binaries/0/torrent_infohash",
            json!("77".repeat(20)),
        ),
        ("/external_binaries/0/description", json!("outra descrição")),
        ("/linked_repos/0/name", json!("other-library")),
        (
            "/linked_repos/0/target_address_or_alias",
            identity["onion_like_address"].clone(),
        ),
        ("/linked_repos/0/pinned_commit_hash", json!("88".repeat(32))),
        ("/linked_repos/0/mount_path", json!("deps/other")),
        ("/signature", json!("00".repeat(64))),
    ];
    let tampered = home.join("tampered.json");
    for (field, value) in changes {
        let mut modified = commit.clone();
        *modified.pointer_mut(field).unwrap() = value;
        fs::write(&tampered, modified.to_string()).unwrap();
        let output = run(home, home, &["verify", tampered.to_str().unwrap()]);
        assert!(!output.status.success(), "adulteração aceita: {field}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("Assinatura do commit inválida"),
            "{field}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn another_master_key_cannot_sign_an_existing_managed_repository() {
    let scratch = tempfile::tempdir().unwrap();
    let home = scratch.path();
    ok(home, home, &["profile", "create"]);
    ok(home, home, &["new", "original"]);
    let root = home.join("original");
    fs::write(root.join("app.txt"), "original").unwrap();
    ok(home, &root, &["commit", "-m", "inicial"]);
    let before = head(&root);
    let stranger = home.join("stranger");
    fs::create_dir(&stranger).unwrap();
    ok(&stranger, &stranger, &["profile", "create"]);
    assert!(!run(&stranger, &root, &["commit", "-m", "outra chave"])
        .status
        .success());
    assert_eq!(head(&root), before);
}

// Keep the CLI on its local PR export path, without attempting DHT publication.
#[cfg(not(feature = "network"))]
#[test]
fn fork_keeps_source_signature_and_approval_checks_both_signatures() {
    let scratch = tempfile::tempdir().unwrap();
    let home = scratch.path();
    ok(home, home, &["profile", "create"]);
    ok(home, home, &["new", "original"]);
    let root = home.join("original");
    fs::write(root.join("app.txt"), "original").unwrap();
    ok(home, &root, &["commit", "-m", "inicial"]);
    let base = head(&root);
    let original = read_json(&root.join(".p2pgit/identity.json"));
    let target = original["onion_like_address"].as_str().unwrap();
    ok(home, home, &["fork", "original", "--out", "fork"]);
    let fork = home.join("fork");
    let contributor = read_json(&fork.join(".p2pgit/identity.json"));
    assert_ne!(original["public_key_hex"], contributor["public_key_hex"]);
    assert_eq!(
        read_json(&record(&fork, &base)),
        read_json(&record(&root, &base))
    );
    let initial_fork = head(&fork);
    let fork_creation = read_json(&record(&fork, &initial_fork));
    assert_ne!(initial_fork, base);
    assert_eq!(
        fork_creation["author_pubkey"],
        contributor["public_key_hex"]
    );
    assert_eq!(fork_creation["parent_hash"], base);
    assert_eq!(fork_creation["origin"]["upstream"]["commit_hash"], base);
    fs::write(fork.join("app.txt"), "contribuição").unwrap();
    ok(home, &fork, &["commit", "-m", "contribuição"]);
    let proposal = record(&fork, &head(&fork));
    let commit = read_json(&proposal);
    assert_eq!(commit["author_pubkey"], contributor["public_key_hex"]);
    assert_eq!(commit["parent_hash"], initial_fork);
    ok(home, home, &["verify", proposal.to_str().unwrap()]);
    ok(home, &fork, &["create-pr", target]);
    assert!(fork
        .join(format!(".p2pgit/outbox/pr_{}.json", head(&fork)))
        .is_file());
    let pr_path = home.join("pr.json");
    ok(
        home,
        &fork,
        &["create-pr", target, "--out", pr_path.to_str().unwrap()],
    );
    let pr = read_json(&pr_path);
    let tampered = home.join("tampered-pr.json");
    for field in ["/signature", "/proposed_commit/signature"] {
        let mut modified = pr.clone();
        *modified.pointer_mut(field).unwrap() = json!("00".repeat(64));
        fs::write(&tampered, modified.to_string()).unwrap();
        assert!(
            !run(home, &root, &["approve-pr", tampered.to_str().unwrap()])
                .status
                .success()
        );
        assert_eq!(head(&root), base);
        assert_eq!(
            fs::read_to_string(root.join("app.txt")).unwrap(),
            "original"
        );
    }
    ok(home, &root, &["approve-pr", pr_path.to_str().unwrap()]);
    let merged = record(&root, &head(&root));
    assert_eq!(
        read_json(&merged)["author_pubkey"],
        original["public_key_hex"]
    );
    ok(
        home,
        home,
        &[
            "verify",
            merged.to_str().unwrap(),
            "--chain",
            "--owner",
            target,
        ],
    );
    let merged_json = read_json(&merged);
    assert_eq!(merged_json["parent_hash"], base);
    assert_eq!(merged_json["merge_parents"], json!([head(&fork)]));
    assert!(record(&root, &head(&fork)).is_file());
    assert!(record(&root, &initial_fork).is_file());
    ok(home, &root, &["log"]);
}

#[test]
fn fork_refuses_mislabeled_origin_and_status_ignores_unsigned_upstream() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    ok(home, home, &["profile", "create"]);
    ok(home, home, &["new", "original"]);
    ok(home, home, &["new", "other"]);
    let root = home.join("original");
    fs::write(root.join("app.txt"), "source").unwrap();
    ok(home, &root, &["commit", "-m", "source"]);
    let identity = root.join(".p2pgit/identity.json");
    let saved = fs::read(&identity).unwrap();
    fs::copy(home.join("other/.p2pgit/identity.json"), &identity).unwrap();
    assert!(!run(home, home, &["fork", "original", "--out", "refused"])
        .status
        .success());
    assert!(!home.join("refused").exists());
    fs::write(&identity, saved).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let object = record(&root, &head(&root));
        let outside = home.join("outside-object.json");
        fs::rename(&object, &outside).unwrap();
        symlink(&outside, &object).unwrap();
        assert!(!run(
            home,
            home,
            &["fork", "original", "--out", "symlink-refused"]
        )
        .status
        .success());
        assert!(!home.join("symlink-refused").exists());
        fs::remove_file(&object).unwrap();
        fs::rename(&outside, &object).unwrap();
    }
    ok(home, home, &["fork", "original", "--out", "valid-fork"]);
    let fork = home.join("valid-fork");
    let other = read_json(&home.join("other/.p2pgit/identity.json"));
    fs::write(
        fork.join(".p2pgit/upstream"),
        other["onion_like_address"].as_str().unwrap(),
    )
    .unwrap();
    let status: Value =
        serde_json::from_slice(&run(home, &fork, &["status", "--json"]).stdout).unwrap();
    let original = read_json(&identity);
    assert_eq!(status["upstream"], original["onion_like_address"]);
    assert_eq!(status["origin_verified"], true);
    let origin_path = fork.join(".p2pgit/origin.json");
    let mut origin = read_json(&origin_path);
    origin["upstream"]["address"] = other["onion_like_address"].clone();
    fs::write(&origin_path, origin.to_string()).unwrap();
    assert!(!run(home, &fork, &["status", "--json"]).status.success());
    let before = head(&fork);
    assert!(!run(home, &fork, &["commit", "-m", "tampered"])
        .status
        .success());
    assert_eq!(head(&fork), before);
}

#[test]
fn portable_bundle_verifies_owner_and_full_fork_history() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    ok(home, home, &["profile", "create"]);
    ok(home, home, &["new", "original"]);
    let root = home.join("original");
    fs::write(root.join("app.txt"), "source").unwrap();
    ok(home, &root, &["commit", "-m", "source"]);
    ok(home, home, &["fork", "original", "--out", "fork"]);
    let fork = home.join("fork");
    let address = read_json(&fork.join(".p2pgit/identity.json"));
    let original = read_json(&root.join(".p2pgit/identity.json"));
    let bundle = home.join("bundle.json");
    ok(home, &fork, &["export", "--out", bundle.to_str().unwrap()]);
    assert!(
        !run(home, &fork, &["export", "--out", bundle.to_str().unwrap()])
            .status
            .success()
    );
    ok(
        home,
        home,
        &[
            "verify",
            bundle.to_str().unwrap(),
            "--chain",
            "--owner",
            address["onion_like_address"].as_str().unwrap(),
        ],
    );
    assert!(!run(
        home,
        home,
        &[
            "verify",
            bundle.to_str().unwrap(),
            "--chain",
            "--owner",
            original["onion_like_address"].as_str().unwrap()
        ]
    )
    .status
    .success());
    ok(
        home,
        home,
        &["fork", bundle.to_str().unwrap(), "--out", "nested"],
    );
    ok(
        home,
        home,
        &["verify", home.join("nested").to_str().unwrap(), "--chain"],
    );
    assert!(!fs::read_to_string(&bundle)
        .unwrap()
        .contains("private_key_hex"));
    assert!(!fs::read_to_string(&bundle)
        .unwrap()
        .contains("profile_key_id"));
    let mut data = read_json(&bundle);
    data["ancestry"] = json!([]);
    fs::write(&bundle, data.to_string()).unwrap();
    assert!(
        !run(home, home, &["verify", bundle.to_str().unwrap(), "--chain"])
            .status
            .success()
    );
    assert!(!run(
        home,
        home,
        &["fork", bundle.to_str().unwrap(), "--out", "incomplete"]
    )
    .status
    .success());
    assert!(!home.join("incomplete").exists());
}

#[cfg(not(feature = "network"))]
#[test]
fn approval_requires_a_local_ancestor_and_preserves_independent_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    ok(home, home, &["profile", "create"]);
    ok(home, home, &["new", "original"]);
    let root = home.join("original");
    fs::write(root.join("app.txt"), "first").unwrap();
    fs::write(root.join("removed.txt"), "tracked").unwrap();
    ok(home, &root, &["commit", "-m", "first"]);
    let first = head(&root);
    fs::write(root.join("app.txt"), "base").unwrap();
    ok(home, &root, &["commit", "-m", "base"]);
    let base = head(&root);
    ok(home, home, &["fork", "original", "--out", "fork"]);
    let fork = home.join("fork");
    fs::write(fork.join("contribution.txt"), "new contribution").unwrap();
    fs::remove_file(fork.join("removed.txt")).unwrap();
    let binaries = json!([{"file_path":"artifact.bin", "md5_hash":"d41d8cd98f00b204e9800998ecf8427e", "sha256_hash":null, "torrent_infohash":null, "description":"artifact"}]);
    fs::write(fork.join(".binary"), binaries.to_string()).unwrap();
    ok(home, &fork, &["commit", "-m", "contribution"]);
    let target = read_json(&root.join(".p2pgit/identity.json"));
    let pr = home.join("pr.json");
    ok(
        home,
        &fork,
        &[
            "create-pr",
            target["onion_like_address"].as_str().unwrap(),
            "--out",
            pr.to_str().unwrap(),
        ],
    );
    // The claimed base is stored locally, but is not reachable from this HEAD.
    fs::write(root.join(".p2pgit/HEAD"), &first).unwrap();
    assert!(!run(home, &root, &["approve-pr", pr.to_str().unwrap()])
        .status
        .success());
    assert_eq!(head(&root), first);
    assert!(!root.join("contribution.txt").exists());
    fs::write(root.join(".p2pgit/HEAD"), &base).unwrap();
    let base_bytes = fs::read(record(&root, &base)).unwrap();
    fs::remove_file(record(&root, &base)).unwrap();
    assert!(!run(home, &root, &["approve-pr", pr.to_str().unwrap()])
        .status
        .success());
    assert!(!root.join("contribution.txt").exists());
    fs::write(record(&root, &base), base_bytes).unwrap();
    fs::write(root.join("maintainer.txt"), "independent change").unwrap();
    ok(home, &root, &["commit", "-m", "advance upstream"]);
    let previous = head(&root);
    fs::write(root.join("app.txt"), "uncommitted").unwrap();
    assert!(!run(home, &root, &["approve-pr", pr.to_str().unwrap()])
        .status
        .success());
    assert_eq!(head(&root), previous);
    assert_eq!(
        fs::read_to_string(root.join("app.txt")).unwrap(),
        "uncommitted"
    );
    fs::write(root.join("app.txt"), "base").unwrap();
    fs::write(root.join("contribution.txt"), "untracked local file").unwrap();
    assert!(!run(home, &root, &["approve-pr", pr.to_str().unwrap()])
        .status
        .success());
    assert_eq!(
        fs::read_to_string(root.join("contribution.txt")).unwrap(),
        "untracked local file"
    );
    fs::remove_file(root.join("contribution.txt")).unwrap();

    ok(home, &root, &["approve-pr", pr.to_str().unwrap()]);
    assert_eq!(
        fs::read_to_string(root.join("maintainer.txt")).unwrap(),
        "independent change"
    );
    assert_eq!(
        fs::read_to_string(root.join("contribution.txt")).unwrap(),
        "new contribution"
    );
    assert!(!root.join("removed.txt").exists());
    assert_eq!(read_json(&root.join(".binary")), binaries);
    let merged = read_json(&record(&root, &head(&root)));
    assert_eq!(merged["parent_hash"], previous);
    assert_eq!(merged["merge_parents"], json!([head(&fork)]));
    ok(home, &root, &["verify", ".", "--chain"]);
    let approved = head(&root);
    assert!(!run(home, &root, &["approve-pr", pr.to_str().unwrap()])
        .status
        .success());
    assert_eq!(head(&root), approved);
    // Missing/corrupted parents must block a subsequent commit as well.
    fs::remove_file(record(&root, &head(&fork))).unwrap();
    let before = head(&root);
    assert!(!run(home, &root, &["commit", "-m", "incomplete"])
        .status
        .success());
    assert_eq!(head(&root), before);
}
