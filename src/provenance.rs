//! Signed repository creation records and bounded, authenticated commit graphs.
use crate::{identity::RepoIdentity, repo::Commit, worktree};
use anyhow::{ensure, Context};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
};

pub const ORIGIN_FILE: &str = ".p2pgit/origin.json";
pub const MAX_OBJECTS: usize = 1024;
pub const MAX_PROOF_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_OBJECT_BYTES: usize = 2 * 1024 * 1024;

pub fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn address_key(address: &str) -> anyhow::Result<String> {
    Ok(hex::encode(
        RepoIdentity::verify_address(address)?.to_bytes(),
    ))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ForkSource {
    pub address: String,
    pub commit_hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RepositoryOrigin {
    pub version: u8,
    pub address: String,
    pub author_pubkey: String,
    pub created_at: u64,
    pub upstream: Option<ForkSource>,
    pub signature: String,
}

impl RepositoryOrigin {
    fn payload(&self) -> anyhow::Result<Vec<u8>> {
        let mut value = self.clone();
        value.signature.clear();
        let mut bytes = b"p2pgit repository origin v1\0".to_vec();
        bytes.extend(serde_json::to_vec(&value)?);
        Ok(bytes)
    }

    pub fn create(id: &RepoIdentity, upstream: Option<ForkSource>) -> anyhow::Result<Self> {
        crate::naming::validate_secret_identity(id)?;
        let mut origin = Self {
            version: 1,
            address: id.onion_like_address.clone(),
            author_pubkey: id.public_key_hex.clone(),
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs(),
            upstream,
            signature: String::new(),
        };
        origin.signature = id.sign_data(&origin.payload()?)?;
        ensure!(origin.is_valid(), "Declaração de origem inválida");
        Ok(origin)
    }

    pub fn is_valid(&self) -> bool {
        let Ok(payload) = self.payload() else {
            return false;
        };
        self.version == 1
            && address_key(&self.address).is_ok_and(|key| key == self.author_pubkey)
            && self.upstream.as_ref().is_none_or(|source| {
                source.address != self.address
                    && address_key(&source.address).is_ok()
                    && valid_hash(&source.commit_hash)
            })
            && RepoIdentity::verify_signature(&self.author_pubkey, &payload, &self.signature)
    }
}

pub fn read_json<T: serde::de::DeserializeOwned>(
    file: impl Read,
    limit: usize,
) -> anyhow::Result<T> {
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= limit,
        "Objeto excede o limite de {limit} bytes"
    );
    Ok(serde_json::from_slice(&bytes)?)
}

pub fn load_origin(root: &cap_std::fs::Dir) -> anyhow::Result<Option<RepositoryOrigin>> {
    worktree::read_existing_file(root, Path::new(ORIGIN_FILE))?
        .map(|file| {
            let origin: RepositoryOrigin = read_json(file, 16 * 1024)?;
            ensure!(origin.is_valid(), "Assinatura da origem inválida");
            Ok(origin)
        })
        .transpose()
}

pub fn load_object(root: &cap_std::fs::Dir, hash: &str) -> anyhow::Result<Commit> {
    ensure!(valid_hash(hash), "Hash completo inválido: {hash}");
    let file = worktree::read_existing_file(root, &crate::commit_record_path(hash))?
        .with_context(|| format!("Histórico incompleto: commit {hash} ausente"))?;
    let commit: Commit = read_json(file, MAX_OBJECT_BYTES)?;
    ensure!(
        commit.compute_hash()? == hash,
        "Hash do objeto diverge do nome: {hash}"
    );
    ensure!(
        commit.is_signature_valid(),
        "Assinatura do commit inválida: {hash}"
    );
    worktree::validate_commit_paths(&commit)?;
    Ok(commit)
}

pub fn load_graph(root: &cap_std::fs::Dir, head: &Commit) -> anyhow::Result<Vec<Commit>> {
    let mut pending: Vec<String> = head.parents().cloned().collect();
    let mut found = BTreeMap::new();
    let mut total = serde_json::to_vec(head)?.len();
    while let Some(hash) = pending.pop() {
        if found.contains_key(&hash) {
            continue;
        }
        ensure!(
            found.len() + 1 < MAX_OBJECTS,
            "Histórico excede {MAX_OBJECTS} objetos"
        );
        let commit = load_object(root, &hash)?;
        total += serde_json::to_vec(&commit)?.len();
        ensure!(total <= MAX_PROOF_BYTES, "Prova de histórico excede 8 MiB");
        pending.extend(commit.parents().cloned());
        found.insert(hash, commit);
    }
    let ancestors: Vec<_> = found.into_values().collect();
    validate_graph(head, &ancestors)?;
    Ok(ancestors)
}

/// Every object must be reachable, present, signed, and correctly linked.
pub fn validate_graph<'a>(
    head: &'a Commit,
    ancestors: &'a [Commit],
) -> anyhow::Result<BTreeMap<String, &'a Commit>> {
    ensure!(
        ancestors.len() < MAX_OBJECTS,
        "Histórico excede {MAX_OBJECTS} objetos"
    );
    let mut objects = BTreeMap::new();
    let mut total = 0;
    for commit in std::iter::once(head).chain(ancestors) {
        let object_bytes = serde_json::to_vec(commit)?.len();
        ensure!(object_bytes <= MAX_OBJECT_BYTES, "Objeto excede 2 MiB");
        total += object_bytes;
        ensure!(total <= MAX_PROOF_BYTES, "Prova de histórico excede 8 MiB");
        ensure!(commit.is_signature_valid(), "Assinatura do commit inválida");
        worktree::validate_commit_paths(commit)?;
        ensure!(
            commit.files.values().map(String::len).sum::<usize>()
                <= crate::repo::MAX_COMMIT_SIZE_BYTES,
            "Snapshot excede 512 KiB"
        );
        ensure!(
            objects.insert(commit.compute_hash()?, commit).is_none(),
            "Objeto duplicado na prova"
        );
    }
    let mut pending = vec![(head.compute_hash()?, false)];
    let mut visiting = BTreeSet::new();
    let mut done = BTreeSet::new();
    while let Some((hash, exit)) = pending.pop() {
        if exit {
            visiting.remove(&hash);
            done.insert(hash);
            continue;
        }
        if done.contains(&hash) {
            continue;
        }
        ensure!(visiting.insert(hash.clone()), "Ciclo no histórico");
        let commit = objects
            .get(&hash)
            .with_context(|| format!("Histórico incompleto: {hash}"))?;
        pending.push((hash, true));
        pending.extend(commit.parents().map(|p| (p.clone(), false)));
    }
    ensure!(
        done.len() == objects.len(),
        "Prova contém objetos sem vínculo com o HEAD"
    );
    // Follow the first-parent lineage to the signed creation/fork boundary.
    for commit in objects.values() {
        if let Some(origin) = &commit.origin {
            let mut current = *commit;
            loop {
                ensure!(
                    current.author_pubkey == origin.author_pubkey,
                    "Autor divergente na linhagem do repositório"
                );
                if let Some(record) = &current.origin {
                    ensure!(record == origin, "Declarações de origem divergentes");
                }
                if let Some(parent) = &current.parent_hash {
                    let parent_commit = objects[parent];
                    if parent_commit.author_pubkey != origin.author_pubkey {
                        let source = origin
                            .upstream
                            .as_ref()
                            .context("Pai de outra identidade sem declaração de fork")?;
                        ensure!(
                            source.commit_hash == *parent
                                && address_key(&source.address)? == parent_commit.author_pubkey,
                            "Origem do fork não corresponde ao commit base"
                        );
                        break;
                    }
                    current = parent_commit;
                } else {
                    ensure!(
                        origin.upstream.is_none(),
                        "Fork não alcança sua base declarada"
                    );
                    break;
                }
            }
        }
    }
    Ok(objects)
}

pub fn contains_ancestor(
    head: &Commit,
    ancestors: &[Commit],
    expected: &str,
) -> anyhow::Result<bool> {
    Ok(validate_graph(head, ancestors)?.contains_key(expected))
}

/// Upgrade an existing identity without changing any old commit hashes.
pub fn ensure_origin(
    root: &cap_std::fs::Dir,
    id: &RepoIdentity,
    head: Option<&Commit>,
) -> anyhow::Result<RepositoryOrigin> {
    if let Some(origin) = load_origin(root)? {
        ensure!(
            origin.author_pubkey == id.public_key_hex && origin.address == id.onion_like_address,
            "Origem pertence a outra identidade"
        );
        return Ok(origin);
    }
    let mut upstream = None;
    if let Some(head) = head {
        let ancestors = load_graph(root, head)?;
        let objects = validate_graph(head, &ancestors)?;
        let mut current = head;
        loop {
            if current.author_pubkey != id.public_key_hex {
                let bytes: [u8; 32] = hex::decode(&current.author_pubkey)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("Autor inválido"))?;
                upstream = Some(ForkSource {
                    address: RepoIdentity::derive_tor_address(
                        &ed25519_dalek::VerifyingKey::from_bytes(&bytes)?,
                    ),
                    commit_hash: current.compute_hash()?,
                });
                break;
            }
            if let Some(existing) = &current.origin {
                worktree::write_file(
                    root,
                    Path::new(ORIGIN_FILE),
                    serde_json::to_vec(existing)?.as_slice(),
                )?;
                return Ok(existing.clone());
            }
            let Some(parent) = &current.parent_hash else {
                break;
            };
            current = objects[parent];
        }
    }
    let origin = RepositoryOrigin::create(id, upstream)?;
    worktree::write_file(
        root,
        Path::new(ORIGIN_FILE),
        serde_json::to_vec(&origin)?.as_slice(),
    )?;
    Ok(origin)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitBundle {
    pub head: Commit,
    pub ancestry: Vec<Commit>,
}

pub fn read_bundle(path: &Path) -> anyhow::Result<CommitBundle> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Input {
        Bundle(CommitBundle),
        Commit(Commit),
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().context("arquivo sem nome")?;
    let dir = worktree::open_existing_root(parent)?.context("diretório ausente")?;
    let file =
        worktree::read_existing_file(&dir, Path::new(file_name))?.context("arquivo ausente")?;
    let mut bundle = match read_json(file, MAX_PROOF_BYTES)? {
        Input::Bundle(bundle) => bundle,
        Input::Commit(head) => {
            let ancestry = if path
                .parent()
                .is_some_and(|p| p.file_name().is_some_and(|n| n == ".p2pgit"))
            {
                let metadata_dir = path.parent().context("diretório do metadado ausente")?;
                let repo_dir = metadata_dir
                    .parent()
                    .context("raiz do repositório ausente")?;
                let root = worktree::open_existing_root(repo_dir)?.context("Origem ausente")?;
                load_graph(&root, &head)?
            } else {
                Vec::new()
            };
            CommitBundle { head, ancestry }
        }
    };
    validate_graph(&bundle.head, &bundle.ancestry)?;
    let mut ancestry_with_hashes = bundle
        .ancestry
        .into_iter()
        .map(|commit| Ok((commit.compute_hash()?, commit)))
        .collect::<anyhow::Result<Vec<_>>>()?;
    ancestry_with_hashes.sort_by(|left, right| left.0.cmp(&right.0));
    bundle.ancestry = ancestry_with_hashes
        .into_iter()
        .map(|(_, commit)| commit)
        .collect();
    Ok(bundle)
}

pub fn local_head(root: &cap_std::fs::Dir) -> anyhow::Result<Option<Commit>> {
    let Some(mut file) = worktree::read_existing_file(root, Path::new(crate::HEAD_FILE))? else {
        return Ok(None);
    };
    let mut hash = String::new();
    (&mut file).take(128).read_to_string(&mut hash)?;
    load_object(root, hash.trim()).map(Some)
}

/// Called only after an authenticated registry recovery/transfer has succeeded.
pub fn transition_identity(root: &cap_std::fs::Dir, id: &RepoIdentity) -> anyhow::Result<()> {
    let head = local_head(root)?;
    if let Some(existing) = load_origin(root)? {
        if existing.author_pubkey == id.public_key_hex {
            return Ok(());
        }
        if let Some(head) = &head {
            load_graph(root, head)?;
        }
        let source = head
            .as_ref()
            .map(|head| -> anyhow::Result<_> {
                let key: [u8; 32] = hex::decode(&head.author_pubkey)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("Autor inválido"))?;
                Ok(ForkSource {
                    address: RepoIdentity::derive_tor_address(
                        &ed25519_dalek::VerifyingKey::from_bytes(&key)?,
                    ),
                    commit_hash: head.compute_hash()?,
                })
            })
            .transpose()?;
        let origin = RepositoryOrigin::create(id, source)?;
        worktree::write_file(
            root,
            Path::new(ORIGIN_FILE),
            serde_json::to_vec(&origin)?.as_slice(),
        )?;
    } else {
        ensure_origin(root, id, head.as_ref())?;
    }
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn signed(id: &RepoIdentity, parent: Option<String>, origin: RepositoryOrigin) -> Commit {
        let mut commit = Commit::create_signed(
            id,
            parent,
            "test".into(),
            BTreeMap::from([("app.txt".into(), "text".into())]),
            vec![],
            vec![],
            false,
        )
        .unwrap();
        commit.set_provenance(id, origin, vec![]).unwrap();
        commit
    }

    pub fn fork_fixture() -> (RepoIdentity, RepoIdentity, Commit, Commit) {
        let owner = RepoIdentity::generate(None);
        let fork = RepoIdentity::generate(None);
        let base = signed(
            &owner,
            None,
            RepositoryOrigin::create(&owner, None).unwrap(),
        );
        let origin = RepositoryOrigin::create(
            &fork,
            Some(ForkSource {
                address: owner.onion_like_address.clone(),
                commit_hash: base.compute_hash().unwrap(),
            }),
        )
        .unwrap();
        let child = signed(&fork, Some(base.compute_hash().unwrap()), origin);
        (owner, fork, base, child)
    }

    #[test]
    fn signed_origin_detects_identity_source_and_version_changes() {
        let (_, _, _, child) = fork_fixture();
        let origin = child.origin.unwrap();
        assert!(origin.is_valid());
        let mut bad = origin.clone();
        bad.created_at += 1;
        assert!(!bad.is_valid());
        let mut bad = origin.clone();
        bad.version = 2;
        assert!(!bad.is_valid());
        let mut bad = origin.clone();
        bad.upstream.as_mut().unwrap().commit_hash = "aa".repeat(32);
        assert!(!bad.is_valid());
        let mut bad = origin;
        bad.author_pubkey = RepoIdentity::generate(None).public_key_hex.clone();
        assert!(!bad.is_valid());
    }

    #[test]
    fn graph_authenticates_fork_boundary_and_requires_every_object() {
        let (owner, fork, base, child) = fork_fixture();
        assert!(validate_graph(&child, std::slice::from_ref(&base)).is_ok());
        assert!(validate_graph(&child, &[]).is_err());
        assert!(validate_graph(&child, &[base.clone(), base.clone()]).is_err());
        let unrelated = signed(
            &owner,
            None,
            RepositoryOrigin::create(&owner, None).unwrap(),
        );
        // A separate timestamp-independent message makes the object distinct.
        let mut unrelated = unrelated;
        unrelated.message = "unrelated".into();
        unrelated
            .set_provenance(&owner, unrelated.origin.clone().unwrap(), vec![])
            .unwrap();
        assert!(validate_graph(&child, &[base.clone(), unrelated]).is_err());
        let bogus = RepositoryOrigin::create(
            &fork,
            Some(ForkSource {
                address: RepoIdentity::generate(None).onion_like_address.clone(),
                commit_hash: base.compute_hash().unwrap(),
            }),
        )
        .unwrap();
        let forged_claim = signed(&fork, Some(base.compute_hash().unwrap()), bogus);
        assert!(forged_claim.is_signature_valid());
        assert!(validate_graph(&forged_claim, &[base]).is_err());
    }

    #[test]
    fn graph_rejects_a_new_signed_origin_halfway_through_a_lineage() {
        let (_, fork, base, child) = fork_fixture();
        let mut origin = child.origin.clone().unwrap();
        origin.created_at += 1;
        origin.signature = fork.sign_data(&origin.payload().unwrap()).unwrap();
        let next = signed(&fork, Some(child.compute_hash().unwrap()), origin);
        assert!(validate_graph(&next, &[child, base]).is_err());
    }

    #[test]
    fn legacy_objects_keep_the_original_serialization_and_signature() {
        // This is the exact field order/shape used by the original protocol.
        #[derive(Serialize)]
        struct Legacy<'a> {
            parent_hash: Option<String>,
            author_pubkey: &'a str,
            timestamp: u64,
            message: &'a str,
            files: &'a BTreeMap<String, String>,
            external_binaries: &'a Vec<crate::repo::BinaryManifestEntry>,
            linked_repos: &'a Vec<crate::repo::LinkedRepository>,
            signature: &'a str,
        }
        use sha2::{Digest, Sha256};
        let id = RepoIdentity::from_seed(&[7; 32], None);
        let mut commit = Commit::create_signed(
            &id,
            None,
            "legacy".into(),
            BTreeMap::new(),
            vec![],
            vec![],
            false,
        )
        .unwrap();
        commit.timestamp = 17;
        let old = Legacy {
            parent_hash: None,
            author_pubkey: &commit.author_pubkey,
            timestamp: 17,
            message: &commit.message,
            files: &commit.files,
            external_binaries: &commit.external_binaries,
            linked_repos: &commit.linked_repos,
            signature: "",
        };
        let expected = hex::encode(Sha256::digest(serde_json::to_vec(&old).unwrap()));
        assert_eq!(commit.compute_hash().unwrap(), expected);
        commit.signature = id.sign_data(expected.as_bytes()).unwrap();
        assert!(commit.is_signature_valid());
        let bytes = serde_json::to_vec(&commit).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("origin"));
        assert!(serde_json::from_slice::<Commit>(&bytes)
            .unwrap()
            .is_signature_valid());
    }
    #[test]
    fn legacy_migration_and_authorized_identity_transition_preserve_old_objects() {
        let temporary = tempfile::tempdir().unwrap();
        let root = worktree::open_root(temporary.path()).unwrap();
        let owner = RepoIdentity::generate(None);
        let legacy = Commit::create_signed(
            &owner,
            None,
            "legacy".into(),
            BTreeMap::new(),
            vec![],
            vec![],
            false,
        )
        .unwrap();
        let hash = legacy.compute_hash().unwrap();
        crate::save_commit(&root, temporary.path(), &legacy).unwrap();
        let origin = ensure_origin(&root, &owner, Some(&legacy)).unwrap();
        let next = signed(&owner, Some(hash.clone()), origin);
        validate_graph(&next, std::slice::from_ref(&legacy)).unwrap();
        crate::save_commit(&root, temporary.path(), &next).unwrap();
        let replacement = RepoIdentity::generate(None);
        transition_identity(&root, &replacement).unwrap();
        let transferred = load_origin(&root).unwrap().unwrap();
        assert_eq!(
            transferred.upstream.as_ref().unwrap().commit_hash,
            next.compute_hash().unwrap()
        );
        let recovered = signed(
            &replacement,
            Some(next.compute_hash().unwrap()),
            transferred,
        );
        validate_graph(&recovered, &[next, legacy]).unwrap();
        assert_eq!(
            load_object(&root, &hash).unwrap().compute_hash().unwrap(),
            hash
        );
    }
}
