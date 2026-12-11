//! Signed mutable HEADs and persisted TOFU/sequence checks.
#![cfg_attr(not(feature = "network"), allow(dead_code))]
use crate::{identity::RepoIdentity, network::AliasEnvelope, provenance, repo::Commit};
use anyhow::ensure;
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadRecord {
    pub protocol_version: u8,
    pub address: String,
    pub sequence: u64,
    pub commit: Commit,
    pub signature: String,
}

impl HeadRecord {
    fn payload(&self) -> anyhow::Result<Vec<u8>> {
        let mut bytes = b"p2pgit head v2\0".to_vec();
        bytes.extend(serde_json::to_vec(&(
            self.protocol_version,
            &self.address,
            self.sequence,
            self.commit.compute_hash()?,
        ))?);
        Ok(bytes)
    }
    pub fn create(id: &RepoIdentity, commit: Commit, sequence: u64) -> anyhow::Result<Self> {
        let mut record = Self {
            protocol_version: 2,
            address: id.onion_like_address.clone(),
            sequence,
            commit,
            signature: String::new(),
        };
        record.signature = id.sign_data(&record.payload()?)?;
        ensure!(record.is_valid(), "HEAD assinado inválido");
        Ok(record)
    }
    pub fn is_valid(&self) -> bool {
        let Ok(payload) = self.payload() else {
            return false;
        };
        self.protocol_version == 2
            && self.sequence > 0
            && self.commit.is_signature_valid()
            && provenance::address_key(&self.address).is_ok_and(|key| {
                key == self.commit.author_pubkey
                    && RepoIdentity::verify_signature(&key, &payload, &self.signature)
            })
    }
}

#[derive(Serialize, Deserialize)]
struct KnownHead {
    sequence: u64,
    hash: String,
}

#[derive(Default, Serialize, Deserialize)]
struct Store {
    heads: BTreeMap<String, KnownHead>,
    aliases: BTreeMap<String, AliasEnvelope>,
}

fn locked<T>(path: &Path, operation: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<T> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let lock_path = path.with_extension("lock");
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)?;
    crate::fsutil::restrict_owner_readwrite(&lock_path)?;
    lock.lock_exclusive()?;
    operation()
}

fn update(
    path: &Path,
    operation: impl FnOnce(&mut Store) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    locked(path, || {
        let mut store = if path.exists() {
            provenance::read_json(fs::File::open(path)?, provenance::MAX_PROOF_BYTES)?
        } else {
            Store::default()
        };
        operation(&mut store)?;
        crate::fsutil::atomic_write(path, &serde_json::to_vec(&store)?)?;
        crate::fsutil::restrict_owner_readwrite(path)?;
        Ok(())
    })
}

pub fn cache_path() -> anyhow::Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| anyhow::anyhow!("Pasta pessoal indisponível para cache de confiança"))?;
    Ok(PathBuf::from(home).join(".p2pgit/trust.json"))
}

pub fn accept_head(
    path: &Path,
    address: &str,
    commit: &Commit,
    record: Option<&HeadRecord>,
) -> anyhow::Result<()> {
    ensure!(
        provenance::address_key(address)? == commit.author_pubkey && commit.is_signature_valid(),
        "HEAD não pertence ao endereço"
    );
    let sequence = if let Some(record) = record {
        ensure!(
            record.is_valid()
                && record.address == address
                && record.commit.compute_hash()? == commit.compute_hash()?,
            "Envelope de HEAD inválido"
        );
        record.sequence
    } else {
        ensure!(commit.origin.is_none(), "HEAD v2 exige envelope assinado");
        0
    };
    update(path, |store| {
        if let Some(previous) = store.heads.get(address) {
            ensure!(
                sequence >= previous.sequence,
                "HEAD antigo ou downgrade de protocolo recusado"
            );
            if sequence > 0 && sequence == previous.sequence {
                ensure!(
                    previous.hash == commit.compute_hash()?,
                    "HEAD conflitante na mesma sequência"
                );
            }
        }
        store.heads.insert(
            address.to_string(),
            KnownHead {
                sequence,
                hash: commit.compute_hash()?,
            },
        );
        Ok(())
    })
}

pub fn accept_alias(
    path: &Path,
    alias: &str,
    namespace: &str,
    envelope: &AliasEnvelope,
) -> anyhow::Result<()> {
    ensure!(
        envelope.is_valid()
            && envelope.record.alias == alias
            && envelope.record.namespace == namespace,
        "Alias não corresponde à consulta ou ao dono do endereço"
    );
    update(path, |store| {
        let name = envelope.record.qualified();
        if let Some(previous) = store.aliases.get(&name) {
            ensure!(previous.is_valid(), "Cache de alias inválido");
            ensure!(
                previous.record.pubkey_hex == envelope.record.pubkey_hex,
                "Troca de proprietário do alias livre recusada; use um registry confiável"
            );
            ensure!(
                envelope.seq >= previous.seq,
                "Sequência antiga de alias recusada"
            );
            if envelope.seq == previous.seq {
                ensure!(
                    envelope.signature == previous.signature,
                    "Alias conflitante na mesma sequência"
                );
            }
        }
        store.aliases.insert(name, envelope.clone());
        Ok(())
    })
}

pub fn publication(path: &Path, id: &RepoIdentity, commit: &Commit) -> anyhow::Result<HeadRecord> {
    locked(path, || {
        let previous: Option<HeadRecord> = if path.exists() {
            Some(provenance::read_json(
                fs::File::open(path)?,
                provenance::MAX_OBJECT_BYTES + 4096,
            )?)
        } else {
            None
        };
        let sequence = if let Some(previous) = previous {
            ensure!(previous.is_valid(), "Registro local de publicação inválido");
            if previous.address == id.onion_like_address {
                if previous.commit.compute_hash()? == commit.compute_hash()? {
                    return Ok(previous);
                }
                previous
                    .sequence
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("Sequência de HEAD esgotada"))?
            } else {
                1
            }
        } else {
            1
        };
        let record = HeadRecord::create(id, commit.clone(), sequence)?;
        crate::fsutil::atomic_write(path, &serde_json::to_vec(&record)?)?;
        Ok(record)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provenance::tests::{fork_fixture, signed};

    #[test]
    fn cached_heads_reject_rollback_conflicts_and_protocol_downgrade() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("trust.json");
        let (owner, _, base, _) = fork_fixture();
        let second = signed(
            &owner,
            Some(base.compute_hash().unwrap()),
            base.origin.clone().unwrap(),
        );
        let first_record = HeadRecord::create(&owner, base.clone(), 1).unwrap();
        let second_record = HeadRecord::create(&owner, second.clone(), 2).unwrap();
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
        accept_head(&path, &owner.onion_like_address, &legacy, None).unwrap();
        accept_head(
            &path,
            &owner.onion_like_address,
            &second,
            Some(&second_record),
        )
        .unwrap();
        assert!(accept_head(&path, &owner.onion_like_address, &base, Some(&first_record)).is_err());
        assert!(accept_head(&path, &owner.onion_like_address, &base, None).is_err());
        let conflicting = HeadRecord::create(&owner, base.clone(), 2).unwrap();
        assert!(accept_head(&path, &owner.onion_like_address, &base, Some(&conflicting)).is_err());
        accept_head(
            &path,
            &owner.onion_like_address,
            &second,
            Some(&second_record),
        )
        .unwrap();
        let stranger = RepoIdentity::generate(None);
        assert!(HeadRecord::create(&stranger, base, 3).is_err());
    }

    #[test]
    fn publication_reuses_sequence_on_retry_and_advances_on_head_change() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("published.json");
        let (owner, _, base, _) = fork_fixture();
        let first = publication(&path, &owner, &base).unwrap();
        assert_eq!(first.sequence, 1);
        assert_eq!(
            publication(&path, &owner, &base).unwrap().signature,
            first.signature
        );
        let next = signed(
            &owner,
            Some(base.compute_hash().unwrap()),
            base.origin.clone().unwrap(),
        );
        assert_eq!(publication(&path, &owner, &next).unwrap().sequence, 2);
        assert_eq!(publication(&path, &owner, &base).unwrap().sequence, 3);
    }

    #[test]
    fn aliases_are_bound_to_query_owner_and_monotonic_sequence() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("trust.json");
        let owner = RepoIdentity::generate(None);
        let first = AliasEnvelope::create(&owner, 1, "project", "open.p2pgit").unwrap();
        assert!(accept_alias(&path, "other", "open.p2pgit", &first).is_err());
        assert!(accept_alias(&path, "project", "other.p2pgit", &first).is_err());
        accept_alias(&path, "project", "open.p2pgit", &first).unwrap();
        let next = AliasEnvelope::create(&owner, 2, "project", "open.p2pgit").unwrap();
        accept_alias(&path, "project", "open.p2pgit", &next).unwrap();
        assert!(accept_alias(&path, "project", "open.p2pgit", &first).is_err());
        let stranger = RepoIdentity::generate(None);
        let replaced = AliasEnvelope::create(&stranger, 3, "project", "open.p2pgit").unwrap();
        assert!(accept_alias(&path, "project", "open.p2pgit", &replaced).is_err());
    }
}
