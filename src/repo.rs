use crate::identity::RepoIdentity;
use crate::sanitizer::{inspect_file_content, ContentStatus};
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

pub const MAX_COMMIT_SIZE_BYTES: usize = crate::config::MAX_COMMIT_SIZE_BYTES; // 512 KB exatos

/// Arquivo de padrões de exclusão da varredura (sintaxe gitignore simples).
const IGNORE_FILE: &str = ".p2pgitignore";

/// Diretórios que nunca entram em um commit.
const SKIP_DIRS: [&str; 4] = [".p2pgit", ".git", "target", "node_modules"];

/// Entrada do arquivo `.binary`.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BinaryManifestEntry {
    pub file_path: String,
    pub md5_hash: String,
    /// Opcional; quando presente, é preferido na verificação.
    #[serde(default)]
    pub sha256_hash: Option<String>,
    pub torrent_infohash: Option<String>, // Hash para busca na rede BitTorrent comum
    pub description: String,
}

pub const MAX_BINARY_DESCRIPTION_BYTES: usize = 4096;

impl BinaryManifestEntry {
    /// Validação semântica independente de serde; é chamada antes de assinar/protocolo.
    pub fn validate(&self) -> anyhow::Result<()> {
        crate::safe_path::validate_relative_path(&self.file_path)
            .map_err(|e| anyhow::anyhow!("file_path inseguro em .binary: {e}"))?;
        anyhow::ensure!(
            self.md5_hash.len() == 32 && self.md5_hash.bytes().all(|b| b.is_ascii_hexdigit()),
            "md5_hash deve ter 32 caracteres hexadecimais"
        );
        if let Some(sha256) = &self.sha256_hash {
            anyhow::ensure!(
                sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_hexdigit()),
                "sha256_hash deve ter 64 caracteres hexadecimais"
            );
        }
        if let Some(infohash) = &self.torrent_infohash {
            anyhow::ensure!(
                infohash.len() == 40 && infohash.bytes().all(|b| b.is_ascii_hexdigit()),
                "torrent_infohash deve ter 40 caracteres hexadecimais"
            );
        }
        anyhow::ensure!(
            self.description.len() <= MAX_BINARY_DESCRIPTION_BYTES,
            "description excede {MAX_BINARY_DESCRIPTION_BYTES} bytes"
        );
        Ok(())
    }
}

/// Repositórios essenciais linkados (Submódulos P2P).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LinkedRepository {
    pub name: String,
    pub target_address_or_alias: String, // Endereço .p2pgit ou alias
    pub pinned_commit_hash: String,
    pub mount_path: String,
}

pub const MAX_DEPENDENCY_NAME_BYTES: usize = 128;

impl LinkedRepository {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.name.is_empty() && self.name.len() <= MAX_DEPENDENCY_NAME_BYTES,
            "name inválido em .p2pdeps"
        );
        anyhow::ensure!(
            self.name.trim() == self.name
                && !self
                    .name
                    .chars()
                    .any(|c| c.is_control() || c == '/' || c == '\\' || c == '\0')
                && self.name != "."
                && self.name != "..",
            "name inseguro em .p2pdeps: {:?}",
            self.name
        );
        anyhow::ensure!(
            !self.target_address_or_alias.is_empty()
                && self.target_address_or_alias.trim() == self.target_address_or_alias
                && !self
                    .target_address_or_alias
                    .chars()
                    .any(|c| c.is_control() || c == '\0'),
            "target_address_or_alias inválido em .p2pdeps"
        );
        anyhow::ensure!(
            crate::provenance::valid_hash(&self.pinned_commit_hash),
            "pinned_commit_hash deve ter 64 hex minúsculo em .p2pdeps"
        );
        crate::safe_path::validate_relative_path(&self.mount_path)
            .map_err(|e| anyhow::anyhow!("mount_path inseguro em .p2pdeps: {e}"))?;
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Commit {
    pub parent_hash: Option<String>,
    pub author_pubkey: String,
    pub timestamp: u64,
    pub message: String,
    /// Mapa de `caminho_arquivo` -> conteúdo em texto puro.
    /// `BTreeMap` garante ordem determinística (hash canônico).
    pub files: BTreeMap<String, String>,
    /// Lista de binários externos referenciados via MD5/Torrent.
    pub external_binaries: Vec<BinaryManifestEntry>,
    /// Repositórios essenciais vinculados.
    pub linked_repos: Vec<LinkedRepository>,
    pub signature: String,
    /// Present only in protocol v2; omitted fields preserve legacy hashes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<crate::provenance::RepositoryOrigin>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merge_parents: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct PullRequest {
    pub pr_id: String,
    pub target_repo_address: String,
    pub fork_author_pubkey: String,
    /// HEAD do fork no momento da proposta (detecta PRs desatualizados).
    pub fork_head_hash: String,
    /// Commit do repositório original de onde o fork divergiu.
    /// É o que permite ao original calcular conflitos sem ter a cadeia do fork.
    #[serde(default)]
    pub base_commit_hash: Option<String>,
    pub proposed_commit: Commit,
    #[serde(default)]
    pub protocol_version: u8,
    /// Complete signed graph, excluding `proposed_commit` itself.
    #[serde(default)]
    pub ancestry: Vec<Commit>,
    /// Ed25519 do autor do fork sobre o payload canônico do PR.
    pub signature: String,
}

/// Formato do `pr_id`: hash completo SHA-256 do commit proposto, em hex minúsculo.
#[cfg_attr(not(feature = "network"), allow(dead_code))]
pub fn is_pr_id(value: &str) -> bool {
    crate::provenance::valid_hash(value)
}

impl PullRequest {
    fn payload(&self) -> anyhow::Result<Vec<u8>> {
        let mut canonical = self.clone();
        canonical.signature.clear();
        let mut ancestry_with_hashes = canonical
            .ancestry
            .into_iter()
            .map(|commit| Ok((commit.compute_hash()?, commit)))
            .collect::<anyhow::Result<Vec<_>>>()?;
        ancestry_with_hashes.sort_by(|left, right| left.0.cmp(&right.0));
        canonical.ancestry = ancestry_with_hashes
            .into_iter()
            .map(|(_, commit)| commit)
            .collect();
        let mut payload = b"p2pgit pull request v2\0".to_vec();
        payload.extend(serde_json::to_vec(&canonical)?);
        Ok(payload)
    }

    pub fn create(
        identity: &RepoIdentity,
        target_address: &str,
        proposed_commit: Commit,
        fork_head_hash: String,
        base_commit_hash: Option<String>,
        ancestry: Vec<Commit>,
    ) -> anyhow::Result<Self> {
        let target_address = crate::identity::RepoIdentity::canonical_address(target_address)?;
        let mut pr = Self {
            pr_id: fork_head_hash.clone(),
            target_repo_address: target_address,
            fork_author_pubkey: identity.public_key_hex.clone(),
            fork_head_hash,
            base_commit_hash,
            proposed_commit,
            protocol_version: 2,
            ancestry,
            signature: String::new(),
        };
        pr.signature = identity.sign_data(&pr.payload()?)?;
        pr.validate()?;
        Ok(pr)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.protocol_version == 2,
            "PR legado sem prova de origem: gere novamente com create-pr"
        );
        anyhow::ensure!(
            self.ancestry.len() < crate::provenance::MAX_OBJECTS,
            "Prova de PR excede limite de objetos"
        );
        anyhow::ensure!(
            serde_json::to_vec(self)?.len() <= crate::provenance::MAX_PROOF_BYTES,
            "PR excede 8 MiB"
        );
        let target = crate::provenance::address_key(&self.target_repo_address)?;
        anyhow::ensure!(
            crate::identity::RepoIdentity::canonical_address(&self.target_repo_address)?
                == self.target_repo_address,
            "endereço de destino não está em forma canônica"
        );
        anyhow::ensure!(
            target != self.fork_author_pubkey,
            "PR deve vir de uma identidade de fork distinta"
        );
        anyhow::ensure!(
            self.proposed_commit.origin.is_some(),
            "PR sem declaração assinada de origem"
        );
        anyhow::ensure!(
            self.fork_author_pubkey == self.proposed_commit.author_pubkey,
            "Autor do PR diverge do autor do commit"
        );
        anyhow::ensure!(
            self.fork_head_hash == self.proposed_commit.compute_hash()?
                && self.pr_id == self.fork_head_hash,
            "HEAD ou identificador do PR diverge do commit proposto"
        );
        anyhow::ensure!(
            RepoIdentity::verify_signature(
                &self.fork_author_pubkey,
                &self.payload()?,
                &self.signature
            ),
            "Assinatura do PR inválida"
        );
        let graph = crate::provenance::validate_graph(&self.proposed_commit, &self.ancestry)?;
        let base = self
            .base_commit_hash
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("PR sem base comprovada"))?;
        let base_commit = graph
            .get(base)
            .ok_or_else(|| anyhow::anyhow!("Base não é ancestral do commit proposto"))?;
        anyhow::ensure!(
            base_commit.author_pubkey == target,
            "Base não pertence à identidade de destino"
        );
        // The target base must occur on the first-parent lineage of the fork.
        let mut current = &self.proposed_commit;
        while current.compute_hash()? != *base {
            let parent = current
                .parent_hash
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("Base fora da linhagem do fork"))?;
            current = graph[parent];
        }
        Ok(())
    }

    pub fn is_valid(&self) -> bool {
        self.validate().is_ok()
    }
}

impl Commit {
    pub fn create_signed(
        identity: &RepoIdentity,
        parent_hash: Option<String>,
        message: String,
        files: BTreeMap<String, String>,
        external_binaries: Vec<BinaryManifestEntry>,
        linked_repos: Vec<LinkedRepository>,
        force_allow_suspicious: bool,
    ) -> anyhow::Result<Self> {
        let mut total_size = 0;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();

        for (path, content) in &files {
            crate::safe_path::validate_relative_path(path)
                .map_err(|e| anyhow::anyhow!("caminho de arquivo inseguro no commit: {e}"))?;
            total_size += content.len();

            // 1. Verifica limite de 512 KB.
            if total_size > MAX_COMMIT_SIZE_BYTES {
                anyhow::bail!("Commit excedeu o limite máximo de 512 KB ({total_size} bytes).");
            }

            // 2. Bloqueia binários e Base64 no upload.
            match inspect_file_content(Path::new(path), content.as_bytes()) {
                ContentStatus::CleanText => {}
                ContentStatus::BinaryDetected(reason) => {
                    anyhow::bail!(
                        "BLOQUEADO: Arquivo binário não permitido no código puro ({reason}). Adicione-o ao arquivo '.binary' com seu MD5."
                    );
                }
                ContentStatus::Base64PayloadDetected(reason) => {
                    if !force_allow_suspicious {
                        anyhow::bail!(
                            "BLOQUEADO: Possível Base64 detectado ({reason}). Use '--force-text' apenas se for código legítimo."
                        );
                    }
                }
            }
        }

        {
            let mut seen = std::collections::BTreeSet::new();
            for bin in &external_binaries {
                bin.validate()?;
                anyhow::ensure!(
                    seen.insert(bin.file_path.to_lowercase()),
                    "entrada duplicada em .binary: {}",
                    bin.file_path
                );
            }
        }
        {
            let mut seen_names = std::collections::BTreeSet::new();
            let mut seen_mounts = std::collections::BTreeSet::new();
            for dep in &linked_repos {
                dep.validate()?;
                anyhow::ensure!(
                    seen_names.insert(dep.name.to_lowercase()),
                    "name duplicado em .p2pdeps: {}",
                    dep.name
                );
                anyhow::ensure!(
                    seen_mounts.insert(dep.mount_path.to_lowercase()),
                    "mount_path duplicado em .p2pdeps: {}",
                    dep.mount_path
                );
            }
        }

        let mut commit = Self {
            parent_hash,
            author_pubkey: identity.public_key_hex.clone(),
            timestamp: now,
            message,
            files,
            external_binaries,
            linked_repos,
            signature: String::new(),
            origin: None,
            merge_parents: Vec::new(),
        };

        // Valida timestamp: não pode ser muito no futuro (skew de 5 min).
        if commit.timestamp > now + 300 {
            anyhow::bail!("Timestamp do commit está no futuro (skew > 5 min).");
        }

        let payload_hash = commit.compute_hash()?;
        commit.signature = identity.sign_data(payload_hash.as_bytes())?;

        Ok(commit)
    }

    /// Hash canônico do conteúdo do commit (sem assinatura).
    ///
    /// Serializa o commit inteiro em JSON com os vetores ordenados, de modo
    /// que TODO campo (inclusive `mount_path`, `torrent_infohash`,
    /// `description`) seja coberto pelo hash — sem risco de campos esquecidos.
    pub fn compute_hash(&self) -> anyhow::Result<String> {
        let mut canonical = self.clone();
        canonical.signature = String::new();
        canonical
            .external_binaries
            .sort_by(|a, b| a.file_path.cmp(&b.file_path));
        canonical.linked_repos.sort_by(|a, b| a.name.cmp(&b.name));

        let json = serde_json::to_vec(&canonical)?;
        Ok(hex::encode(Sha256::digest(&json)))
    }

    pub fn parents(&self) -> impl Iterator<Item = &String> {
        self.parent_hash.iter().chain(self.merge_parents.iter())
    }

    fn signing_payload(&self) -> anyhow::Result<Vec<u8>> {
        let hash = self.compute_hash()?;
        if self.origin.is_none() {
            return Ok(hash.into_bytes());
        }
        let mut payload = b"p2pgit commit v2\0".to_vec();
        payload.extend(hash.as_bytes());
        Ok(payload)
    }

    pub fn set_provenance(
        &mut self,
        id: &RepoIdentity,
        origin: crate::provenance::RepositoryOrigin,
        merge_parents: Vec<String>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            origin.is_valid()
                && origin.author_pubkey == self.author_pubkey
                && self.author_pubkey == id.public_key_hex,
            "Origem incompatível com o signatário"
        );
        self.origin = Some(origin);
        self.merge_parents = merge_parents;
        self.signature = id.sign_data(&self.signing_payload()?)?;
        anyhow::ensure!(self.is_signature_valid(), "Commit v2 inválido");
        Ok(())
    }

    /// A valid signature does not on its own establish complete ancestry.
    pub fn is_signature_valid(&self) -> bool {
        if self
            .parents()
            .any(|hash| !crate::provenance::valid_hash(hash))
            || self.merge_parents.len() > 1
            || (!self.merge_parents.is_empty()
                && (self.parent_hash.is_none() || self.origin.is_none()))
            || self
                .merge_parents
                .iter()
                .any(|p| Some(p) == self.parent_hash.as_ref())
        {
            return false;
        }
        if let Some(origin) = &self.origin {
            if !origin.is_valid() || origin.author_pubkey != self.author_pubkey {
                return false;
            }
        }
        let Ok(payload) = self.signing_payload() else {
            return false;
        };
        RepoIdentity::verify_signature(&self.author_pubkey, &payload, &self.signature)
    }
}

/// Valida o MD5 de um arquivo baixado contra a entrada do manifesto `.binary`.
pub fn verify_md5(content: &[u8], expected_hex: &str) -> anyhow::Result<()> {
    verify_digest("MD5", &compute_md5_hex(content), expected_hex)
}

/// MD5 (hex, lowercase) do conteúdo — usado pelo `add-binary`.
pub fn compute_md5_hex(content: &[u8]) -> String {
    let mut hasher = Md5::new();
    hasher.update(content);
    hex::encode(hasher.finalize())
}

/// SHA-256 (hex, lowercase) do conteúdo — alternativa forte ao MD5.
pub fn compute_sha256_hex(content: &[u8]) -> String {
    let digest = Sha256::digest(content);
    hex::encode(digest)
}

fn verify_digest(algorithm: &str, actual: &str, expected_hex: &str) -> anyhow::Result<()> {
    if !actual.eq_ignore_ascii_case(expected_hex) {
        anyhow::bail!(
            "{algorithm} não confere! esperado='{expected_hex}', obtido='{actual}'. Não execute o arquivo."
        );
    }
    Ok(())
}

/// Magnet URI `BitTorrent` a partir de um infohash v1 (`urn:btih:<40-hex>`).
/// Não inclui `dn`, evitando injeção de parâmetros no link.
pub fn magnet_from_infohash(infohash: &str) -> anyhow::Result<String> {
    anyhow::ensure!(
        infohash.len() == 40 && infohash.bytes().all(|b| b.is_ascii_hexdigit()),
        "torrent_infohash deve ter 40 caracteres hexadecimais"
    );
    Ok(format!(
        "magnet:?xt=urn:btih:{}",
        infohash.to_ascii_lowercase()
    ))
}

pub fn verify_binary(mut file: impl Read, expected: &BinaryManifestEntry) -> anyhow::Result<()> {
    expected.validate()?;
    let mut md5 = Md5::new();
    let mut sha256 = Sha256::new();
    let mut buffer = [0; 8192];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        md5.update(&buffer[..count]);
        if expected.sha256_hash.is_some() {
            sha256.update(&buffer[..count]);
        }
    }
    verify_digest("MD5", &hex::encode(md5.finalize()), &expected.md5_hash)?;
    if let Some(hash) = &expected.sha256_hash {
        verify_digest("SHA-256", &hex::encode(sha256.finalize()), hash)?;
    }
    Ok(())
}

/// Varre o diretório recursivamente e coleta todos os arquivos de texto puro.
///
/// Ignora `SKIP_DIRS`, diretórios/arquivos ocultos (exceto `.p2pgitignore`),
/// os padrões declarados em `.p2pgitignore` e os binários já listados no
/// manifesto `.binary` (que saem do commit de código puro). Arquivos
/// não-UTF8 abortam o commit com instrução para movê-los ao `.binary`.
pub fn collect_files(root: &Path) -> anyhow::Result<BTreeMap<String, String>> {
    let patterns = load_ignore_patterns(root);
    let manifest = load_manifest_paths(root)?;
    let mut files = BTreeMap::new();
    walk_tree(root, root, &patterns, &manifest, &mut files)?;
    Ok(files)
}

/// Caminhos (`file_path`) listados no manifesto `.binary`, para que a
/// varredura não tente embutir binários no commit de código puro.
fn load_manifest_paths(root: &Path) -> anyhow::Result<Vec<String>> {
    let path = root.join(".binary");
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let entries = serde_json::from_str::<Vec<BinaryManifestEntry>>(&raw)
        .map_err(|e| anyhow::anyhow!(".binary inválido em {}: {}", path.display(), e))?;
    entries
        .into_iter()
        .map(|e| {
            // Normaliza antes de validar: entradas legítimas podem ter sido
            // gravadas como `./x` ou `dir\arquivo` em versões antigas.
            let normalized = e.file_path.trim_start_matches("./").replace('\\', "/");
            crate::safe_path::validate_relative_path(&normalized)?;
            Ok(normalized)
        })
        .collect()
}

fn load_ignore_patterns(root: &Path) -> Vec<String> {
    let Ok(raw) = std::fs::read_to_string(root.join(IGNORE_FILE)) else {
        return Vec::new();
    };
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.trim_end_matches('/').to_string())
        .collect()
}

/// Um padrão sem `/` casa com o nome do arquivo/diretório em qualquer
/// profundidade; um padrão com `/` casa com o caminho relativo completo.
fn matches_ignore(pattern: &str, rel_path: &str) -> bool {
    if pattern.contains('/') {
        glob_match(pattern.as_bytes(), rel_path.as_bytes())
    } else {
        let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
        glob_match(pattern.as_bytes(), name.as_bytes())
    }
}

/// Glob mínimo: `*` não atravessa separadores, `**` atravessa, `?` = 1 caractere.
fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    match (pattern.first(), text.first()) {
        (None, None) => true,
        (Some(b'*'), _) => {
            if pattern.get(1) == Some(&b'*') {
                let rest = &pattern[2..];
                glob_match(rest, text) || (!text.is_empty() && glob_match(pattern, &text[1..]))
            } else {
                let rest = &pattern[1..];
                glob_match(rest, text)
                    || (!text.is_empty() && text[0] != b'/' && glob_match(pattern, &text[1..]))
            }
        }
        (Some(b'?'), Some(&c)) if c != b'/' => glob_match(&pattern[1..], &text[1..]),
        (Some(&a), Some(&b)) if a == b => glob_match(&pattern[1..], &text[1..]),
        _ => false,
    }
}

fn walk_tree(
    base: &Path,
    dir: &Path,
    patterns: &[String],
    manifest_paths: &[String],
    out: &mut BTreeMap<String, String>,
) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let rel = path
            .strip_prefix(base)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let file_type = entry.file_type()?;

        // Nunca siga symlinks nem tipos especiais: podem apontar para fora da raiz.
        if file_type.is_symlink() || !(file_type.is_dir() || file_type.is_file()) {
            continue;
        }

        if file_type.is_dir() {
            let skipped = SKIP_DIRS.contains(&name.as_str())
                || name.starts_with('.')
                || patterns.iter().any(|p| matches_ignore(p, &rel));
            if !skipped {
                walk_tree(base, &path, patterns, manifest_paths, out)?;
            }
        } else if file_type.is_file()
            && (name == IGNORE_FILE
                || (!name.starts_with('.')
                    && !patterns.iter().any(|p| matches_ignore(p, &rel))
                    && !manifest_paths.iter().any(|p| p == &rel)))
        {
            let bytes = std::fs::read(&path)?;
            let content = String::from_utf8(bytes).map_err(|_| {
                anyhow::anyhow!("Arquivo '{rel}' é binário! Mova para o '.binary'.")
            })?;
            out.insert(rel, content);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_files() -> BTreeMap<String, String> {
        let mut files = BTreeMap::new();
        files.insert("main.rs".into(), "fn main() {}".into());
        files
    }

    #[test]
    fn signed_commit_is_valid_and_tampering_detected() {
        let id = RepoIdentity::generate(None);
        let mut commit = Commit::create_signed(
            &id,
            None,
            "initial".into(),
            base_files(),
            vec![],
            vec![],
            false,
        )
        .unwrap();
        assert!(commit.is_signature_valid());

        commit.files.insert("x.rs".into(), "fn x() {}".into());
        assert!(!commit.is_signature_valid());
    }

    #[test]
    fn binary_file_is_rejected() {
        let id = RepoIdentity::generate(None);
        let mut files = base_files();
        files.insert("bad.bin".into(), String::from_utf8(vec![0, 1, 2]).unwrap());
        assert!(
            Commit::create_signed(&id, None, "x".into(), files, vec![], vec![], false).is_err()
        );
    }

    #[test]
    fn md5_verification() {
        let data = b"hello";
        // MD5("hello") = 5d41402abc4b2a76b9719d911017c592
        verify_md5(data, "5d41402abc4b2a76b9719d911017c592").unwrap();
        assert!(verify_md5(data, "00000000000000000000000000000000").is_err());
    }

    #[test]
    fn oversized_commit_is_rejected() {
        let id = RepoIdentity::generate(None);
        let mut files = BTreeMap::new();
        files.insert("big.txt".into(), "a".repeat(MAX_COMMIT_SIZE_BYTES + 1));
        assert!(
            Commit::create_signed(&id, None, "x".into(), files, vec![], vec![], false).is_err()
        );
    }

    #[test]
    fn hash_is_canonical_and_covers_all_metadata() {
        let id = RepoIdentity::generate(None);
        let binaries = vec![BinaryManifestEntry {
            file_path: "assets/t.png".into(),
            md5_hash: "d41d8cd98f00b204e9800998ecf8427e".into(),
            sha256_hash: None,
            torrent_infohash: Some("8a9b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b".into()),
            description: "textura".into(),
        }];
        let deps = vec![LinkedRepository {
            name: "crypto-utils".into(),
            target_address_or_alias: "crypto-lib.open.p2pgit".into(),
            pinned_commit_hash: "a".repeat(64),
            mount_path: "deps/crypto".into(),
        }];

        let a = Commit::create_signed(
            &id,
            None,
            "m".into(),
            base_files(),
            binaries.clone(),
            deps.clone(),
            false,
        )
        .unwrap();
        let b = Commit::create_signed(&id, None, "m".into(), base_files(), binaries, deps, false)
            .unwrap();
        assert_eq!(a.compute_hash().unwrap(), b.compute_hash().unwrap());

        // O hash deve cobrir o metadata dos binários e deps.
        let mut c = a.clone();
        c.external_binaries[0].torrent_infohash = Some("bbbb".repeat(10));
        assert_ne!(a.compute_hash().unwrap(), c.compute_hash().unwrap());

        let mut d = a.clone();
        d.linked_repos[0].mount_path = "deps/other".into();
        assert_ne!(a.compute_hash().unwrap(), d.compute_hash().unwrap());
    }

    #[test]
    fn pr_signature_roundtrip_and_forgery() {
        let owner = RepoIdentity::generate(None);
        let fork = RepoIdentity::generate(None);
        let base = Commit::create_signed(
            &owner,
            None,
            "base".into(),
            base_files(),
            vec![],
            vec![],
            false,
        )
        .unwrap();
        let mut commit = Commit::create_signed(
            &fork,
            Some(base.compute_hash().unwrap()),
            "patch".into(),
            base_files(),
            vec![],
            vec![],
            false,
        )
        .unwrap();
        let origin = crate::provenance::RepositoryOrigin::create(
            &fork,
            Some(crate::provenance::ForkSource {
                address: owner.onion_like_address.clone(),
                commit_hash: base.compute_hash().unwrap(),
            }),
        )
        .unwrap();
        commit.set_provenance(&fork, origin, vec![]).unwrap();
        let head = commit.compute_hash().unwrap();
        let pr = PullRequest::create(
            &fork,
            &owner.onion_like_address,
            commit.clone(),
            head.clone(),
            Some(base.compute_hash().unwrap()),
            vec![base],
        )
        .unwrap();
        assert!(pr.is_valid());

        // Assinatura forjada.
        let mut bad = pr.clone();
        bad.signature = "deadbeef".into();
        assert!(!bad.is_valid());

        // A base do fork entra no payload assinado: alterá-la invalida o PR.
        let mut tampered_base = pr.clone();
        tampered_base.base_commit_hash = Some("aa".repeat(32));
        assert!(!tampered_base.is_valid());

        // PR que apresenta commit de um TERCEIRO como se fosse do fork.
        let third = RepoIdentity::generate(None);
        let foreign = Commit::create_signed(
            &third,
            None,
            "malicioso".into(),
            base_files(),
            vec![],
            vec![],
            false,
        )
        .unwrap();
        let smuggle = PullRequest {
            fork_head_hash: head,
            proposed_commit: foreign,
            ..pr
        };
        assert!(!smuggle.is_valid());
    }

    #[test]
    fn pr_rejects_signed_lies_about_head_base_and_proof() {
        let (owner, fork, base, child) = crate::provenance::tests::fork_fixture();
        let pr = PullRequest::create(
            &fork,
            &owner.onion_like_address,
            child.clone(),
            child.compute_hash().unwrap(),
            Some(base.compute_hash().unwrap()),
            vec![base],
        )
        .unwrap();
        let reject = |mut modified: PullRequest| {
            modified.signature = fork.sign_data(&modified.payload().unwrap()).unwrap();
            assert!(!modified.is_valid());
        };
        let mut bad = pr.clone();
        bad.fork_head_hash = "aa".repeat(32);
        bad.pr_id = "aa".repeat(32);
        reject(bad);
        let mut bad = pr.clone();
        bad.base_commit_hash = Some(child.compute_hash().unwrap());
        reject(bad);
        let mut bad = pr.clone();
        bad.ancestry.clear();
        reject(bad);
        let mut bad = pr.clone();
        bad.proposed_commit.signature = "00".repeat(64);
        reject(bad);
        let mut bad = pr;
        bad.protocol_version = 0;
        reject(bad);
    }

    #[test]
    fn collect_files_walks_recursively_and_respects_ignores() {
        let base = std::env::temp_dir().join(format!("p2pgit-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("src/nested")).unwrap();
        std::fs::create_dir_all(base.join("target")).unwrap();
        std::fs::create_dir_all(base.join("build")).unwrap();
        std::fs::create_dir_all(base.join(".p2pgit")).unwrap();
        std::fs::write(base.join("src/main.rs"), "fn main() {}").unwrap();
        std::fs::write(base.join("src/nested/util.rs"), "pub fn u() {}").unwrap();
        std::fs::write(base.join("target/junk.rs"), "fn j() {}").unwrap();
        std::fs::write(base.join(".p2pgit/identity.json"), "{}").unwrap();
        std::fs::write(base.join("secret.txt"), "hush").unwrap();
        std::fs::write(
            base.join(".p2pgitignore"),
            "# comentário\nsecret.txt\nbuild/\n",
        )
        .unwrap();
        std::fs::write(base.join("build/out.rs"), "x").unwrap();

        let files = collect_files(&base).unwrap();
        assert!(files.contains_key("src/main.rs"));
        assert!(files.contains_key("src/nested/util.rs"));
        assert!(files.contains_key(".p2pgitignore"));
        assert!(!files.contains_key("target/junk.rs"));
        assert!(!files.contains_key(".p2pgit/identity.json"));
        assert!(!files.contains_key("secret.txt"));
        assert!(!files.contains_key("build/out.rs"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn collect_files_skips_binary_manifest_entries() {
        let base = std::env::temp_dir().join(format!("p2pgit-test-bin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("assets")).unwrap();
        std::fs::write(base.join("main.rs"), "fn main() {}").unwrap();
        // Binário já registrado no '.binary' (ex.: textura PNG).
        std::fs::write(base.join("assets/textura.png"), [0x89, b'P', b'N', b'G']).unwrap();
        std::fs::write(
            base.join(".binary"),
            serde_json::to_string_pretty(&vec![BinaryManifestEntry {
                file_path: "assets/textura.png".into(),
                md5_hash: "d41d8cd98f00b204e9800998ecf8427e".into(),
                sha256_hash: None,
                torrent_infohash: None,
                description: "textura".into(),
            }])
            .unwrap(),
        )
        .unwrap();

        let files = collect_files(&base).unwrap();
        assert!(files.contains_key("main.rs"));
        assert!(!files.contains_key("assets/textura.png"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn binary_entry_serde_tolerates_legacy_json() {
        // JSON legado (sem `sha256_hash`) deve deserializar com default null.
        let legacy: BinaryManifestEntry = serde_json::from_str(
            r#"{
                "file_path": "assets/t.png",
                "md5_hash": "d41d8cd98f00b204e9800998ecf8427e",
                "torrent_infohash": "8a9b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b",
                "description": "textura"
            }"#,
        )
        .unwrap();
        assert_eq!(legacy.sha256_hash, None);
        assert_eq!(legacy.file_path, "assets/t.png");
        assert_eq!(legacy.md5_hash, "d41d8cd98f00b204e9800998ecf8427e");
    }

    #[test]
    fn magnet_link_is_well_formed() {
        let magnet = magnet_from_infohash("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        assert_eq!(
            magnet,
            "magnet:?xt=urn:btih:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );

        // Infohash curto/não-hex é rejeitado (não vira link quebrado).
        assert!(magnet_from_infohash("bbbb").is_err());
        assert!(magnet_from_infohash("not-hex").is_err());
        assert!(magnet_from_infohash(&format!("{}b", "a".repeat(40))).is_err());
        // Sem `dn=`: nada do nome de arquivo entra no link.
        assert!(!magnet.contains("dn="));
    }

    #[test]
    fn md5_and_sha256_helpers_roundtrip() {
        let content = b"hello p2pgit";
        let md5 = compute_md5_hex(content);
        assert_eq!(md5, "55db65c74c79ab20f1aaf6c6d9d9b8e1");
        assert!(verify_md5(content, &md5).is_ok());
        assert!(verify_md5(content, "00000000000000000000000000000000").is_err());

        let sha = compute_sha256_hex(content);
        assert_eq!(sha.len(), 64);
        let mut binary = BinaryManifestEntry {
            file_path: "binaries/file.dat".into(),
            md5_hash: md5,
            sha256_hash: Some(sha),
            torrent_infohash: None,
            description: String::new(),
        };
        assert!(verify_binary(&content[..], &binary).is_ok());
        binary.sha256_hash = Some("00".repeat(32));
        assert!(verify_binary(&content[..], &binary).is_err());
    }
}
