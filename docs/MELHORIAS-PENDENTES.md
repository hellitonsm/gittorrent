# Melhorias pendentes

Documento de backlog. Os itens marcados como **implementado** receberam mudanças
concretas; **parcial/pendente** continua sem conclusão ou testes suficientes.

## Estado atual

- `pr_id` é SHA-256 completo, 64 hex minúsculo. Endereços `.p2pgit` são
  canonicalizados; sufixo case-insensitive; chaves DHT usam forma minúscula.
- `.binary`, `.p2pdeps`, objetos assinados, `HEAD`, `origin.json` são restaurados
  quando disponíveis. `apply_files_transactionally` usa `worktree::StagedFile`,
  `cap-std`, no-follow, staging, atomic rename e rollback best-effort;
  `apply_manifest_transactionally` e `save_commit` têm rollback. **Não há
  transação atômica global entre arquivos, manifests, objetos e `HEAD`.**
- `worktree::validate_relative_path` delega `safe_path::validate_relative_path`;
  `safe_output_join`, no-follow, `subdirectory` endurecida, `worktree::write_file`.
- `read_private_json` no-follow, limite 8 MiB, mesmo handle no Unix; `read_manifest`
  distingue ausente (lista vazia) de presente-porém-vazio/corrompido (erro);
  e `read_bundle` no-follow e limitados; `read_head` valida hash; `read_signer`
  valida identidade; `Commands::Status` valida segredo; `generate_recovery_key`
  no-clobber; `persist_server_update`, `lock_recovery`, `atomic_write` endurecidos;
  `RepoIdentity::from_seed` zera `seed`. `read_private_json` no Unix rejeita hardlinks (`nlink == 1`).
  `worktree::read_existing_file` no Unix rejeita hardlinks no handle aberto;
  `write_noclobber` cria novo arquivo com permissão restrita `0600` antes de gravar segredo.
  **`RepoIdentity` ainda deriva `Serialize`
  e contém `private_key_hex`; não há separação `RepoSigningKey`/`RepoIdentity`.**
- `BinaryManifestEntry` valida hashes, caminho, descrição e duplicatas;
  `LinkedRepository` valida campos, pin lowercase 64 hex e duplicatas;
  `check-binary --expected-sha256`; `fetch-binaries` retorna erro `failed` e
  `--strict` para `skipped`.
- GUI Go `commitRecord.MergeParents`, `commitGraph`, `show`, `log`, `verify --chain`,
  `merge_parents`, `origin_verified`, `repoStatus.OriginVerified`;
  `recoveryPayload` `[]byte` + `json.Encoder` + `secretBytes`, `wordGrid` `[]byte`,
  `clear`. **Fyne/`string`/`json` internos não são totalmente limpáveis.**
- `main.rs` `merge_auxiliary`, `is_ancestor`, `is_hex64`, `#[allow(dead_code)]`
  removidos; `NonZeroU32`, `RepositoryKey::derive`, `desktop`, `load_commit`,
  `home_dir`, `lock_recovery`, `persist_server_update`, `MountOptions`/`MountContext`.
  `#[allow(clippy::too_many_arguments)]` removido. **`main.rs`, `naming.rs`,
  `p2p.rs` não foram split; há `unwrap`/`expect`.**
- Clippy `--fix`; `cargo fmt`; `go fmt`. **0 warnings; `-D warnings` passa.**
- `Cargo.toml` `rust-version="1.85"`; `git_torrent` + `p2pgit` `[[bin]]`;
  CI stable+MSRV, `--all-features`, `--all-targets`, `network`, Go, gofmt,
  `go test`, `go vet`, Clippy, `cargo audit`. **`-D warnings` aplicado.**
- Docs `PROTOCOLO`, `AUDITORIA-PROVENIENCIA`, `GUIA-IMPLEMENTACAO`, `README`
  atualizados parcialmente.

## Validação local

- `cargo test --all-features --all-targets`: **121 testes passaram** (testes de rede reais ficaram limitados por restrições de sandbox; dependem de CI).
- `cargo check --all-targets --all-features`: OK.
- `cargo clippy --all-targets --all-features`: 0 erros, 0 warnings.
- `cargo fmt --all --check`: OK.
- `gofmt`, `go test ./...`, `go vet ./...` em `gui-go`: OK; **4 testes Go**.
- `cargo audit`: não executado localmente; `cargo-audit` ausente.
- `cargo test` sem features, `cargo test --features network`, MSRV 1.85 e audit
  dependem de CI/ferramentas instaladas.

---

## P0

### 1. `pr_id`, publicação DHT e retry

**Implementado:** `is_pr_id`, `append_pr_index`, `parse_pr_index`, `PullRequest`,
`pr_record_key`, `pr_index_key`, `pr_topic`, `publish_pr`, `list_prs`, `target`,
canonical `.p2pgit`, `MAX_PR_INDEX_ENTRIES`, retry, `put_record`, `append_pr_index`,
`pr.is_valid`, `append`, `parse`, `list`, `append_pr_index`, `pr.is_valid`.
**Pendente:** sem rollback distribuído. `put_record` antes de `append_pr_index`;
sem `remove_record`; sem compare-and-swap DHT. Falha pode deixar registro não
listado até retry. Teste real `publish_pr + list_prs`, conflito e retry pendente.
**Parcial.**

### 2. `.binary`, `.p2pdeps`, `HEAD`

**Implementado:** `.binary`, `.p2pdeps`, `HEAD`, `read_head`,
`provenance::local_head`, `apply_manifest_transactionally`, `worktree::stage_file`,
rollback, `Commands::Checkout`, `provenance::load_graph`, `client_download_guard`,
`worktree::validate_commit_paths`, `HEAD` por último. `read_head` rejeita inválido.
**Pendente:** não transação global; `apply_files`, `apply_manifest`, `write_head`,
objetos não são atômicos juntos; rollback best-effort; proteção completa contra
untracked/local changes pendente. **Parcial.**

### 3. Clone local `.json`

**Implementado:** `provenance::read_bundle`, `provenance::read_json`, `validate_graph`,
limite `MAX_PROOF_BYTES`, commit ou `CommitBundle`, `write_commit_record`, `save_commit`,
`.p2pgit`, `.p2pgit` preparation, `.binary`, `.p2pdeps`, `origin.json`, `HEAD`,
`prepare_state_directory`, `mount_cloned_dependencies`, `write_clone`, `write_commit_files`.
**Pendente:** teste CLI `clone -> status/log/checkout/commit` não adicionado;
dependências requerem `network`/DHT; `origin.json` só quando há origem. **Parcial.**

### 4. Caminhos, symlink, hardlink, TOCTOU

**Implementado:** `safe_path`, `worktree`, `safe_output_join`, `subdirectory`,
no-follow `OpenOptionsFollowExt`, `read_existing_file`, `read_private_json`,
`read_manifest`, `read_bundle`, `atomic_write`, `worktree::StagedFile`, `cap-std`,
rename atômico, `sync_all`, `canonical_address`, `provenance::address_key`.
**Pendente:** sem eliminação completa de TOCTOU; `atomic_write` não cap-std;
Windows ACL por caminho; `ensure_no_symlink` check+act. `worktree::read_existing_file`
no Unix rejeita hardlinks no handle aberto. **Parcial.**

### 5. `fsutil`, manifests, segredos

**Implementado:** `read_private_json`, `read_manifest`, `read_bundle`, `read_head`,
`read_signer`, `naming::validate_secret_identity`, `Commands::Status`, `Stored::Legacy`,
`Stored::Managed`, `read_recovery_identity`, `read_server_identity`, `MAX_*`,
`restrict_owner_readwrite_open_file`, `atomic_write`, `write_noclobber`,
`generate_recovery_key`, `persist_server_update`, `lock_recovery`, `worktree`,
`Zeroizing`, `from_seed` zera `seed`, nunca loga `private_key_hex`.
**Pendente:** `read_json_secure`, `read_secret_secure`, `write_secret_secure`,
`atomic_write_secure` não existem; **`RepoIdentity: Serialize` + `private_key_hex`**;
não `RepoSigningKey` type-level; não `Secret`; `private_key_hex` não `Zeroizing`;
Windows `restrict_file` por caminho; `restrict_owner_readwrite` por caminho;
não todos `read_*` usam no-follow + limite; hardlinks são rejeitados em
`read_private_json` e `worktree::read_existing_file` no Unix. `write_noclobber`
cria novos segredos restritos antes da escrita. **Parcial.**

---

## P1

### 6. `BinaryManifestEntry`

**Implementado:** `md5_hash=32hex`, `sha256_hash=64hex`, `torrent_infohash=40hex`,
`file_path`, `description`, duplicatas, `Commit::create_signed`, `validate_graph`,
`network::validate_commit_content`, `add-binary`, `fetch-binaries`, `verify_binary`,
`check-binary`, `magnet_from_infohash`, `network::validate_existing_binaries`,
`download_via_magnet`, `install_verified_binary`.
**Pendente:** SHA-256 não obrigatório; MD5 permanece; infohash só sintático;
`--select-file=1` não verifica torrent com `aria2c --show-files`; layout
`binaries/<file_path>` não totalmente documentado; `add-binary` não move arquivo.
`check-binary` sem MD5 explícito lê `.binary` estritamente; com MD5 explícito
a verificação é independente: `.binary` e `binaries.lock` não são sequer lidos
e nenhuma associação por caminho é aplicada, apenas os checksums informados
são validados. Sem MD5
explícito, a associação usa caminhos canonicalizados: lock do `fetch-binaries`
(`output_path`, `md5`/`sha256`), `binaries/<file_path>`, raiz do repositório e
sufixo relativo. Um registro de lock é descartado como obsoleto se seus hashes
não descrevem mais o arquivo; o MD5 do próprio arquivo desempata entradas
sobrepostas. Nunca associa arquivos absolutos fora do repositório sem lock. Case sensitivity
segue o filesystem real via `canonicalize`, inclusive no fallback de diretório
personalizado e com componentes numéricos consecutivos (percorre os componentes
até o primeiro com letra ASCII, sem subir além dele nem usar symlinks com case
diferente). Candidatos de layout forte e de sufixo personalizado são avaliados
juntos: sobreposições sem lock geram erro. `--expected-sha256` acumula com
`sha256_hash` sem sobrescrever; quando nenhum SHA-256 é esperado, o digest não
é calculado. **Parcial.**

### 7. `fetch-binaries`

**Implementado:** `.p2pgit/binaries.lock`, `status=failed`, `Err`, `failed`,
`skipped`, `--strict`, `aria2c`, hash divergente, `worktree`, `preflight`.
O lock é lido com limite de 8 MiB, sem converter falha de leitura em lock
vazio. O writer respeita o mesmo limite: se repetir `output_path` estouraria,
grava `output_dir` uma vez e um array `results` sem `output_path` (formato
compacto reconstruído na leitura; formato antigo continua aceito).
**Pendente:** testes CLI para `aria2c` ausente, falha, hash, `skipped`, lock JSON.
**Parcial.**

### 8. `.p2pdeps`, endereços

**Implementado:** `LinkedRepository`, `name`, `target_address_or_alias`,
`pinned_commit_hash`, `mount_path`, duplicatas, `provenance::valid_hash`,
`AddDep --pin`, `RepoIdentity::canonical_address`, `.P2PGIT`, Base32 uppercase,
`p2p::looks_like_address`, `resolve_address`, `canonical_target_or_original`,
`fetch_pinned_commit`, `mount_dependencies`, `network::dep_identity_key`, `visited`.
**Pendente:** alias sem DHT; `canonical_target_or_original`; ciclo completo não provado.
**Parcial.**

### 9. Transação

**Implementado:** `StagedFile`, `stage_file`, staged `apply_files`, `apply_manifest`,
`apply_files_transactionally`, `apply_manifest_transactionally`, `write_head`,
`save_commit`, `restore_optional_file`, `remove_file`, `write_file`, `atomic_write`,
`sync_all`, `preflight`, rollback. **Pendente:** não transação global; sem staging
root completo; sem backups crash-safe; rollback best-effort; diretórios vazios;
`HEAD`/objetos/manifests não atômicos juntos. **Parcial.**

### 10. `checkout`, `HEAD`, untracked

**Implementado:** `provenance::local_head`, `read_head`, `provenance::load_graph`,
`client_download_guard`, `worktree`, `apply_files`, `apply_manifest`, `read_manifest`,
`write_head`, `read_existing_file`, `read_head`, `write_head`.
**Pendente:** não rejeita untracked/local changes completo; rollback incompleto;
`write_head` não combinado. **Parcial.**

### 11. GUI Go histórico

**Implementado:** `commitRecord.MergeParents`, `merge_parents`, `commitGraph`,
`show`, `log`, `backend verify --chain`, `backend.load`, `provenance::load_graph`
via backend `verify`, `os.Lstat`, lowercase 64, merge rendering.
**Implementado:** `repoStatus.OriginVerified`, `readCommitFile`, Unix `O_NOFOLLOW`.
**Pendente:** Go não chama `provenance` diretamente; TOCTOU entre `verify` e
leitura; Windows sem equivalente portável a `O_NOFOLLOW`; testes merge/corrupt/
symlink/incomplete pendentes. **Parcial.**

### 12. Segredos GUI Go

**Implementado:** `recoveryPayload` `[]byte`, `json.Encoder`, `secretBytes`,
`appendJSONString`, `MarshalJSON`, `SetEscapeHTML(false)`, sem `string(words)`/
`string(password)`, `bytes.Fields`, `clear`, `discardWords`, `clearSecret`,
`d.secret`, `payload`, `secret`, `recoveryInput`, `wordLabels`, `snapshot`.
**Pendente:** Go `string`, Fyne `SetText`, `fmt.Sprintf`, `json.Unmarshal` usam
strings; `json.Encoder` não limpa; `wordGrid` converte word para string para
label; `password` não limpo internamente; outputs/logs. **Parcial.**

---

## P2

### 13. `main.rs`, dead code, `unwrap`

**Implementado:** `merge_auxiliary`, `is_ancestor`, `is_hex64` removidos;
`apply_manifest` usado; `apply_files`; `merge_trees`; `merge_manifest`;
`provenance::contains_ancestor`; `ROUNDS_NONZERO`; `RepositoryKey::derive`
`copy_from_slice`; `desktop`; `load_commit`; `find_commit_file`; `home_dir`;
`lock_recovery`; `persist_server_update`; `MountOptions`; `MountContext`;
`#[allow(dead_code)]`; `#[allow(clippy::too_many_arguments)]` apenas na API
pública do registry (o restante foi removido).
**Pendente:** split `cli/checkout/clone/pr/merge/binary/mount/server/registry`;
`main.rs`, `naming.rs`, `p2p.rs`; `unwrap`/`expect`. **Parcial.**

### 14. Clippy

**Implementado:** `cargo clippy --fix`, `cargo fmt`, `go fmt`, `go vet`;
`MountOptions`; remoção de `#[allow]` desnecessários; 0 warnings.
`-D warnings` passa localmente. **Concluído.**

### 15. CI, MSRV, segurança, docs

**Implementado:** `rust-version=1.85`; `git_torrent` + `p2pgit`; `cargo test
--all-targets`, `--all-features`, `network`; Clippy; Go; gofmt; `go test`;
`go vet`; `cargo audit`; `cargo fmt`; `cargo check`; MSRV CI; docs.
**Pendente:** audit local; MSRV 1.85 local não verificado;
docs incompletos. **Parcial.**

### 16. Testes

**Implementado/atualizado:** `pr_id` full vs 16; `md5`/SHA-256; `worktree`;
`safe_path`; `fsutil`; `read_private_json`; `save_commit`; `apply_files`;
`BinaryManifestEntry`; `LinkedRepository`; Go `recoveryPayload`; `wordGrid`;
`commitGraph`. **Pendente:** testes específicos para `publish_pr+list_prs`,
rollback parcial, hardlink/TOCTOU, `.binary` SHA-256, `.p2pdeps`, `fetch-binaries`
failed, TOCTOU privado, legacy inconsistente, Go merge/corrupt/symlink,
recovery no-clobber, `read_manifest` limite, `apply_files` rollback. **Parcial.**

---

## Conclusão

Implementação substancial, mas **não conclui todos os itens**. Pendentes:
transação atômica global, atomicidade DHT, eliminação total TOCTOU/symlink/
hardlink, segredos type-level, `RepoIdentity: Serialize`, split módulos,
MSRV verificado, `cargo audit`, testes focados. **Sem `push`.**
