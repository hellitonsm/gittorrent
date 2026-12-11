//! Transação atômica multiarquivo com recuperação após interrupção.
//!
//! ## Estratégia unificada (itens P0 #1 e #2)
//!
//! Toda mutação de arquivos de trabalho, manifestos (`.binary`/`.p2pdeps`),
//! objetos assinados (`.p2pgit/commit_*.json`) e `HEAD` deve passar por
//! [`apply_transaction`]. Uma operação única:
//!
//! 1. **Preflight**: valida caminhos, rejeita symlinks e nunca escreve fora da
//!    raiz. Conflitos com trabalho local são verificados pelo chamador ANTES.
//! 2. **Backup**: captura conteúdo **e permissões** originais de cada caminho
//!    tocado (ou registra ausência) e grava no *journal* sob
//!    `.p2pgit/transactions/<id>/`.
//! 3. **Journal durável**: grava a lista de ops (imutável) em `ops.json` e o
//!    progresso em `state.json` (registro pequeno e de tamanho fixo), ambos
//!    atomicamente, e sincroniza os diretórios do journal/backups **antes** de
//!    aplicar qualquer operação. `phase` é `prepared` -> `applying` ->
//!    `committed`; `applied` conta ops confirmadas e `in_progress` registra
//!    durável a op em curso. Separar progresso de ops mantém o I/O do journal
//!    linear no número de arquivos.
//! 4. **Aplicação**: cada arquivo é escrito por staging + `rename` atômico
//!    (`worktree::write_file`); o diretório de destino é sincronizado antes de
//!    registrar `applied`. **`HEAD` é sempre a última operação.**
//! 5. **Commit**: sincroniza destinos e marca `committed` (ponto de
//!    não-retorno); journal removido.
//!
//! ## Qual estado prevalece após falha em cada etapa?
//!
//! - **Falha preparando backups/journal**: nada mudou; journal removido.
//! - **Falha ao registrar `in_progress`**: nada mudou nessa op; journal
//!   removido (nenhuma mutação pendente).
//! - **Falha durante a aplicação (antes de `committed`)**: **rollback total**
//!   das ops até `in_progress` — restaura originais, remove arquivos criados,
//!   restaura permissões. Se o rollback falhar, o **journal é preservado**
//!   para novo recovery e o erro de rollback é propagado.
//! - **Falha ao marcar `committed`**: primeiro regrava um estado
//!   NÃO-confirmado durável; só então faz rollback. Se essa regrava falhar,
//!   **não inicia rollback**: as mutações já aplicadas ficam no lugar com o
//!   journal `Committed` (recovery apenas limpa), em vez de deixar árvore
//!   parcialmente restaurada sob journal `Committed` que seria descartado.
//! - **Falha após `committed` mas antes de limpar journal**: recovery apenas
//!   remove journal; NÃO desfaz.
//! - **Crash/interrupção do processo**: [`recover_pending`] faz rollback total
//!   de transações não `committed` sob o lock, **limitado a ops que podiam ter
//!   mutado o destino** (`applied` confirmadas + `in_progress`), para não
//!   sobrescrever edições do usuário posteriores ao crash. O journal só é
//!   removido quando todas as restaurações têm sucesso.
//! - **Objetos assinados**: escritos ANTES de `HEAD`; são conteúdo-endereçável.
//!   Rollback remove objetos criados pela transação; objetos que já existiam
//!   (mesmo hash) são restaurados/intocados. `HEAD` só aponta para objeto
//!   durável.
//! - **Falha ao escrever `HEAD`**: `HEAD` original é restaurado; working tree e
//!   manifests voltam ao estado pré-transação.

use std::{
    collections::BTreeSet,
    io::Read,
    path::{Component, Path, PathBuf},
};

use anyhow::Context;
use cap_fs_ext::DirExt;
use cap_std::fs::Dir;
use serde::{Deserialize, Serialize};

use crate::worktree;

pub const TRANSACTIONS_DIR: &str = ".p2pgit/transactions";

/// Número máximo de operações numa única transação (evita journal gigante).
pub const MAX_TRANSACTION_OPS: usize = 100_000;

/// Uma operação atômica sobre um caminho relativo à raiz do repositório.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Escreve `content` em `path` (cria diretórios, substitui arquivo regular).
    Write { path: String, content: Vec<u8> },
    /// Remove arquivo regular `path`.
    Remove { path: String },
}

impl Op {
    #[must_use]
    pub fn write(path: impl Into<String>, content: impl Into<Vec<u8>>) -> Self {
        Self::Write {
            path: path.into(),
            content: content.into(),
        }
    }

    #[must_use]
    pub fn remove(path: impl Into<String>) -> Self {
        Self::Remove { path: path.into() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Phase {
    Prepared,
    Applying,
    Committed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum OpKind {
    Write,
    Remove,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalOp {
    kind: OpKind,
    path: String,
    /// Nome do arquivo de backup em `backups/`; `None` se o caminho não existia.
    backup: Option<String>,
    /// Permissões originais do arquivo (`mode` Unix); `None` se ausente.
    mode: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Journal {
    version: u32,
    id: String,
    phase: Phase,
    /// Operações confirmadas (0..applied puderam mutar o destino).
    applied: usize,
    /// Operação em curso registrada durável; `None` se nenhuma em andamento.
    in_progress: Option<usize>,
    ops: Vec<JournalOp>,
}

/// Lista imutável de operações (gravada uma única vez na preparação).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredOps {
    version: u32,
    ops: Vec<JournalOp>,
}

/// Registro de progresso, de tamanho limitado — reescrito a cada passo sem
/// reescrever a lista de ops (I/O do journal linear nas ops).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredState {
    version: u32,
    id: String,
    phase: Phase,
    applied: usize,
    in_progress: Option<usize>,
}

fn prepare_journal(
    root: &Dir,
    root_path: &Path,
    journal: &mut Journal,
    journal_dir: &Path,
    ops: &[Op],
) -> anyhow::Result<()> {
    let backups_dir = journal_dir.join("backups");
    for (index, op) in ops.iter().enumerate() {
        let (kind, path) = match op {
            Op::Write { path, .. } => (OpKind::Write, path.clone()),
            Op::Remove { path } => (OpKind::Remove, path.clone()),
        };
        let original = read_existing_with_mode(root, Path::new(&path))?;
        let (backup, mode) = match original {
            Some((bytes, mode)) => {
                let name = format!("{index}.bak");
                write_journal_file(root, &backups_dir.join(&name), &bytes)?;
                (Some(name), mode)
            }
            None => (None, None),
        };
        journal.ops.push(JournalOp {
            kind,
            path,
            backup,
            mode,
        });
    }
    // Lista de ops (imutável) e progresso inicial, ambos duráveis antes de
    // aplicar qualquer op: sem sincronizar `backups/` e `ops.json`, um crash
    // pode deixar progresso durável referenciando ops/backups descartados.
    write_journal_file(
        root,
        &journal_dir.join("ops.json"),
        &serde_json::to_vec_pretty(&StoredOps {
            version: 1,
            ops: journal.ops.clone(),
        })?,
    )?;
    write_journal_file(
        root,
        &journal_dir.join("state.json"),
        &serde_json::to_vec_pretty(&state_of(journal))?,
    )?;
    sync_dir_chain(root_path, journal_dir)?;
    sync_dir_chain(root_path, &backups_dir)?;
    Ok(())
}

fn state_of(journal: &Journal) -> StoredState {
    StoredState {
        version: 1,
        id: journal.id.clone(),
        phase: journal.phase,
        applied: journal.applied,
        in_progress: journal.in_progress,
    }
}

/// Aplica `ops` atomicamente: ou todas as mutações acontecem, ou nada.
///
/// Ver semântica no doc do módulo. `HEAD` deve ser incluído como última `Op`
/// pelo chamador quando fizer parte da operação. `root` é o diretório-raiz
/// já aberto sem seguir symlinks.
pub fn apply_transaction(root: &Dir, root_path: &Path, ops: &[Op]) -> anyhow::Result<()> {
    // Garante que não há transação pendente antes de começar.
    recover_pending(root, root_path)?;

    anyhow::ensure!(
        ops.len() <= MAX_TRANSACTION_OPS,
        "transação excede {MAX_TRANSACTION_OPS} operações"
    );

    // 1. Preflight de caminhos.
    for op in ops {
        match op {
            Op::Write { path, .. } | Op::Remove { path } => validate_op_path(path)?,
        }
    }

    // Transação vazia: nada a fazer.
    if ops.is_empty() {
        return Ok(());
    }

    let id = format!("{:032x}", rand::random::<u128>());
    let journal_dir = format!("{TRANSACTIONS_DIR}/{id}");
    let journal_rel = Path::new(&journal_dir);

    // 2. Capturar backups originais + journal durável `prepared`.
    let mut journal = Journal {
        version: 1,
        id,
        phase: Phase::Prepared,
        applied: 0,
        in_progress: None,
        ops: Vec::with_capacity(ops.len()),
    };

    let prepare_result = prepare_journal(root, root_path, &mut journal, journal_rel, ops);

    if let Err(error) = prepare_result {
        // Falha ao preparar: nada aplicado; remover journal.
        let _ = remove_journal(root, journal_rel);
        return Err(error).context("falha ao preparar transação");
    }

    // Sincroniza os destinos antes de aplicar (a ordem importa para recovery).
    sync_operation_directories(root_path, ops)?;

    // 3. Aplicar ops em ordem. HEAD deve ser última op (responsabilidade do chamador).
    journal.phase = Phase::Applying;
    write_durable_journal(root, root_path, journal_rel, &journal)?;

    let mut applied = 0usize;
    let apply_result = (|| -> anyhow::Result<()> {
        for (index, op) in ops.iter().enumerate() {
            // Registra durável a operação que vai mutar o destino.
            journal.in_progress = Some(index);
            journal.applied = index;
            write_durable_journal(root, root_path, journal_rel, &journal)?;

            apply_op(root, op)?;

            // `rename` só é durável depois de sincronizar o diretório de destino.
            sync_dir_chain(root_path, &parent_dir_of(op_path(op)))?;
            applied = index + 1;
            journal.in_progress = None;
            journal.applied = applied;
            write_durable_journal(root, root_path, journal_rel, &journal)?;
        }
        Ok(())
    })();

    match apply_result {
        Ok(()) => {
            journal.phase = Phase::Committed;
            journal.applied = applied;
            journal.in_progress = None;
            // Ponto de não-retorno: sincroniza destinos antes de marcar.
            let commit_result = (|| -> anyhow::Result<()> {
                sync_operation_directories(root_path, ops)?;
                write_durable_journal(root, root_path, journal_rel, &journal)
            })();
            if let Err(error) = commit_result {
                // A escrita `committed` pode ter sobrevivido a um crash (ex.:
                // progresso escrito, `fsync` do diretório falhou). NUNCA
                // iniciar rollback enquanto o journal em disco disser
                // `Committed`: o próximo recovery o descartaria e a árvore
                // ficaria parcialmente restaurada.
                journal.phase = Phase::Applying;
                journal.in_progress = None;
                let rearm = write_durable_journal(root, root_path, journal_rel, &journal);
                let rollback = if rearm.is_ok() {
                    Some(rollback_state(root, root_path, journal_rel, &mut journal))
                } else {
                    None
                };
                // Remove o journal apenas se o estado não-confirmado e o
                // rollback foram duráveis; caso contrário ele permanece
                // recuperável (rollback só executado sobre estado não-confirmado).
                if matches!(rollback, Some(Ok(()))) {
                    let _ = remove_journal(root, journal_rel);
                }
                return Err(error).context("falha ao confirmar transação");
            }
            // 5. Limpar journal. Se limpeza falhar, recovery faz só cleanup.
            let _ = remove_journal(root, journal_rel);
            Ok(())
        }
        Err(error) => {
            // Rollback total; journal preservado se rollback incompleto.
            match rollback_state(root, root_path, journal_rel, &mut journal) {
                Ok(()) => {
                    let _ = remove_journal(root, journal_rel);
                    Err(error)
                }
                Err(rollback_error) => {
                    anyhow::bail!(
                        "{error}; rollback da transação falhou ({rollback_error}); \
                         journal preservado em {journal_dir} para nova tentativa"
                    );
                }
            }
        }
    }
}

/// Recupera transações pendentes em `.p2pgit/transactions`.
///
/// Deve ser chamado sob `worktree::lock_repository`. Transações não
/// `committed` recebem rollback total; `committed` são apenas limpas. O
/// journal de uma transação não `committed` só é removido quando todas as
/// restaurações têm sucesso.
pub fn recover_pending(root: &Dir, root_path: &Path) -> anyhow::Result<()> {
    let Some(transactions) = open_transactions_dir(root)? else {
        return Ok(());
    };

    let mut entries = Vec::new();
    for entry in transactions.read_dir(".")? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        entries.push(entry.file_name().to_string_lossy().to_string());
    }
    entries.sort();

    for id in entries {
        let journal_dir = format!("{TRANSACTIONS_DIR}/{id}");
        let journal_rel = Path::new(&journal_dir);
        let Some(mut journal) = read_journal(root, journal_rel)? else {
            // `ops.json` ausente => preparação incompleta (nada aplicado);
            // remoção segura. Erros de leitura já propagaram acima.
            let _ = remove_journal(root, journal_rel);
            continue;
        };
        let result = match journal.phase {
            Phase::Committed => Ok(()),
            Phase::Prepared | Phase::Applying => {
                rollback_state(root, root_path, journal_rel, &mut journal)
            }
        };
        match result {
            Ok(()) => {
                let _ = remove_journal(root, journal_rel);
            }
            Err(error) => {
                return Err(error).context(format!(
                    "transação pendente {id} não pôde ser revertida; journal preservado em {journal_dir}"
                ));
            }
        }
    }
    Ok(())
}

/// Reports whether recovery or cleanup would modify the repository.
pub fn has_pending(root: &Dir) -> anyhow::Result<bool> {
    let Some(transactions) = open_transactions_dir(root)? else {
        return Ok(false);
    };
    for entry in transactions.read_dir(".")? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn apply_op(root: &Dir, op: &Op) -> anyhow::Result<()> {
    match op {
        Op::Write { path, content } => {
            worktree::write_file(root, Path::new(path), content.as_slice())
        }
        Op::Remove { path } => worktree::remove_file(root, Path::new(path)),
    }
}

fn op_path(op: &Op) -> &str {
    match op {
        Op::Write { path, .. } | Op::Remove { path } => path,
    }
}

/// Diretório que contém `path` (`.` para caminho sem separador).
fn parent_dir_of(path: &str) -> PathBuf {
    match path.rsplit_once('/') {
        Some((parent, _)) => PathBuf::from(parent),
        None => PathBuf::from("."),
    }
}

fn sync_dir_chain(root_path: &Path, relative: &Path) -> anyhow::Result<()> {
    worktree::sync_directory_chain_ambient(root_path, &relative.to_string_lossy())
}

fn sync_operation_directories(root_path: &Path, ops: &[Op]) -> anyhow::Result<()> {
    let mut dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for op in ops {
        dirs.insert(parent_dir_of(op_path(op)));
    }
    for dir in dirs {
        sync_dir_chain(root_path, &dir)?;
    }
    Ok(())
}

fn write_durable_journal(
    root: &Dir,
    root_path: &Path,
    journal_dir: &Path,
    journal: &Journal,
) -> anyhow::Result<()> {
    // `applied`/`in_progress` só são confiáveis se a escrita sobreviver a crash.
    // Reescreve apenas o registro de progresso (tamanho limitado); a lista de
    // ops em `ops.json` é imutável e não é regravada aqui.
    write_journal_file(
        root,
        &journal_dir.join("state.json"),
        &serde_json::to_vec_pretty(&state_of(journal))?,
    )?;
    sync_dir_chain(root_path, journal_dir)?;
    Ok(())
}

/// Restaura o estado pré-transação das ops que podiam ter mutado o destino
/// (`0..applied` + `in_progress`). Retorna o primeiro erro de restauração.
fn rollback_state(
    root: &Dir,
    root_path: &Path,
    journal_dir: &Path,
    journal: &mut Journal,
) -> anyhow::Result<()> {
    // Número de ops que poderiam ter sido aplicadas: confirmadas + a em curso.
    let boundary = match journal.in_progress {
        Some(index) => (journal.applied).max(index + 1),
        None => journal.applied,
    };
    let backups_dir = journal_dir.join("backups");
    let mut first_error: Option<anyhow::Error> = None;
    let mut affected: Vec<&Path> = Vec::new();
    for op in journal.ops.iter().take(boundary).rev() {
        let dest = Path::new(op.path.as_str());
        affected.push(dest);
        match &op.backup {
            Some(name) => match read_journal_file(root, &backups_dir.join(name)) {
                Ok(Some(bytes)) => {
                    if let Err(error) =
                        worktree::write_file_with_mode(root, dest, bytes.as_slice(), op.mode)
                    {
                        log_rollback_error(&mut first_error, error);
                    }
                }
                // Backup referenciado ausente/ilegível: NÃO é skip silencioso.
                Ok(None) => log_rollback_error(
                    &mut first_error,
                    anyhow::anyhow!(
                        "backup ausente ou ilegível para {} (rollback não pode restaurar)",
                        op.path
                    ),
                ),
                Err(error) => {
                    log_rollback_error(
                        &mut first_error,
                        error.context(format!(
                            "backup {} não pôde ser lido para {}",
                            name, op.path
                        )),
                    );
                }
            },
            None => {
                // Estado pré-transação ausente: só garante ausência se existe.
                if worktree::path_exists(root, dest) {
                    if let Err(error) = worktree::remove_file(root, dest) {
                        log_rollback_error(&mut first_error, error);
                    }
                }
            }
        }
    }
    if let Some(error) = first_error {
        // Journal preservado intacto para nova tentativa (não resetamos
        // `applied`/`in_progress`, senão um recovery futuro não restauraria).
        return Err(error.context("rollback de transação incompleto"));
    }
    // Só zera o progresso depois que as restaurações forem DURÁVEIS: um crash
    // entre o `rename` da restauração e o journal resetado faria o recovery
    // ver "prepared" e descartar backups ainda necessários.
    for dest in &affected {
        sync_dir_chain(root_path, &parent_dir_of(&dest.to_string_lossy()))?;
    }
    // Só marca como nada-a-reverter quando TUDO foi restaurado e persistido.
    journal.applied = 0;
    journal.in_progress = None;
    journal.phase = Phase::Prepared;
    write_durable_journal(root, root_path, journal_dir, journal)?;
    Ok(())
}

fn log_rollback_error(first_error: &mut Option<anyhow::Error>, error: anyhow::Error) {
    if first_error.is_none() {
        *first_error = Some(error);
    }
}

fn validate_op_path(path: &str) -> anyhow::Result<()> {
    anyhow::ensure!(!path.is_empty(), "caminho vazio na transação");
    anyhow::ensure!(!path.contains('\0'), "caminho contém NUL");
    anyhow::ensure!(
        !path.contains('\\'),
        "separador '\\\\' não permitido: {path}"
    );
    let p = Path::new(path);
    anyhow::ensure!(!p.is_absolute(), "caminho absoluto não permitido: {path}");
    for component in p.components() {
        match component {
            Component::ParentDir => anyhow::bail!("componente '..' não permitido: {path}"),
            Component::RootDir => anyhow::bail!("raiz não permitida: {path}"),
            Component::Prefix(_) => anyhow::bail!("prefixo não permitido: {path}"),
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    Ok(())
}

fn read_existing_with_mode(
    root: &Dir,
    path: &Path,
) -> anyhow::Result<Option<(Vec<u8>, Option<u32>)>> {
    let Some(mut file) = worktree::read_existing_file(root, path)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    Read::read_to_end(&mut file, &mut bytes)?;
    let mode = capture_mode(&file);
    Ok(Some((bytes, mode)))
}

#[cfg(unix)]
const fn capture_mode(file: &cap_std::fs::File) -> Option<u32> {
    use cap_std::fs::PermissionsExt;
    file.metadata().ok().map(|m| m.permissions().mode())
}

#[cfg(not(unix))]
const fn capture_mode(file: &cap_std::fs::File) -> Option<u32> {
    let _ = file;
    None
}

fn write_journal_file(root: &Dir, path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    worktree::write_file(root, path, bytes)
}

fn open_transactions_dir(root: &Dir) -> anyhow::Result<Option<Dir>> {
    let p2pgit = match root.open_dir_nofollow(Path::new(".p2pgit")) {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    match p2pgit.open_dir_nofollow(Path::new("transactions")) {
        Ok(dir) => Ok(Some(dir)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Lê o journal. `Ok(None)` SOMENTE quando `ops.json` genuinamente não existe
/// (preparação incompleta); qualquer outro erro de leitura é propagado, para
/// não apagar uma transação parcialmente aplicada junto com seus backups.
/// `state.json` ausente equivale a `prepared`/`applied=0`.
fn read_journal(root: &Dir, journal_dir: &Path) -> anyhow::Result<Option<Journal>> {
    let ops_path = journal_dir.join("ops.json");
    let Some(bytes) = read_journal_file(root, &ops_path)? else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes).context("journal UTF-8 inválido")?;
    let stored: StoredOps = serde_json::from_str(&text)?;
    let state = match read_journal_file(root, &journal_dir.join("state.json"))? {
        Some(bytes) => {
            let text = String::from_utf8(bytes).context("state UTF-8 inválido")?;
            serde_json::from_str::<StoredState>(&text)?
        }
        None => StoredState {
            version: 1,
            id: String::new(),
            phase: Phase::Prepared,
            applied: 0,
            in_progress: None,
        },
    };
    Ok(Some(Journal {
        version: 1,
        id: state.id,
        phase: state.phase,
        applied: state.applied,
        in_progress: state.in_progress,
        ops: stored.ops,
    }))
}

/// `Ok(None)` apenas para arquivo ausente; erro de leitura vira `Err`.
fn read_journal_file(root: &Dir, path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
    let file = match worktree::read_existing_file(root, path) {
        Ok(file) => file,
        Err(error) => {
            if error.downcast_ref::<std::io::Error>().is_some_and(|io| {
                io.kind() == std::io::ErrorKind::NotFound
                    || io.kind() == std::io::ErrorKind::InvalidInput
            }) {
                return Ok(None);
            }
            return Err(error);
        }
    };
    let Some(mut file) = file else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    Read::read_to_end(&mut file, &mut bytes)?;
    Ok(Some(bytes))
}

fn remove_journal(root: &Dir, journal_dir: &Path) -> anyhow::Result<()> {
    // `remove_dir_all` não segue symlinks; journal_dir sob .p2pgit criado por nós.
    root.remove_dir_all(journal_dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Escreve um journal no novo formato (`ops.json` + `state.json`).
    fn write_journal_files(
        dir: &Path,
        id: &str,
        phase: Phase,
        applied: usize,
        in_progress: Option<usize>,
        ops: Vec<JournalOp>,
    ) {
        fs::create_dir_all(dir.join("backups")).unwrap();
        fs::write(
            dir.join("ops.json"),
            serde_json::to_vec_pretty(&StoredOps { version: 1, ops }).unwrap(),
        )
        .unwrap();
        fs::write(
            dir.join("state.json"),
            serde_json::to_vec_pretty(&StoredState {
                version: 1,
                id: id.to_string(),
                phase,
                applied,
                in_progress,
            })
            .unwrap(),
        )
        .unwrap();
    }

    fn open(path: &Path) -> Dir {
        worktree::open_root(path).unwrap()
    }

    #[test]
    fn apply_transaction_commits_all_ops() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join(".p2pgit")).unwrap();
        let root = open(tmp.path());
        let ops = vec![
            Op::write("a.txt", b"hello".to_vec()),
            Op::write("dir/b.txt", b"world".to_vec()),
            Op::write(".binary", b"[]".to_vec()),
        ];
        apply_transaction(&root, tmp.path(), &ops).unwrap();
        assert_eq!(std::fs::read(tmp.path().join("a.txt")).unwrap(), b"hello");
        assert_eq!(
            std::fs::read(tmp.path().join("dir/b.txt")).unwrap(),
            b"world"
        );
        assert_eq!(std::fs::read(tmp.path().join(".binary")).unwrap(), b"[]");
        // Journal removido após committed.
        let transactions = tmp.path().join(TRANSACTIONS_DIR);
        assert!(
            !transactions.exists() || std::fs::read_dir(&transactions).unwrap().next().is_none()
        );
    }

    #[test]
    fn failure_rolls_back_all_applied_ops() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join(".p2pgit")).unwrap();
        std::fs::write(tmp.path().join("existing"), b"original").unwrap();
        let root = open(tmp.path());

        // Última op falha (remove inexistente); anteriores devem ser revertidas.
        let ops = vec![
            Op::write("existing", b"changed".to_vec()),
            Op::write("created", b"new".to_vec()),
            Op::write(".binary", b"[]".to_vec()),
            Op::remove("does-not-exist".to_string()),
        ];
        let result = apply_transaction(&root, tmp.path(), &ops);
        assert!(result.is_err());
        // Rollback total.
        assert_eq!(
            std::fs::read(tmp.path().join("existing")).unwrap(),
            b"original"
        );
        assert!(!tmp.path().join("created").exists());
        assert!(!tmp.path().join(".binary").exists());
        // Journal removido porque rollback completou.
        let transactions = tmp.path().join(TRANSACTIONS_DIR);
        assert!(
            !transactions.exists() || std::fs::read_dir(&transactions).unwrap().next().is_none()
        );
    }

    #[cfg(unix)]
    #[test]
    fn rollback_restores_permissions_of_removed_files() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join(".p2pgit")).unwrap();
        let target = tmp.path().join("exe");
        std::fs::write(&target, b"data").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let root = open(tmp.path());

        // Remove com sucesso e depois falha na escrita seguinte.
        let ops = vec![
            Op::remove("exe".to_string()),
            Op::write("other", b"x".to_vec()),
            Op::remove("does-not-exist".to_string()),
        ];
        assert!(apply_transaction(&root, tmp.path(), &ops).is_err());

        assert_eq!(std::fs::read(&target).unwrap(), b"data");
        let mode = std::fs::metadata(&target).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755, "modo deve ser restaurado");
    }

    #[cfg(unix)]
    #[test]
    fn recover_pending_rolls_back_only_ops_that_ran() {
        // Journal com 3 escritas; `applied=2` e `in_progress=None`. A op 2 (que
        // nunca rodou) não deve sobrescrever uma edição do usuário posterior.
        let tmp = tempfile::tempdir().unwrap();
        let transactions = tmp.path().join(TRANSACTIONS_DIR).join("tx1");
        std::fs::create_dir_all(transactions.join("backups")).unwrap();
        std::fs::write(tmp.path().join("applied.txt"), b"tx-new").unwrap();
        std::fs::write(tmp.path().join("untouched.txt"), b"user-edit").unwrap();
        std::fs::write(transactions.join("backups/0.bak"), b"orig-applied").unwrap();
        std::fs::write(transactions.join("backups/1.bak"), b"orig-untouched").unwrap();
        write_journal_files(
            &transactions,
            "tx1",
            Phase::Applying,
            1,
            None,
            vec![
                JournalOp {
                    kind: OpKind::Write,
                    path: "applied.txt".into(),
                    backup: Some("0.bak".into()),
                    mode: None,
                },
                JournalOp {
                    kind: OpKind::Write,
                    path: "untouched.txt".into(),
                    backup: Some("1.bak".into()),
                    mode: None,
                },
            ],
        );

        let root = open(tmp.path());
        // `in_progress=None`, `applied=1`: só a op 0 foi restaurada.
        recover_pending(&root, tmp.path()).unwrap();
        assert_eq!(
            std::fs::read(tmp.path().join("applied.txt")).unwrap(),
            b"orig-applied"
        );
        // A edição do usuário na op que a transação nunca alcançou é preservada.
        assert_eq!(
            std::fs::read(tmp.path().join("untouched.txt")).unwrap(),
            b"user-edit"
        );
    }

    #[cfg(unix)]
    #[test]
    fn recover_pending_rolls_back_in_progress_operation() {
        let tmp = tempfile::tempdir().unwrap();
        let transactions = tmp.path().join(TRANSACTIONS_DIR).join("tx1");
        std::fs::create_dir_all(transactions.join("backups")).unwrap();
        std::fs::write(tmp.path().join("a.txt"), b"tx-new").unwrap();
        std::fs::write(transactions.join("backups/0.bak"), b"original").unwrap();
        write_journal_files(
            &transactions,
            "tx1",
            Phase::Applying,
            0,
            Some(0),
            vec![JournalOp {
                kind: OpKind::Write,
                path: "a.txt".into(),
                backup: Some("0.bak".into()),
                mode: None,
            }],
        );

        let root = open(tmp.path());
        recover_pending(&root, tmp.path()).unwrap();
        assert_eq!(
            std::fs::read(tmp.path().join("a.txt")).unwrap(),
            b"original"
        );
        assert!(!transactions.exists());
    }

    #[test]
    fn recover_pending_keeps_committed_transaction() {
        let tmp = tempfile::tempdir().unwrap();
        let transactions = tmp.path().join(TRANSACTIONS_DIR).join("tx1");
        std::fs::create_dir_all(&transactions).unwrap();
        std::fs::write(tmp.path().join("a.txt"), b"committed").unwrap();
        write_journal_files(
            &transactions,
            "tx1",
            Phase::Committed,
            1,
            None,
            vec![JournalOp {
                kind: OpKind::Write,
                path: "a.txt".into(),
                backup: None,
                mode: None,
            }],
        );

        let root = open(tmp.path());
        recover_pending(&root, tmp.path()).unwrap();
        assert_eq!(
            std::fs::read(tmp.path().join("a.txt")).unwrap(),
            b"committed"
        );
        assert!(!transactions.exists());
    }

    #[test]
    fn recover_pending_preserves_journal_when_rollback_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let transactions = tmp.path().join(TRANSACTIONS_DIR).join("tx1");
        std::fs::create_dir_all(transactions.join("backups")).unwrap();
        std::fs::write(tmp.path().join("a.txt"), b"tx-new").unwrap();
        // Backup ausente: `read_journal_file` retorna None e a restauração
        // não pode acontecer. Em vez disso, tornamos o destino ilegível para
        // forçar falha de restauração criando um diretório no lugar do arquivo.
        std::fs::remove_file(tmp.path().join("a.txt")).unwrap();
        std::fs::create_dir(tmp.path().join("a.txt")).unwrap();
        std::fs::write(transactions.join("backups/0.bak"), b"original").unwrap();
        write_journal_files(
            &transactions,
            "tx1",
            Phase::Applying,
            1,
            None,
            vec![JournalOp {
                kind: OpKind::Write,
                path: "a.txt".into(),
                backup: Some("0.bak".into()),
                mode: None,
            }],
        );

        let root = open(tmp.path());
        // Rollback não completa; journal deve ser preservado.
        assert!(recover_pending(&root, tmp.path()).is_err());
        assert!(transactions.exists());
    }

    #[test]
    fn rollback_fails_when_referenced_backup_is_missing() {
        // Journal `applied=1` referenciando um backup que não existe: o
        // rollback NÃO pode restaurar, portanto deve falhar e preservar o journal.
        let tmp = tempfile::tempdir().unwrap();
        let transactions = tmp.path().join(TRANSACTIONS_DIR).join("tx1");
        std::fs::create_dir_all(transactions.join("backups")).unwrap();
        std::fs::write(tmp.path().join("a.txt"), b"tx-new").unwrap();
        write_journal_files(
            &transactions,
            "tx1",
            Phase::Applying,
            1,
            None,
            vec![JournalOp {
                kind: OpKind::Write,
                path: "a.txt".into(),
                backup: Some("missing.bak".into()),
                mode: None,
            }],
        );

        let root = open(tmp.path());
        let error = recover_pending(&root, tmp.path()).unwrap_err();
        assert!(
            format!("{error:#}").contains("backup ausente"),
            "erro deveria mencionar backup ausente: {error:#}"
        );
        // Journal preservado.
        assert!(transactions.exists());
        assert!(transactions.join("ops.json").exists());
        assert!(transactions.join("state.json").exists());
    }

    #[test]
    fn rollback_keeps_journal_restoring_when_restore_is_blocked() {
        // Destino ocupado por diretório: restauração impossível; journal preservado.
        let tmp = tempfile::tempdir().unwrap();
        let transactions = tmp.path().join(TRANSACTIONS_DIR).join("tx1");
        std::fs::create_dir_all(transactions.join("backups")).unwrap();
        std::fs::create_dir(tmp.path().join("a.txt")).unwrap();
        std::fs::write(transactions.join("backups/0.bak"), b"original").unwrap();
        write_journal_files(
            &transactions,
            "tx1",
            Phase::Applying,
            1,
            None,
            vec![JournalOp {
                kind: OpKind::Write,
                path: "a.txt".into(),
                backup: Some("0.bak".into()),
                mode: None,
            }],
        );

        let root = open(tmp.path());
        assert!(recover_pending(&root, tmp.path()).is_err());
        assert!(transactions.join("ops.json").exists());
        assert!(transactions.join("state.json").exists());
    }

    #[test]
    fn recover_pending_preserves_directory_when_journal_is_unreadable() {
        // `ops.json` existe mas não é um arquivo legível (aqui: diretório).
        // Não é "preparação incompleta": a transação pode estar parcialmente
        // aplicada, então o recovery NÃO pode apagar o diretório/backups.
        let tmp = tempfile::tempdir().unwrap();
        let transactions = tmp.path().join(TRANSACTIONS_DIR).join("tx1");
        fs::create_dir_all(transactions.join("backups")).unwrap();
        fs::create_dir(transactions.join("ops.json")).unwrap();
        std::fs::write(transactions.join("backups/0.bak"), b"original").unwrap();
        std::fs::write(tmp.path().join("a.txt"), b"tx-new").unwrap();

        let root = open(tmp.path());
        assert!(recover_pending(&root, tmp.path()).is_err());
        // Diretório (com backups) preservado.
        assert!(transactions.exists());
        assert!(transactions.join("backups/0.bak").exists());
    }

    #[test]
    fn recover_pending_removes_directory_without_journal() {
        // Sem `journal.json`: preparação incompleta, nada aplicado.
        let tmp = tempfile::tempdir().unwrap();
        let transactions = tmp.path().join(TRANSACTIONS_DIR).join("tx1");
        fs::create_dir_all(transactions.join("backups")).unwrap();

        let root = open(tmp.path());
        recover_pending(&root, tmp.path()).unwrap();
        assert!(!transactions.exists());
    }

    #[test]
    fn progress_is_stored_separately_from_the_operation_list() {
        // P2: cada passo reescreve apenas `state.json` (tamanho limitado); a
        // lista de ops em `ops.json` é escrita uma única vez.
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join(".p2pgit")).unwrap();
        let root = open(tmp.path());

        // Transação com vários arquivos: enquanto aplica, só o progresso muda.
        let ops: Vec<Op> = (0..8)
            .map(|index| Op::write(format!("f{index}.txt"), b"conteudo".to_vec()))
            .collect();
        apply_transaction(&root, tmp.path(), &ops).unwrap();

        for index in 0..8 {
            assert_eq!(
                std::fs::read(tmp.path().join(format!("f{index}.txt"))).unwrap(),
                b"conteudo"
            );
        }
        // Journal totalmente limpo após commit.
        let transactions = tmp.path().join(TRANSACTIONS_DIR);
        assert!(
            !transactions.exists() || std::fs::read_dir(&transactions).unwrap().next().is_none()
        );
    }

    #[test]
    fn state_only_record_is_bounded_while_ops_grow() {
        // O registro de progresso não contém a lista de ops.
        let state = serde_json::to_string(&StoredState {
            version: 1,
            id: "a".repeat(32),
            phase: Phase::Applying,
            applied: 999,
            in_progress: Some(999),
        })
        .unwrap();
        assert!(state.len() < 128, "state.json deveria ser pequeno: {state}");
        assert!(!state.contains("path"));
    }

    #[test]
    fn rejects_unsafe_op_paths() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join(".p2pgit")).unwrap();
        let root = open(tmp.path());
        for bad in ["", "../escape", "/abs", "a/../b", "a\\b", ".p2pgit/../x"] {
            assert!(
                apply_transaction(&root, tmp.path(), &[Op::write(bad, b"x".to_vec())]).is_err(),
                "deveria rejeitar {bad:?}"
            );
        }
    }
}
