//! Valida caminhos do protocolo e opera a partir de diretórios já abertos.

use crate::repo::{BinaryManifestEntry, Commit};
use anyhow::Context;
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::{
    ambient_authority,
    fs::{Dir, File, OpenOptions},
};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

pub fn validate_relative_path(path: &str) -> anyhow::Result<()> {
    // Reuse the stricter canonical validator shared by protocol and filesystem writes.
    crate::safe_path::validate_relative_path(path)
}

pub fn validate_commit_paths(commit: &Commit) -> anyhow::Result<()> {
    let files = validate_file_paths(commit.files.keys().map(String::as_str))?;
    validate_binary_paths(&commit.external_binaries)?;
    let mut names = BTreeSet::new();
    let mut mounts = BTreeSet::new();
    for dependency in &commit.linked_repos {
        dependency.validate()?;
        anyhow::ensure!(
            names.insert(dependency.name.to_lowercase()),
            "name duplicado em .p2pdeps: {}",
            dependency.name
        );
        anyhow::ensure!(
            mounts.insert(dependency.mount_path.to_lowercase()),
            "mount_path duplicado em .p2pdeps: {}",
            dependency.mount_path
        );
        let path = dependency.mount_path.to_lowercase();
        anyhow::ensure!(
            !files.contains(&path) && !parent_is_file(&path, &files),
            "ponto de montagem conflita com arquivo: {:?}",
            dependency.mount_path
        );
    }
    Ok(())
}

pub fn validate_binary_paths(binaries: &[BinaryManifestEntry]) -> anyhow::Result<()> {
    validate_file_paths(binaries.iter().map(|binary| binary.file_path.as_str()))?;
    for binary in binaries {
        binary.validate()?;
    }
    Ok(())
}

fn validate_file_paths<'a>(
    paths: impl Iterator<Item = &'a str>,
) -> anyhow::Result<BTreeSet<String>> {
    let mut files = BTreeSet::new();
    for path in paths {
        validate_relative_path(path)?;
        anyhow::ensure!(
            files.insert(path.to_lowercase()),
            "caminhos de arquivos em conflito: {path:?}"
        );
    }
    for path in &files {
        anyhow::ensure!(
            !parent_is_file(path, &files),
            "caminho de arquivo também usado como diretório: {path:?}"
        );
    }
    Ok(files)
}

fn parent_is_file(path: &str, files: &BTreeSet<String>) -> bool {
    path.match_indices('/')
        .any(|(index, _)| files.contains(&path[..index]))
}

pub fn open_root(path: &Path) -> anyhow::Result<Dir> {
    fs::create_dir_all(path)?;
    open_existing_root(path)?.context("diretório de destino ausente")
}

pub fn open_existing_root(path: &Path) -> anyhow::Result<Option<Dir>> {
    let path: PathBuf = path.components().collect();
    let opening = path.file_name().map_or_else(
        || Dir::open_ambient_dir(&path, ambient_authority()),
        |name| {
            let parent = path.parent().filter(|dir| !dir.as_os_str().is_empty());
            Dir::open_ambient_dir(
                parent.unwrap_or_else(|| Path::new(".")),
                ambient_authority(),
            )
            .and_then(|parent| parent.open_dir_nofollow(name))
        },
    );
    match opening {
        Ok(dir) => Ok(Some(dir)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn subdirectory(root: &Dir, path: &Path, create: bool) -> anyhow::Result<Option<Dir>> {
    use std::path::Component;
    let mut current = root.try_clone()?;
    for component in path.components() {
        let name = match component {
            Component::CurDir => continue,
            Component::Normal(name) => name,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                anyhow::bail!("diretório inválido: {}", path.display());
            }
        };
        current = match current.open_dir_nofollow(name) {
            Ok(next) => next,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if !create {
                    return Ok(None);
                }
                if let Err(error) = current.create_dir(name) {
                    if error.kind() != io::ErrorKind::AlreadyExists {
                        return Err(error.into());
                    }
                }
                current.open_dir_nofollow(name)?
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("diretório inválido: {}", path.display()))
            }
        };
    }
    Ok(Some(current))
}

#[cfg(feature = "network")]
pub fn open_mount(root: &Dir, path: &Path) -> anyhow::Result<Dir> {
    subdirectory(root, path, true)?.context("ponto de montagem ausente")
}

pub fn preflight_commit(root: &Dir, commit: &Commit) -> anyhow::Result<()> {
    validate_commit_paths(commit)?;
    for path in commit.files.keys() {
        preflight_file(root, Path::new(path))?;
    }
    Ok(())
}

pub fn preflight_file(root: &Dir, path: &Path) -> anyhow::Result<()> {
    let (parent, name) = file_location(path)?;
    if let Some(dir) = subdirectory(root, parent, false)? {
        existing_file(&dir, name)?;
    }
    Ok(())
}

fn file_location(path: &Path) -> anyhow::Result<(&Path, &std::ffi::OsStr)> {
    let parent = path.parent().context("arquivo sem diretório pai")?;
    let name = path.file_name().context("caminho sem nome de arquivo")?;
    Ok((parent, name))
}

fn existing_file(
    dir: &Dir,
    name: &std::ffi::OsStr,
) -> anyhow::Result<Option<cap_std::fs::Metadata>> {
    match dir.symlink_metadata(name) {
        Ok(meta) => {
            anyhow::ensure!(
                meta.is_file(),
                "destino não é um arquivo regular: {}",
                name.to_string_lossy()
            );
            Ok(Some(meta))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub fn read_existing_file(root: &Dir, path: &Path) -> anyhow::Result<Option<File>> {
    let (parent, name) = file_location(path)?;
    let Some(dir) = subdirectory(root, parent, false)? else {
        return Ok(None);
    };
    if existing_file(&dir, name)?.is_none() {
        return Ok(None);
    }
    let file = dir.open_with(
        name,
        OpenOptions::new().read(true).follow(FollowSymlinks::No),
    )?;
    // Recheck on the opened handle; checking `symlink_metadata` alone is TOCTOU.
    #[cfg(unix)]
    ensure_open_file_not_hardlink(&file)?;
    Ok(Some(file))
}

#[cfg(unix)]
fn ensure_open_file_not_hardlink(file: &File) -> anyhow::Result<()> {
    use cap_fs_ext::MetadataExt;
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.nlink() == 1,
        "arquivo com hardlink não pode ser lido com segurança"
    );
    Ok(())
}

pub struct StagedFile {
    dir: Dir,
    temp_name: String,
    name: std::ffi::OsString,
}

impl StagedFile {
    pub fn publish(self) -> anyhow::Result<()> {
        self.dir.rename(&self.temp_name, &self.dir, &self.name)?;
        Ok(())
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        let _ = self.dir.remove_file(&self.temp_name);
    }
}

pub fn stage_file(root: &Dir, path: &Path, mut source: impl Read) -> anyhow::Result<StagedFile> {
    stage_with_mode(root, path, &mut source, None)
}

pub fn write_file(root: &Dir, path: &Path, source: impl Read) -> anyhow::Result<()> {
    stage_file(root, path, source)?.publish()
}

/// Como `write_file`, mas aplica `mode` quando o destino ainda não existe
/// (usado pelo rollback da transação para restaurar permissões originais).
pub fn write_file_with_mode(
    root: &Dir,
    path: &Path,
    mut source: impl Read,
    mode: Option<u32>,
) -> anyhow::Result<()> {
    stage_with_mode(root, path, &mut source, mode)?.publish()
}

fn stage_with_mode(
    root: &Dir,
    path: &Path,
    source: &mut impl Read,
    mode: Option<u32>,
) -> anyhow::Result<StagedFile> {
    let (parent, name) = file_location(path)?;
    let dir = subdirectory(root, parent, true)?.context("diretório de destino ausente")?;
    let previous = existing_file(&dir, name)?;
    let temp_name = format!(".p2pgit-{:032x}.tmp", rand::random::<u128>());
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use cap_fs_ext::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut temp = dir.open_with(&temp_name, &options)?;
    let result = (|| -> anyhow::Result<()> {
        io::copy(source, &mut temp)?;
        if let Some(previous) = previous {
            temp.set_permissions(previous.permissions())?;
        } else if let Some(mode) = mode {
            #[cfg(unix)]
            {
                use cap_std::fs::PermissionsExt;
                let mut permissions = temp.metadata()?.permissions();
                permissions.set_mode(mode);
                temp.set_permissions(permissions)?;
            }
            #[cfg(not(unix))]
            {
                let _ = mode;
            }
        }
        temp.sync_all()?;
        drop(temp);
        Ok(())
    })();
    if result.is_err() {
        let _ = dir.remove_file(&temp_name);
    }
    result.with_context(|| format!("não foi possível gravar {}", path.display()))?;
    Ok(StagedFile {
        dir,
        temp_name,
        name: name.to_owned(),
    })
}

/// Sincroniza um diretório da árvore onde o sistema suporta `fsync` de
/// diretórios. Sem isso, crash/power-loss pode perder entradas criadas por
/// `rename`; o Windows não oferece uma forma confiável de fazer esse flush.
///
/// Usa o caminho ambiente porque `cap-std` abre diretórios com `O_PATH` no
/// Linux, onde `fsync` falha com `EBADF`. Componentes com symlink são
/// rejeitados; ausência é aceita.
pub fn sync_directory_ambient(root_path: &Path, relative: &str) -> anyhow::Result<()> {
    let mut current = root_path.to_path_buf();
    if !(relative.is_empty() || relative == ".") {
        for component in Path::new(relative).components() {
            match component {
                std::path::Component::CurDir => {}
                std::path::Component::Normal(name) => {
                    current.push(name);
                    match current.symlink_metadata() {
                        Ok(metadata) if metadata.file_type().is_symlink() => {
                            anyhow::bail!("symlink não é permitido: {}", current.display());
                        }
                        Ok(_) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                        Err(error) => return Err(error.into()),
                    }
                }
                _ => anyhow::bail!("caminho inválido para sincronizar: {relative}"),
            }
        }
    }
    sync_directory_handle(&current)?;
    Ok(())
}

/// Abre um diretório e faz `fsync` do handle para persistir entradas criadas
/// por `rename`. No Windows, a API de arquivos não oferece uma forma confiável
/// de descarregar handles de diretório, então essa etapa é omitida.
fn sync_directory_handle(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let file = fs::File::open(path)?;
        file.sync_all()?;
    }
    #[cfg(windows)]
    {
        let _ = path;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
    }
    Ok(())
}

/// Sincroniza a raiz e todos os diretórios ascendentes até o destino.
pub fn sync_directory_chain_ambient(root_path: &Path, relative: &str) -> anyhow::Result<()> {
    let mut prefixes: Vec<&str> = Vec::new();
    let mut current = relative;
    while let Some((parent, _)) = current.rsplit_once('/') {
        if parent.is_empty() {
            break;
        }
        prefixes.push(parent);
        current = parent;
    }
    prefixes.push(relative);
    sync_directory_ambient(root_path, "")?;
    for prefix in prefixes.iter().rev() {
        sync_directory_ambient(root_path, prefix)?;
    }
    Ok(())
}

pub fn lock_repository(root: &Dir) -> anyhow::Result<std::fs::File> {
    let dir = subdirectory(root, Path::new(".p2pgit"), true)?.context("Metadados ausentes")?;
    existing_file(&dir, std::ffi::OsStr::new("operation.lock"))?;
    let file = dir
        .open_with(
            "operation.lock",
            OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .follow(FollowSymlinks::No),
        )?
        .into_std();
    fs2::FileExt::try_lock_exclusive(&file)
        .context("Outra operação está alterando este repositório")?;
    Ok(file)
}

pub fn lock_repository_read_only(root: &Dir) -> anyhow::Result<Option<std::fs::File>> {
    let Some(dir) = subdirectory(root, Path::new(".p2pgit"), false)? else {
        return Ok(None);
    };
    if existing_file(&dir, std::ffi::OsStr::new("operation.lock"))?.is_none() {
        return Ok(None);
    }
    let file = dir
        .open_with(
            "operation.lock",
            OpenOptions::new().read(true).follow(FollowSymlinks::No),
        )?
        .into_std();
    fs2::FileExt::lock_shared(&file).context("Outra operação está alterando este repositório")?;
    Ok(Some(file))
}

pub fn downgrade_repository_lock(file: &std::fs::File) -> anyhow::Result<()> {
    fs2::FileExt::try_lock_shared(file).context("Outra operação está alterando este repositório")
}

/// `true` se o caminho existe na árvore (sem seguir symlinks).
pub fn path_exists(root: &Dir, path: &Path) -> bool {
    root.symlink_metadata(path).is_ok()
}

pub fn remove_file(root: &Dir, path: &Path) -> anyhow::Result<()> {
    let (parent, name) = file_location(path)?;
    let dir =
        subdirectory(root, parent, false)?.context("Diretório de arquivo removido ausente")?;
    existing_file(&dir, name)?.context("Arquivo removido ausente")?;
    dir.remove_file(name)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_directory_chain_ambient_syncs_created_directories() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join(".p2pgit")).unwrap();
        let root = open_root(tmp.path()).unwrap();
        write_file(
            &root,
            Path::new(".p2pgit/transactions/tx1/backups/0.bak"),
            &b"x"[..],
        )
        .unwrap();
        sync_directory_chain_ambient(tmp.path(), ".p2pgit/transactions/tx1/backups").unwrap();
        sync_directory_chain_ambient(tmp.path(), ".").unwrap();
        assert!(tmp
            .path()
            .join(".p2pgit/transactions/tx1/backups/0.bak")
            .exists());
    }

    #[test]
    fn sync_directory_chain_ambient_tolerates_missing_directories() {
        let tmp = tempfile::tempdir().unwrap();
        sync_directory_chain_ambient(tmp.path(), "missing/dir").unwrap();
    }

    #[test]
    fn repository_operations_are_exclusive_until_the_guard_is_dropped() {
        let temporary = tempfile::tempdir().unwrap();
        let root = open_root(temporary.path()).unwrap();
        let guard = lock_repository(&root).unwrap();
        assert!(lock_repository(&root).is_err());
        drop(guard);
        assert!(lock_repository(&root).is_ok());
    }

    #[test]
    fn read_only_lock_reports_missing_lock_file() {
        let temporary = tempfile::tempdir().unwrap();
        let root = open_root(temporary.path()).unwrap();
        std::fs::create_dir(temporary.path().join(".p2pgit")).unwrap();

        assert!(lock_repository_read_only(&root).unwrap().is_none());
    }

    #[test]
    fn read_only_repository_locks_share_access_but_exclude_writers() {
        let temporary = tempfile::tempdir().unwrap();
        let root = open_root(temporary.path()).unwrap();
        drop(lock_repository(&root).unwrap());

        let reader = lock_repository_read_only(&root).unwrap().unwrap();
        let second_reader = lock_repository_read_only(&root).unwrap().unwrap();
        assert!(lock_repository(&root).is_err());
        drop((reader, second_reader));
        assert!(lock_repository(&root).is_ok());
    }

    #[test]
    fn rejects_nonportable_and_metadata_paths() {
        for path in [
            "",
            ".",
            "..",
            "src/../data",
            "/file",
            "C:/file",
            "dir\\file",
            "file:stream",
            ".P2PGIT/HEAD",
            "a/.git/config",
            "a//b",
            "aux.txt",
        ] {
            assert!(validate_relative_path(path).is_err(), "{path:?}");
        }
        assert!(validate_relative_path("src/parte 1/mod.rs").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn staged_replacement_is_private_before_publication() {
        use cap_std::fs::PermissionsExt;
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("secret"), b"old").unwrap();
        fs::set_permissions(
            directory.path().join("secret"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let root = open_root(directory.path()).unwrap();
        let staged = stage_file(&root, Path::new("secret"), &b"new"[..]).unwrap();
        let mode = staged
            .dir
            .metadata(&staged.temp_name)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
        assert_eq!(fs::read(directory.path().join("secret")).unwrap(), b"old");
        staged.publish().unwrap();
        assert_eq!(fs::read(directory.path().join("secret")).unwrap(), b"new");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_directory_symlinks_and_does_not_overwrite_hardlinked_files() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("file");
        fs::write(&outside_file, "original").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("link")).unwrap();
        fs::hard_link(&outside_file, root.path().join("hardlink")).unwrap();

        let dir = open_root(root.path()).unwrap();
        assert!(open_root(&root.path().join("link")).is_err());
        assert!(preflight_file(&dir, Path::new("link/file")).is_err());
        assert!(write_file(&dir, Path::new("link/file"), &b"new"[..]).is_err());
        write_file(&dir, Path::new("hardlink"), &b"new"[..]).unwrap();
        assert_eq!(fs::read_to_string(&outside_file).unwrap(), "original");
        assert_eq!(dir.read_to_string("hardlink").unwrap(), "new");
    }

    #[cfg(unix)]
    #[test]
    fn read_existing_file_rejects_hardlinked_files() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("file");
        fs::write(&outside_file, "original").unwrap();
        fs::hard_link(&outside_file, root.path().join("hardlink")).unwrap();

        let dir = open_root(root.path()).unwrap();
        assert!(read_existing_file(&dir, Path::new("hardlink")).is_err());
        assert_eq!(fs::read_to_string(&outside_file).unwrap(), "original");
    }
}
