//! Escrita atômica (temp + rename) e permissão restrita de segredos locais.

use serde::de::DeserializeOwned;
#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(windows)]
use std::sync::OnceLock;
use zeroize::Zeroizing;

static NEXT_TEMP_FILE: AtomicU64 = AtomicU64::new(0);
#[cfg(windows)]
static SERVICE_ACCOUNT: OnceLock<String> = OnceLock::new();

#[cfg(windows)]
pub fn set_service_account(account: &str) -> anyhow::Result<()> {
    if let Some(current) = SERVICE_ACCOUNT.get() {
        anyhow::ensure!(current == account, "service account changed during process");
        return Ok(());
    }
    let _ = SERVICE_ACCOUNT.set(account.to_owned());
    anyhow::ensure!(
        SERVICE_ACCOUNT
            .get()
            .is_some_and(|current| current == account),
        "could not set service account"
    );
    Ok(())
}

/// Grava `bytes` em `path` via arquivo temporário no mesmo diretório e `rename`.
/// Um crash no meio da escrita não deixa o destino pela metade.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)?;
    // Reject symlinked parents/targets; `rename` never truncates a hardlinked target.
    crate::safe_path::ensure_no_symlink(parent)?;
    crate::safe_path::ensure_no_symlink(path)?;

    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("caminho sem nome de arquivo: {}", path.display()))?;
    let mut created = None;
    for _ in 0..10 {
        let sequence = NEXT_TEMP_FILE.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(
            ".{}.{}.{}.tmp",
            file_name.to_string_lossy(),
            std::process::id(),
            sequence
        ));
        match create_temp_file(&tmp) {
            Ok(mut file) => {
                if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
                    drop(file);
                    let _ = fs::remove_file(&tmp);
                    return Err(error.into());
                }
                created = Some(tmp);
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    let tmp = created.ok_or_else(|| {
        anyhow::anyhow!(
            "não foi possível criar arquivo temporário para {}",
            path.display()
        )
    })?;
    if let Err(e) = replace_file(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(not(windows))]
fn create_temp_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

#[cfg(windows)]
fn create_temp_file(path: &Path) -> io::Result<File> {
    windows_acl::create_restricted_file(path)
}

#[cfg(not(windows))]
fn replace_file(tmp: &Path, path: &Path) -> io::Result<()> {
    fs::rename(tmp, path)
}

#[cfg(windows)]
fn replace_file(tmp: &Path, path: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "Kernel32")]
    extern "system" {
        #[link_name = "MoveFileExW"]
        fn move_file_ex_w(existing: *const u16, new: *const u16, flags: u32) -> i32;
    }

    let existing: Vec<u16> = tmp.as_os_str().encode_wide().chain(Some(0)).collect();
    let new: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: both paths are NUL-terminated UTF-16 buffers that remain alive
    // for the duration of the call.
    let result = unsafe { move_file_ex_w(existing.as_ptr(), new.as_ptr(), 0x1 | 0x8) };
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Create a new secret file without ever replacing an existing path.
pub fn write_noclobber(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        crate::safe_path::ensure_no_symlink(parent)?;
    }
    crate::safe_path::ensure_no_symlink(path)?;
    // `create_temp_file` uses `create_new`, restricted Unix mode 0600, and
    // restricted Windows DACL before any secret bytes are written.
    let mut file = create_temp_file(path)?;
    let result = (|| -> anyhow::Result<()> {
        // Restrict the newly-created inode BEFORE writing any secret material.
        restrict_permissions_open_file(path, &file)?;
        #[cfg(unix)]
        ensure_not_hardlink(&file)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        // A concurrent hardlink must not bypass the permission restriction.
        restrict_permissions_open_file(path, &file)?;
        #[cfg(unix)]
        ensure_not_hardlink(&file)?;
        Ok(())
    })();
    if result.is_err() {
        drop(file);
        let _ = fs::remove_file(path);
    }
    result
}

/// Restricts key-file permissions on Unix and protects the DACL on Windows.
pub fn restrict_owner_readwrite(path: &Path) -> anyhow::Result<()> {
    if path
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        anyhow::bail!(
            "symlink não é permitido para arquivo restrito: {}",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::symlink_metadata(path)?;
        {
            use std::os::unix::fs::MetadataExt;
            anyhow::ensure!(
                metadata.nlink() == 1,
                "arquivo restrito não pode ser hardlink: rejeitando múltiplos links"
            );
        }
        let mut perm = metadata.permissions();
        perm.set_mode(0o600);
        fs::set_permissions(path, perm)?;
    }
    #[cfg(not(unix))]
    {
        #[cfg(windows)]
        windows_acl::restrict_file(path)?;
        #[cfg(not(windows))]
        fs::symlink_metadata(path)?;
    }
    Ok(())
}

/// Restricts a service/state directory to its owner (and system administrators on Windows).
pub fn restrict_directory(path: &Path) -> anyhow::Result<()> {
    if path
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        anyhow::bail!(
            "symlink não é permitido para diretório restrito: {}",
            path.display()
        );
    }
    fs::create_dir_all(path)?;
    if path
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        anyhow::bail!(
            "symlink não é permitido para diretório restrito: {}",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    windows_acl::restrict_directory(path)?;
    Ok(())
}

/// Protects the service configuration directory while retaining only the
/// active service's read/traverse and DACL-hardening rights on Windows.
pub fn restrict_service_config_directory(path: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    windows_acl::restrict_config_directory(path)?;
    Ok(())
}

/// Reads into one erasable allocation, including the byte used to detect overflow.
pub fn read_secret(mut reader: impl Read, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(vec![0; limit + 1]);
    let mut length = 0;
    while length < bytes.len() {
        match reader.read(&mut bytes[length..]) {
            Ok(0) => break,
            Ok(count) => length += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    bytes.truncate(length);
    Ok(bytes)
}

pub fn read_private_json<T: DeserializeOwned>(path: &Path) -> anyhow::Result<T> {
    use cap_fs_ext::OpenOptionsFollowExt;
    const MAX_PRIVATE_JSON_BYTES: u64 = 8 * 1024 * 1024;

    // Open without following symlinks; read and restrict permissions on the same file.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("caminho sem nome de arquivo"))?;
    let dir = crate::worktree::open_existing_root(parent)?
        .ok_or_else(|| anyhow::anyhow!("diretório ausente: {}", parent.display()))?;
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(cap_fs_ext::FollowSymlinks::No);
    let file = dir.open_with(file_name, &options)?.into_std();
    restrict_owner_readwrite_open_file(path, &file)?;
    let length = file.metadata()?.len();
    if length > MAX_PRIVATE_JSON_BYTES {
        anyhow::bail!("arquivo privado excede {MAX_PRIVATE_JSON_BYTES} bytes");
    }
    let bytes = read_secret(file, usize::try_from(length)?)?;
    anyhow::ensure!(
        bytes.len() as u64 == length,
        "arquivo privado mudou durante a leitura"
    );
    Ok(serde_json::from_slice(&bytes)?)
}

/// Restrict permissions on an already-open, no-follow file.
pub fn restrict_owner_readwrite_open_file(path: &Path, file: &File) -> anyhow::Result<()> {
    // Existing hardlinks are rejected BEFORE any permission changes.
    #[cfg(unix)]
    ensure_not_hardlink(file)?;
    restrict_permissions_open_file(path, file)
}

/// Apply owner-only permissions to an open file without changing link count semantics.
#[cfg_attr(windows, allow(unused_variables))]
pub fn restrict_permissions_open_file(path: &Path, file: &File) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perm = file.metadata()?.permissions();
        perm.set_mode(0o600);
        file.set_permissions(perm)?;
    }
    #[cfg(not(unix))]
    {
        #[cfg(windows)]
        windows_acl::restrict_file(path)?;
        #[cfg(not(windows))]
        let _ = (path, file);
    }
    #[cfg(unix)]
    let _ = path;
    Ok(())
}

#[cfg(unix)]
fn ensure_not_hardlink(file: &File) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    anyhow::ensure!(
        file.metadata()?.nlink() == 1,
        "arquivo restrito não pode ser hardlink: rejeitando múltiplos links"
    );
    Ok(())
}

#[cfg(windows)]
mod windows_acl {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use std::path::Path;
    use std::ptr;

    const SDDL_REVISION_1: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const RESTRICTED_OWNER_DACL: &str = "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)";
    const RESTRICTED_DIRECTORY_DACL: &str = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_ALL: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;
    const CREATE_NEW: u32 = 1;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        security_descriptor: *mut c_void,
        inherit_handle: i32,
    }

    #[link(name = "Advapi32")]
    extern "system" {
        #[link_name = "ConvertStringSecurityDescriptorToSecurityDescriptorW"]
        fn convert_string_security_descriptor_to_security_descriptor_w(
            descriptor: *const u16,
            revision: u32,
            security_descriptor: *mut *mut c_void,
            descriptor_size: *mut u32,
        ) -> i32;
        #[link_name = "SetFileSecurityW"]
        fn set_file_security_w(
            file_name: *const u16,
            security_information: u32,
            security_descriptor: *const c_void,
        ) -> i32;
        #[link_name = "LookupAccountNameW"]
        fn lookup_account_name_w(
            system_name: *const u16,
            account_name: *const u16,
            sid: *mut c_void,
            sid_size: *mut u32,
            referenced_domain_name: *mut u16,
            domain_name_size: *mut u32,
            use_type: *mut u32,
        ) -> i32;
        #[link_name = "ConvertSidToStringSidW"]
        fn convert_sid_to_string_sid_w(sid: *const c_void, string_sid: *mut *mut u16) -> i32;
    }

    #[link(name = "Kernel32")]
    extern "system" {
        #[link_name = "CreateFileW"]
        fn create_file_w(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *const SecurityAttributes,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: *mut c_void,
        ) -> *mut c_void;
        #[link_name = "LocalFree"]
        fn local_free(memory: *mut c_void) -> *mut c_void;
    }

    fn service_sid() -> io::Result<Option<String>> {
        let Some(account) = super::SERVICE_ACCOUNT.get() else {
            return Ok(None);
        };
        let account: Vec<u16> = account.encode_utf16().chain(Some(0)).collect();
        let mut sid_size = 0;
        let mut domain_size = 0;
        let mut use_type = 0;
        // SAFETY: null output buffers are used to obtain the required sizes.
        unsafe {
            lookup_account_name_w(
                ptr::null(),
                account.as_ptr(),
                ptr::null_mut(),
                ptr::addr_of_mut!(sid_size),
                ptr::null_mut(),
                ptr::addr_of_mut!(domain_size),
                ptr::addr_of_mut!(use_type),
            );
        }
        if sid_size == 0 || domain_size == 0 {
            return Err(io::Error::last_os_error());
        }
        let sid_words = (sid_size as usize).div_ceil(std::mem::size_of::<usize>());
        let mut sid_storage = vec![0usize; sid_words];
        let mut domain = vec![0u16; domain_size as usize];
        // SAFETY: output buffers are sized from LookupAccountNameW's first call.
        let resolved = unsafe {
            lookup_account_name_w(
                ptr::null(),
                account.as_ptr(),
                sid_storage.as_mut_ptr().cast(),
                ptr::addr_of_mut!(sid_size),
                domain.as_mut_ptr(),
                ptr::addr_of_mut!(domain_size),
                ptr::addr_of_mut!(use_type),
            )
        };
        if resolved == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut string_sid = ptr::null_mut();
        // SAFETY: sid_storage contains the SID returned by LookupAccountNameW.
        if unsafe {
            convert_sid_to_string_sid_w(sid_storage.as_ptr().cast(), ptr::addr_of_mut!(string_sid))
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut length = 0usize;
        // SAFETY: ConvertSidToStringSidW returns a NUL-terminated string.
        unsafe {
            while *string_sid.add(length) != 0 {
                length += 1;
            }
        }
        // SAFETY: the string is valid for `length` UTF-16 code units.
        let sid_result =
            String::from_utf16(unsafe { std::slice::from_raw_parts(string_sid, length) });
        // SAFETY: memory was allocated by a Windows LocalAlloc API.
        unsafe {
            local_free(string_sid.cast());
        }
        sid_result
            .map(Some)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "service SID"))
    }

    fn restricted_descriptor(service_access: &str) -> io::Result<*mut c_void> {
        restricted_descriptor_for_sid(service_sid()?.as_deref(), service_access)
    }

    pub(super) fn restricted_descriptor_for_sid(
        service_sid: Option<&str>,
        service_access: &str,
    ) -> io::Result<*mut c_void> {
        let descriptor_text = service_sid.map_or_else(
            || RESTRICTED_OWNER_DACL.to_owned(),
            |sid| format!("{RESTRICTED_OWNER_DACL}(A;;{service_access};;;{sid})"),
        );
        convert_descriptor(&descriptor_text)
    }

    fn convert_descriptor(descriptor_text: &str) -> io::Result<*mut c_void> {
        let text: Vec<u16> = descriptor_text.encode_utf16().chain(Some(0)).collect();
        let mut descriptor = ptr::null_mut();
        // SAFETY: text is NUL-terminated UTF-16 and descriptor is a valid output pointer.
        let result = unsafe {
            convert_string_security_descriptor_to_security_descriptor_w(
                text.as_ptr(),
                SDDL_REVISION_1,
                ptr::addr_of_mut!(descriptor),
                ptr::null_mut(),
            )
        };
        if result == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(descriptor)
    }

    pub(super) fn free_descriptor(descriptor: *mut c_void) {
        // SAFETY: descriptor was allocated by the Windows SDDL conversion function.
        unsafe {
            local_free(descriptor);
        }
    }

    pub fn create_restricted_file(path: &Path) -> io::Result<File> {
        let attributes_length = u32::try_from(std::mem::size_of::<SecurityAttributes>())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "SECURITY_ATTRIBUTES"))?;
        let descriptor = restricted_descriptor("FRWD")?;
        let file_name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let security_attributes = SecurityAttributes {
            length: attributes_length,
            security_descriptor: descriptor,
            inherit_handle: 0,
        };
        // SAFETY: file_name is NUL-terminated; security_attributes and its
        // descriptor remain alive until CreateFileW returns.
        let handle = unsafe {
            create_file_w(
                file_name.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_ALL,
                ptr::addr_of!(security_attributes),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        let error = (handle as isize == -1).then(io::Error::last_os_error);
        free_descriptor(descriptor);
        if let Some(error) = error {
            return Err(error);
        }

        // SAFETY: CreateFileW returned a valid handle and ownership transfers to File.
        Ok(unsafe { File::from_raw_handle(handle as RawHandle) })
    }

    pub fn restrict_file(path: &Path) -> io::Result<()> {
        let descriptor = restricted_descriptor("FRWD")?;
        apply_descriptor(path, descriptor)
    }

    pub fn restrict_config_directory(path: &Path) -> io::Result<()> {
        let descriptor = restricted_descriptor("FRFXWD")?;
        apply_descriptor(path, descriptor)
    }

    fn apply_descriptor(path: &Path, descriptor: *mut c_void) -> io::Result<()> {
        let file_name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: file_name and descriptor are valid for the duration of the call.
        let applied = unsafe {
            set_file_security_w(
                file_name.as_ptr(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                descriptor,
            )
        };
        let error = (applied == 0).then(io::Error::last_os_error);
        free_descriptor(descriptor);
        error.map_or(Ok(()), Err)
    }

    pub fn restrict_directory(path: &Path) -> io::Result<()> {
        let owner_dacl = RESTRICTED_DIRECTORY_DACL;
        let dacl = match service_sid()? {
            Some(sid) => format!("{owner_dacl}(A;OICI;FA;;;{sid})"),
            None => owner_dacl.to_owned(),
        };
        let descriptor = convert_descriptor(&dacl)?;
        apply_descriptor(path, descriptor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn secret_reader_reuses_one_allocation_and_detects_overflow() {
        #[derive(Default)]
        struct Fragmented {
            base: Option<usize>,
            offset: usize,
        }
        impl Read for Fragmented {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                let base = *self.base.get_or_insert(output.as_ptr() as usize);
                assert_eq!(output.as_ptr() as usize, base + self.offset);
                output[0] = b'x';
                self.offset += 1;
                Ok(1)
            }
        }
        let bytes = read_secret(Fragmented::default(), 3);
        assert_eq!(&*bytes.unwrap(), b"xxxx");
    }

    fn scratch() -> std::path::PathBuf {
        for _ in 0..10 {
            let n = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let sequence = NEXT_TEMP_FILE.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "p2pgit-fsutil-{}-{n}-{sequence}",
                std::process::id()
            ));
            match fs::create_dir(&dir) {
                Ok(()) => return dir,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("failed to create test directory: {error}"),
            }
        }
        panic!("failed to create a unique test directory");
    }

    #[test]
    fn atomic_write_replaces_whole_file() {
        let dir = scratch();
        let path = dir.join("commit.json");
        atomic_write(&path, b"primeiro").unwrap();
        atomic_write(&path, b"segundo").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"segundo");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn read_private_json_restricts_existing_identity_files() {
        let dir = scratch();
        let path = dir.join("identity.json");
        fs::write(&path, serde_json::to_vec("secret").unwrap()).unwrap();

        let identity: String = read_private_json(&path).unwrap();
        assert_eq!(identity, "secret");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn write_noclobber_creates_new_secret_and_does_not_clobber() {
        let dir = scratch();
        let path = dir.join("recovery.json");
        write_noclobber(&path, b"first").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"first");
        assert!(write_noclobber(&path, b"second").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"first");
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn write_noclobber_creates_mode_600_before_writing_secret() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch();
        let path = dir.join("recovery.json");
        write_noclobber(&path, b"secret").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_existing_hardlink_before_changing_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch();
        let original = dir.join("original");
        let linked = dir.join("linked");
        fs::write(&original, b"secret").unwrap();
        fs::hard_link(&original, &linked).unwrap();
        fs::set_permissions(&original, fs::Permissions::from_mode(0o666)).unwrap();
        let file = fs::OpenOptions::new().read(true).open(&linked).unwrap();
        assert!(restrict_owner_readwrite_open_file(&linked, &file).is_err());
        assert_eq!(
            fs::metadata(&original).unwrap().permissions().mode() & 0o777,
            0o666
        );
        assert_eq!(
            fs::metadata(&linked).unwrap().permissions().mode() & 0o777,
            0o666
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn read_private_json_rejects_hardlinked_secrets() {
        let dir = scratch();
        let original = dir.join("original.json");
        let linked = dir.join("identity.json");
        fs::write(&original, serde_json::to_vec("secret").unwrap()).unwrap();
        fs::hard_link(&original, &linked).unwrap();
        assert!(read_private_json::<String>(&linked).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(windows)]
    #[test]
    fn restrict_owner_readwrite_sets_a_windows_dacl() {
        let dir = scratch();
        let path = dir.join("identity.json");
        fs::write(&path, b"secret").unwrap();
        restrict_owner_readwrite(&path).unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(windows)]
    #[test]
    fn windows_service_dacls_allow_runtime_acl_updates() {
        for rights in ["FRWD", "FRFXWD"] {
            let descriptor =
                windows_acl::restricted_descriptor_for_sid(Some("S-1-5-80-0-0-0-0-1"), rights)
                    .unwrap();
            windows_acl::free_descriptor(descriptor);
        }
    }

    #[cfg(unix)]
    #[test]
    fn restrict_owner_readwrite_is_mode_600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch();
        let path = dir.join("identity.json");
        fs::write(&path, b"{}").unwrap();
        restrict_owner_readwrite(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(dir);
    }
}
