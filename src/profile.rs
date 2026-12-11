//! One local master key, separate signing addresses for its repositories.
use crate::{fsutil, identity::RepoIdentity};
use anyhow::{ensure, Context};
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use rand::{rng, Rng};
use ring::{aead, hmac, pbkdf2};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::fs;
use std::{
    io::{self, IsTerminal, Write},
    num::NonZeroU32,
    path::{Path, PathBuf},
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

const AAD: &[u8] = b"p2pgit desktop profile v1";
const REPOSITORY_AAD: &[u8] = b"p2pgit repository signing vault v1";
const ROUNDS: u32 = 600_000;
const ROUNDS_NONZERO: NonZeroU32 = match NonZeroU32::new(ROUNDS) {
    Some(value) => value,
    None => panic!("ROUNDS must be nonzero"),
};

#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(tag = "format")]
enum Vault {
    #[serde(rename = "plain-v1")]
    Plain { seed: [u8; 32] },
    #[serde(rename = "pbkdf2-sha256-aes256gcm-v1")]
    Encrypted {
        salt: [u8; 16],
        nonce: [u8; 12],
        ciphertext: Vec<u8>,
    },
}

fn profile_path() -> anyhow::Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .context("Diretório pessoal indisponível")?;
    Ok(home.join(".p2pgit/desktop/profile.json"))
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    rng().fill_bytes(&mut bytes);
    bytes
}

fn random_seed() -> Zeroizing<[u8; 32]> {
    let mut bytes = Zeroizing::new([0; 32]);
    rng().fill_bytes(bytes.as_mut());
    bytes
}

fn private_stdin(limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    // Borrow the pipe directly so Rust's global Stdin buffer does not retain the secret.
    #[cfg(unix)]
    let handle = std::os::fd::AsFd::as_fd(&io::stdin()).try_clone_to_owned()?;
    #[cfg(windows)]
    let handle = std::os::windows::io::AsHandle::as_handle(&io::stdin()).try_clone_to_owned()?;
    fsutil::read_secret(std::fs::File::from(handle), limit)
}

fn write_private_stdout(bytes: &[u8]) -> io::Result<()> {
    if io::stdout().is_terminal() {
        let mut stdout = io::stdout().lock();
        stdout.write_all(bytes)?;
        return stdout.flush();
    }
    #[cfg(unix)]
    let handle = std::os::fd::AsFd::as_fd(&io::stdout()).try_clone_to_owned()?;
    #[cfg(windows)]
    let handle = std::os::windows::io::AsHandle::as_handle(&io::stdout()).try_clone_to_owned()?;
    std::fs::File::from(handle).write_all(bytes)
}

pub fn password() -> anyhow::Result<Zeroizing<Vec<u8>>> {
    if io::stdin().is_terminal() {
        let bytes =
            Zeroizing::new(rpassword::prompt_password("Senha da chave GitTorrent: ")?.into_bytes());
        validate_password(&bytes)?;
        return Ok(bytes);
    }
    let mut bytes = private_stdin(4096)?;
    ensure!(bytes.len() <= 4096, "Senha muito longa");
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    validate_password(&bytes)?;
    Ok(bytes)
}

pub fn new_password() -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let password = password()?;
    if io::stdin().is_terminal() {
        let confirmed =
            Zeroizing::new(rpassword::prompt_password("Confirme a senha: ")?.into_bytes());
        ensure!(
            password.as_slice() == confirmed.as_slice(),
            "As senhas não coincidem."
        );
    }
    Ok(password)
}

fn validate_password(password: &[u8]) -> anyhow::Result<()> {
    ensure!(!password.is_empty(), "A chave local exige uma senha.");
    ensure!(
        password.len() <= 4096 && !password.ends_with(b"\n"),
        "A senha deve ter até 4096 bytes e não pode terminar com uma quebra de linha."
    );
    Ok(())
}

fn cipher(password: &[u8], salt: &[u8; 16]) -> anyhow::Result<aead::LessSafeKey> {
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        ROUNDS_NONZERO,
        salt,
        password,
        key.as_mut(),
    );
    let key = aead::UnboundKey::new(&aead::AES_256_GCM, key.as_ref())
        .map_err(|_| anyhow::anyhow!("Falha ao preparar a criptografia"))?;
    Ok(aead::LessSafeKey::new(key))
}

impl Vault {
    fn seal(seed: &[u8; 32], password: &[u8], aad: &[u8]) -> anyhow::Result<Self> {
        validate_password(password)?;
        let salt = random();
        let nonce = random();
        let mut ciphertext = Zeroizing::new(Vec::with_capacity(seed.len() + aead::MAX_TAG_LEN));
        ciphertext.extend_from_slice(seed);
        cipher(password, &salt)?
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad),
                &mut *ciphertext,
            )
            .map_err(|_| anyhow::anyhow!("Falha ao proteger a chave"))?;
        Ok(Self::Encrypted {
            salt,
            nonce,
            ciphertext: std::mem::take(&mut *ciphertext),
        })
    }

    fn open(mut self, aad: &[u8]) -> anyhow::Result<Zeroizing<[u8; 32]>> {
        let mut seed_bytes = Zeroizing::new([0; 32]);
        match &mut self {
            Self::Plain { seed } => seed_bytes.copy_from_slice(seed),
            Self::Encrypted {
                salt,
                nonce,
                ciphertext,
            } => {
                let mut buffer = Zeroizing::new(std::mem::take(ciphertext));
                let bytes = cipher(&password()?, salt)?
                    .open_in_place(
                        aead::Nonce::assume_unique_for_key(*nonce),
                        aead::Aad::from(aad),
                        &mut buffer,
                    )
                    .map_err(|_| {
                        anyhow::anyhow!("Senha incorreta ou arquivo de chave danificado.")
                    })?;
                seed_bytes.copy_from_slice(<&[u8; 32]>::try_from(&*bytes)?);
            }
        }
        Ok(seed_bytes)
    }
}

pub fn create() -> anyhow::Result<()> {
    persist(&random_seed(), &new_password()?)
}

fn persist(key: &[u8; 32], password: &[u8]) -> anyhow::Result<()> {
    let vault = Vault::seal(key, password, AAD)?;
    let path = profile_path()?;
    fsutil::restrict_directory(path.parent().context("Perfil sem diretório")?)?;
    private_export(&path, &serde_json::to_vec_pretty(&vault)?)
}

pub fn protect() -> anyhow::Result<()> {
    let password = new_password()?;
    let path = profile_path()?;
    let parent = path.parent().context("Perfil sem diretório")?;
    let dir = crate::worktree::open_existing_root(parent)?.context("Perfil inexistente")?;
    let lock = dir
        .open_with(
            "protect.lock",
            cap_std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .follow(FollowSymlinks::No),
        )?
        .into_std();
    fs2::FileExt::lock_exclusive(&lock)?;
    let legacy: Vault = fsutil::read_private_json(&path)?;
    let Vault::Plain { seed } = &legacy else {
        anyhow::bail!("O perfil já está criptografado.");
    };
    let vault = Vault::seal(seed, &password, AAD)?;
    drop(legacy);
    fsutil::atomic_write(&path, &serde_json::to_vec_pretty(&vault)?)
}

// Never truncate an existing key or backup. The temp file is private before any
// secret bytes are written, including on Windows where the DACL is applied first.
fn private_export(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    fsutil::restrict_owner_readwrite(tmp.path())?;
    tmp.write_all(bytes)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path).map_err(|error| {
        anyhow::anyhow!(
            "Não foi possível salvar o arquivo. Escolha um nome livre. {}",
            error.error
        )
    })?;
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[derive(Deserialize, zeroize::ZeroizeOnDrop)]
struct RecoveryInput {
    mnemonic: String,
    #[serde(default)]
    password: Option<String>,
}

fn recovery_input() -> anyhow::Result<RecoveryInput> {
    ensure!(
        !io::stdin().is_terminal(),
        "Envie os dados privados pela entrada padrão."
    );
    let bytes = private_stdin(8192)?;
    ensure!(
        bytes.len() <= 8192,
        "Dados de recuperação excedem o limite."
    );
    serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("Dados de recuperação inválidos."))
}

fn print_words(key: &[u8; 32], raw: bool) -> anyhow::Result<()> {
    #[derive(Serialize)]
    struct Words<'a> {
        mnemonic: &'a str,
    }

    let phrase = crate::mnemonic::encode(key);
    if raw {
        return Ok(write_private_stdout(phrase.as_bytes())?);
    }
    // This explicit private command is consumed through a pipe by the GUI.
    // Do not use tracing or include its output in the activity log.
    let json = Zeroizing::new(serde_json::to_vec(&Words { mnemonic: &phrase })?);
    write_private_stdout(&json)?;
    Ok(())
}

pub fn generate_words(raw: bool) -> anyhow::Result<()> {
    print_words(&random_seed(), raw)
}

pub fn restore(raw: bool) -> anyhow::Result<()> {
    if raw {
        let bytes = private_stdin(8192)?;
        let (password, mnemonic) = split_recovery_frame(&bytes)?;
        let key = crate::mnemonic::decode(std::str::from_utf8(mnemonic)?)?;
        return persist(&key, password);
    }
    let input = recovery_input()?;
    let key = crate::mnemonic::decode(&input.mnemonic)?;
    let password = input
        .password
        .as_deref()
        .context("A chave local exige uma senha.")?;
    persist(&key, password.as_bytes())
}

pub fn check_words(raw: bool) -> anyhow::Result<()> {
    if raw {
        return print_words(&*read_raw_words()?, true);
    }
    let input = recovery_input()?;
    print_words(&*crate::mnemonic::decode(&input.mnemonic)?, false)
}

fn read_raw_words() -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let bytes = private_stdin(4096)?;
    ensure!(
        bytes.len() <= 4096,
        "Dados de recuperação excedem o limite."
    );
    crate::mnemonic::decode(std::str::from_utf8(&bytes)?)
}

pub fn show_words(raw: bool) -> anyhow::Result<()> {
    print_words(&*unlock()?, raw)
}

fn split_recovery_frame(bytes: &[u8]) -> anyhow::Result<(&[u8], &[u8])> {
    ensure!(
        bytes.len() <= 8192,
        "Dados de recuperação excedem o limite."
    );
    let [high, low, rest @ ..] = bytes else {
        anyhow::bail!("Dados de recuperação inválidos.");
    };
    let length = usize::from(u16::from_be_bytes([*high, *low]));
    ensure!(
        (1..=4096).contains(&length) && length < rest.len(),
        "Dados de recuperação inválidos."
    );
    Ok(rest.split_at(length))
}

fn backup_destination(path: &Path) -> anyhow::Result<()> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let parent = absolute
        .parent()
        .context("Arquivo sem pasta de destino")?
        .canonicalize()?;
    ensure!(
        !parent
            .ancestors()
            .any(|dir| dir.join(".p2pgit/identity.json").is_file()),
        "Salve o backup fora das pastas dos repositórios para evitar incluí-lo em um commit."
    );
    Ok(())
}

pub fn export(path: &Path) -> anyhow::Result<()> {
    backup_destination(path)?;
    let vault: Vault = fsutil::read_private_json(&profile_path()?)?;
    ensure!(
        matches!(vault, Vault::Encrypted { .. }),
        "Proteja o perfil com 'p2pgit profile protect' antes de exportar o backup."
    );
    private_export(path, &serde_json::to_vec_pretty(&vault)?)
}

pub fn save_words(path: &Path, raw: bool) -> anyhow::Result<()> {
    backup_destination(path)?;
    let key = if raw {
        read_raw_words()?
    } else {
        crate::mnemonic::decode(&recovery_input()?.mnemonic)?
    };
    let phrase = crate::mnemonic::encode(&key);
    let text = Zeroizing::new(format!("GitTorrent · Palavras de recuperação (24 palavras, em ordem)\n\n{}\n\nEste arquivo contém a chave principal sem criptografia. Guarde-o em local privado e offline.\nPara recuperar os endereços dos projetos, preserve também a pasta .p2pgit de cada repositório.\n", phrase.as_str()));
    private_export(path, text.as_bytes())
}

pub fn status() -> anyhow::Result<()> {
    let path = profile_path()?;
    let exists = path.try_exists()?;
    let encrypted = exists
        && matches!(
            fsutil::read_private_json::<Vault>(&path)?,
            Vault::Encrypted { .. }
        );
    println!(
        "{}",
        serde_json::json!({"exists": exists, "encrypted": encrypted, "path": path})
    );
    Ok(())
}

pub fn unlock() -> anyhow::Result<Zeroizing<[u8; 32]>> {
    fsutil::read_private_json::<Vault>(&profile_path()?)
        .context("Não foi possível abrir a chave principal local")?
        .open(AAD)
}

#[derive(Serialize, Deserialize)]
pub struct RepositoryKey {
    pub profile_key_id: [u8; 32],
    #[serde(flatten)]
    pub public: RepoIdentity,
}

impl RepositoryKey {
    fn derive(master: &[u8; 32], id: &[u8; 32]) -> RepoIdentity {
        let key = hmac::Key::new(hmac::HMAC_SHA256, master);
        let mut mac = hmac::Context::with_key(&key);
        mac.update(b"p2pgit repository signing seed v1\0");
        mac.update(id);
        let tag = mac.sign();
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(tag.as_ref());
        RepoIdentity::from_seed(&seed, None)
    }

    pub fn new_with_signer() -> anyhow::Result<(Self, RepoIdentity)> {
        let vault: Vault = fsutil::read_private_json(&profile_path()?)
            .context("Não foi possível abrir a chave principal local")?;
        ensure!(
            matches!(vault, Vault::Encrypted { .. }),
            "Proteja o perfil com 'p2pgit profile protect' antes de criar um repositório."
        );
        let id = random();
        let signer = Self::derive(&*vault.open(AAD)?, &id);
        let public = signer.public_identity();
        Ok((
            Self {
                profile_key_id: id,
                public,
            },
            signer,
        ))
    }

    fn signer(self) -> anyhow::Result<RepoIdentity> {
        let identity = Self::derive(&*unlock()?, &self.profile_key_id);
        ensure!(
            identity.public_key_hex == self.public.public_key_hex
                && identity.onion_like_address == self.public.onion_like_address,
            "Este repositório pertence a outra chave principal ou sua identidade foi alterada."
        );
        Ok(identity)
    }
}

#[derive(Serialize, Deserialize)]
struct SealedRepository {
    signing_vault: Vault,
    #[serde(flatten)]
    public: RepoIdentity,
}

pub fn seal_repository(identity: &RepoIdentity, password: &[u8]) -> anyhow::Result<Vec<u8>> {
    let seed = identity.signing_seed()?;
    let stored = SealedRepository {
        signing_vault: Vault::seal(&seed, password, REPOSITORY_AAD)?,
        public: identity.public_identity(),
    };
    Ok(serde_json::to_vec_pretty(&stored)?)
}

impl SealedRepository {
    fn signer(self) -> anyhow::Result<RepoIdentity> {
        ensure!(
            matches!(self.signing_vault, Vault::Encrypted { .. }),
            "Cofre de repositório inválido"
        );
        let signer = RepoIdentity::from_seed(
            &*self.signing_vault.open(REPOSITORY_AAD)?,
            self.public.alias.clone(),
        );
        ensure!(
            self.public.private_key_hex.is_none()
                && signer.public_key_hex == self.public.public_key_hex
                && signer.onion_like_address == self.public.onion_like_address,
            "A chave protegida não corresponde aos metadados do repositório."
        );
        Ok(signer)
    }
}

// Read enriched records first: serde ignores unknown fields in legacy identities.
#[derive(Deserialize)]
#[serde(untagged)]
enum StoredRepository {
    Sealed(SealedRepository),
    Managed(RepositoryKey),
    Legacy(RepoIdentity),
}

pub fn protect_repository(path: &Path, password: &[u8]) -> anyhow::Result<()> {
    let StoredRepository::Legacy(identity) = fsutil::read_private_json(path)? else {
        anyhow::bail!("Este repositório já usa uma chave protegida ou derivada do perfil.");
    };
    crate::naming::validate_secret_identity(&identity)?;
    fsutil::atomic_write(path, &seal_repository(&identity, password)?)
}

pub fn read_public_identity(path: &Path) -> anyhow::Result<RepoIdentity> {
    let identity: RepoIdentity = fsutil::read_private_json(path)?;
    if identity.private_key_hex.is_some() {
        crate::naming::validate_secret_identity(&identity)?;
    }
    Ok(identity.public_identity())
}

pub fn read_signer(path: &Path) -> anyhow::Result<RepoIdentity> {
    match fsutil::read_private_json(path)? {
        StoredRepository::Sealed(key) => key.signer(),
        StoredRepository::Managed(key) => key.signer(),
        StoredRepository::Legacy(identity) => {
            crate::naming::validate_secret_identity(&identity)?;
            Ok(identity)
        }
    }
}
