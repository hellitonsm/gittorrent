//! One local master key, separate signing addresses for its repositories.
use crate::{fsutil, identity::RepoIdentity};
use anyhow::{ensure, Context};
use rand::{rng, Rng};
use ring::{aead, hmac, pbkdf2};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::fs;
use std::{
    io::{self, IsTerminal, Read, Write},
    num::NonZeroU32,
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

const AAD: &[u8] = b"p2pgit desktop profile v1";
const ROUNDS: u32 = 600_000;
const ROUNDS_NONZERO: NonZeroU32 = match NonZeroU32::new(ROUNDS) {
    Some(value) => value,
    None => panic!("ROUNDS must be nonzero"),
};

#[derive(Serialize, Deserialize)]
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

fn password() -> anyhow::Result<Zeroizing<Vec<u8>>> {
    ensure!(
        !io::stdin().is_terminal(),
        "Desbloqueie a chave na interface gráfica ou forneça a senha pela entrada padrão."
    );
    let mut bytes = Zeroizing::new(Vec::new());
    io::stdin().take(4097).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 4096, "Senha muito longa");
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    ensure!(!bytes.is_empty(), "A chave local exige uma senha.");
    Ok(bytes)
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
    fn seal(seed: &[u8; 32], password: &[u8]) -> anyhow::Result<Self> {
        let salt = random();
        let nonce = random();
        let mut ciphertext = seed.to_vec();
        cipher(password, &salt)?
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(AAD),
                &mut ciphertext,
            )
            .map_err(|_| anyhow::anyhow!("Falha ao proteger a chave"))?;
        Ok(Self::Encrypted {
            salt,
            nonce,
            ciphertext,
        })
    }

    fn open(self) -> anyhow::Result<Zeroizing<[u8; 32]>> {
        match self {
            Self::Plain { seed } => Ok(Zeroizing::new(seed)),
            Self::Encrypted {
                salt,
                nonce,
                ciphertext,
            } => {
                let mut buffer = Zeroizing::new(ciphertext);
                let bytes = cipher(&password()?, &salt)?
                    .open_in_place(
                        aead::Nonce::assume_unique_for_key(nonce),
                        aead::Aad::from(AAD),
                        &mut buffer,
                    )
                    .map_err(|_| {
                        anyhow::anyhow!("Senha incorreta ou arquivo de chave danificado.")
                    })?;
                Ok(Zeroizing::new(bytes.try_into()?))
            }
        }
    }
}

pub fn create(encrypt: bool) -> anyhow::Result<()> {
    let key = Zeroizing::new(random());
    let password = if encrypt { Some(password()?) } else { None };
    persist(&key, password.as_deref().map(Vec::as_slice))
}

fn persist(key: &[u8; 32], password: Option<&[u8]>) -> anyhow::Result<()> {
    let path = profile_path()?;
    fsutil::restrict_directory(path.parent().unwrap())?;
    let vault = match password {
        Some(password) => {
            ensure!(
                !password.is_empty(),
                "Informe uma senha ou desative a criptografia."
            );
            ensure!(
                password.len() <= 4096 && !password.ends_with(b"\n"),
                "A senha deve ter até 4096 bytes e não pode terminar com uma quebra de linha."
            );
            Vault::seal(key, password)?
        }
        None => Vault::Plain { seed: *key },
    };
    let mut serialized = Zeroizing::new(serde_json::to_vec_pretty(&vault)?);
    private_export(&path, &serialized)?;
    serialized.zeroize();
    Ok(())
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
    let mut bytes = Zeroizing::new(Vec::new());
    io::stdin().take(8193).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= 8192,
        "Dados de recuperação excedem o limite."
    );
    serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("Dados de recuperação inválidos."))
}

fn print_words(key: &[u8; 32]) -> anyhow::Result<()> {
    #[derive(Serialize)]
    struct Words<'a> {
        mnemonic: &'a str,
    }

    let phrase = crate::mnemonic::encode(key);
    // This explicit private command is consumed through a pipe by the GUI.
    // Do not use tracing or include its output in the activity log.
    let json = Zeroizing::new(serde_json::to_vec(&Words { mnemonic: &phrase })?);
    io::stdout().write_all(&json)?;
    Ok(())
}

pub fn generate_words() -> anyhow::Result<()> {
    print_words(&Zeroizing::new(random()))
}

pub fn restore() -> anyhow::Result<()> {
    let input = recovery_input()?;
    let key = crate::mnemonic::decode(&input.mnemonic)?;
    persist(&key, input.password.as_deref().map(str::as_bytes))
}

pub fn check_words() -> anyhow::Result<()> {
    let input = recovery_input()?;
    print_words(&*crate::mnemonic::decode(&input.mnemonic)?)
}

pub fn show_words() -> anyhow::Result<()> {
    print_words(&*unlock()?)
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
    private_export(path, &Zeroizing::new(serde_json::to_vec_pretty(&vault)?))
}

pub fn save_words(path: &Path) -> anyhow::Result<()> {
    backup_destination(path)?;
    let input = recovery_input()?;
    let key = crate::mnemonic::decode(&input.mnemonic)?;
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
        .open()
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
        let mut seed = [0u8; 32];
        seed.copy_from_slice(tag.as_ref());
        RepoIdentity::from_seed(seed, None)
    }

    pub fn new_with_signer() -> anyhow::Result<(Self, RepoIdentity)> {
        let id = random();
        let signer = Self::derive(&*unlock()?, &id);
        let mut public = signer.clone();
        public.private_key_hex = None;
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

pub fn read_signer(path: &Path) -> anyhow::Result<RepoIdentity> {
    // Read managed records first: serde ignores unknown fields in legacy identities.
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Stored {
        Managed(RepositoryKey),
        Legacy(RepoIdentity),
    }
    match fsutil::read_private_json(path)? {
        Stored::Managed(key) => key.signer(),
        Stored::Legacy(identity) => {
            crate::naming::validate_secret_identity(&identity)?;
            Ok(identity)
        }
    }
}
