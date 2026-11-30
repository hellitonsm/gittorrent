//! One local master key, separate signing addresses for its repositories.
use crate::{fsutil, identity::RepoIdentity};
use anyhow::{ensure, Context};
use rand::{rng, Rng};
use ring::{aead, hmac, pbkdf2};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, IsTerminal, Read, Write},
    num::NonZeroU32,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const AAD: &[u8] = b"p2pgit desktop profile v1";
const ROUNDS: u32 = 600_000;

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
    let home = std::env::home_dir().context("Diretório pessoal indisponível")?;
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
        NonZeroU32::new(ROUNDS).unwrap(),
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
    let path = profile_path()?;
    let parent = path.parent().unwrap();
    ensure!(
        !path.try_exists()?,
        "Já existe uma chave principal nesta máquina."
    );
    fsutil::restrict_directory(parent)?;
    let seed = Zeroizing::new(random());
    let vault = if encrypt {
        Vault::seal(&seed, &password()?)?
    } else {
        Vault::Plain { seed: *seed }
    };
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    fsutil::restrict_owner_readwrite(tmp.path())?;
    serde_json::to_writer(&mut tmp, &vault)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(&path)?;
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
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
        RepoIdentity::from_seed(tag.as_ref().try_into().unwrap(), None)
    }

    pub fn new() -> anyhow::Result<Self> {
        let id = random();
        let mut public = Self::derive(&*unlock()?, &id);
        public.private_key_hex = None;
        Ok(Self {
            profile_key_id: id,
            public,
        })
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
        Stored::Legacy(identity) => Ok(identity),
    }
}
