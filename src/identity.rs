use data_encoding::BASE32_NOPAD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// `CHECKSUM_DOMAIN` para derivação do endereço estilo Tor.
const CHECKSUM_DOMAIN: &[u8] = b".p2pgit checksum";

#[derive(Serialize, Deserialize, Clone, ZeroizeOnDrop)]
pub struct RepoIdentity {
    pub public_key_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key_hex: Option<String>, // Presente apenas no formato legado persistido.
    #[serde(skip)]
    signer: Option<SigningKey>,
    pub onion_like_address: String,
    pub alias: Option<String>,
}

impl fmt::Debug for RepoIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RepoIdentity")
            .field("public_key_hex", &self.public_key_hex)
            .field(
                "private_key_hex",
                &self.private_key_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .field("onion_like_address", &self.onion_like_address)
            .field("alias", &self.alias)
            .finish_non_exhaustive()
    }
}

impl RepoIdentity {
    pub fn public_identity(&self) -> Self {
        Self {
            public_key_hex: self.public_key_hex.clone(),
            private_key_hex: None,
            signer: None,
            onion_like_address: self.onion_like_address.clone(),
            alias: self.alias.clone(),
        }
    }

    pub fn signing_seed(&self) -> anyhow::Result<Zeroizing<[u8; 32]>> {
        if let Some(signer) = &self.signer {
            let mut seed = Zeroizing::new([0; 32]);
            seed.copy_from_slice(signer.as_bytes());
            return Ok(seed);
        }
        let encoded = self.private_key_hex.as_ref().ok_or_else(|| {
            anyhow::anyhow!("Chave privada ausente! Você só pode criar um Fork ou PR.")
        })?;
        let mut seed = Zeroizing::new([0; 32]);
        hex::decode_to_slice(encoded, seed.as_mut())
            .map_err(|_| anyhow::anyhow!("Chave privada inválida"))?;
        Ok(seed)
    }

    /// Cria um novo par de chaves e gera o endereço estilo Tor.
    pub fn generate(alias: Option<String>) -> Self {
        let mut csprng = rng();
        let signing_key = SigningKey::generate(&mut csprng);
        let verifying_key = signing_key.verifying_key();

        let address = Self::derive_tor_address(&verifying_key);
        let private_key_hex = hex::encode(signing_key.as_bytes());

        Self {
            public_key_hex: hex::encode(verifying_key.to_bytes()),
            private_key_hex: Some(private_key_hex),
            signer: None,
            onion_like_address: address,
            alias,
        }
    }

    /// Cria uma identidade a partir de uma seed de assinatura de 32 bytes.
    pub fn from_seed(seed: &[u8; 32], alias: Option<String>) -> Self {
        let signing_key = SigningKey::from_bytes(seed);
        let verifying_key = signing_key.verifying_key();
        let address = Self::derive_tor_address(&verifying_key);
        Self {
            public_key_hex: hex::encode(verifying_key.to_bytes()),
            private_key_hex: None,
            signer: Some(signing_key),
            onion_like_address: address,
            alias,
        }
    }

    pub fn into_transient_signer(mut self) -> anyhow::Result<Self> {
        if self.signer.is_none() {
            let seed = self.signing_seed()?;
            self.signer = Some(SigningKey::from_bytes(&seed));
            self.private_key_hex.zeroize();
        }
        Ok(self)
    }

    /// Deriva endereço estilo Tor v3: BASE32(PUBKEY + CHECKSUM + VERSION) + ".p2pgit".
    pub fn derive_tor_address(pub_key: &VerifyingKey) -> String {
        let pub_bytes = pub_key.to_bytes();

        let mut hasher = Sha256::new();
        hasher.update(CHECKSUM_DOMAIN);
        hasher.update(pub_bytes);
        let hash = hasher.finalize();

        let mut raw_addr = Vec::with_capacity(35);
        raw_addr.extend_from_slice(&pub_bytes);
        raw_addr.extend_from_slice(&hash[..2]); // 2 bytes de checksum
        raw_addr.push(0x03); // Versão 3

        let encoded = BASE32_NOPAD.encode(&raw_addr).to_lowercase();
        format!("{encoded}.p2pgit")
    }

    /// Reconstroi a chave pública a partir do endereço (valida checksum e versão).
    /// O sufixo `.p2pgit` é aceito case-insensitive; a forma canônica usa minúsculas.
    pub fn verify_address(address: &str) -> anyhow::Result<VerifyingKey> {
        let suffix = ".p2pgit";
        if address.len() < suffix.len()
            || !address[address.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
        {
            anyhow::bail!("Endereço deve terminar em '{suffix}'");
        }
        let body = &address[..address.len() - suffix.len()];

        let raw = BASE32_NOPAD
            .decode(body.to_uppercase().as_bytes())
            .map_err(|e| anyhow::anyhow!("Endereço Base32 inválido: {e}"))?;

        if raw.len() != 35 {
            anyhow::bail!("Endereço com tamanho inválido ({} bytes)", raw.len());
        }
        if raw[34] != 0x03 {
            anyhow::bail!("Versão de endereço desconhecida: {:#x}", raw[34]);
        }

        let pub_arr: [u8; 32] = raw[..32]
            .try_into()
            .map_err(|_| anyhow::anyhow!("Chave pública inválida no endereço"))?;

        let mut hasher = Sha256::new();
        hasher.update(CHECKSUM_DOMAIN);
        hasher.update(pub_arr);
        let hash = hasher.finalize();

        if hash[0] != raw[32] || hash[1] != raw[33] {
            anyhow::bail!("Checksum do endereço não confere");
        }

        let key = VerifyingKey::from_bytes(&pub_arr)
            .map_err(|e| anyhow::anyhow!("Chave pública inválida: {e}"))?;
        if key.is_weak() {
            anyhow::bail!("Chave pública fraca (ordem pequena) não é permitida");
        }
        Ok(key)
    }

    /// Forma canônica de um endereço `.p2pgit`: Base32 minúsculo + sufixo `.p2pgit`.
    pub fn canonical_address(address: &str) -> anyhow::Result<String> {
        Ok(Self::derive_tor_address(&Self::verify_address(address)?))
    }

    /// Assina o hash de um commit (apenas quem tem a chave privada consegue).
    pub fn sign_data(&self, data: &[u8]) -> anyhow::Result<String> {
        if let Some(signer) = &self.signer {
            return Ok(hex::encode(signer.sign(data).to_bytes()));
        }
        let seed = self.signing_seed()?;
        let signing_key = SigningKey::from_bytes(&seed);
        drop(seed);
        let signature: Signature = signing_key.sign(data);
        Ok(hex::encode(signature.to_bytes()))
    }

    /// Verifica se um commit realmente pertence ao dono do endereço.
    pub fn verify_signature(pub_hex: &str, data: &[u8], sig_hex: &str) -> bool {
        let Ok(pub_bytes) = hex::decode(pub_hex) else {
            return false;
        };
        let Ok(pub_arr) = <[u8; 32]>::try_from(pub_bytes.as_slice()) else {
            return false;
        };
        let Ok(verifying_key) = VerifyingKey::from_bytes(&pub_arr) else {
            return false;
        };

        let Ok(sig_bytes) = hex::decode(sig_hex) else {
            return false;
        };
        let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else {
            return false;
        };
        let signature = Signature::from_bytes(&sig_arr);

        if verifying_key.is_weak() {
            return false;
        }

        verifying_key.verify_strict(data, &signature).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_sign_and_verify() {
        let id = RepoIdentity::generate(Some("teste".into()));
        assert!(id.onion_like_address.ends_with(".p2pgit"));
        let msg = b"mensagem de teste";
        let sig = id.sign_data(msg).unwrap();
        assert!(RepoIdentity::verify_signature(
            &id.public_key_hex,
            msg,
            &sig
        ));
        assert!(!RepoIdentity::verify_signature(
            &id.public_key_hex,
            b"outro",
            &sig
        ));
    }

    #[test]
    fn address_roundtrip() {
        let id = RepoIdentity::generate(None);
        let key = RepoIdentity::verify_address(&id.onion_like_address).unwrap();
        assert_eq!(hex::encode(key.to_bytes()), id.public_key_hex);
    }

    #[test]
    fn from_seed_is_deterministic() {
        let seed = [0x42; 32];
        let a = RepoIdentity::from_seed(&seed, None);
        let b = RepoIdentity::from_seed(&seed, None);
        assert_eq!(a.onion_like_address, b.onion_like_address);
        assert_eq!(a.public_key_hex, b.public_key_hex);
    }

    #[test]
    fn transient_signer_never_encodes_its_seed_in_the_identity() {
        let seed = [0xAA; 32];
        let identity = RepoIdentity::from_seed(&seed, None);
        let signature = identity.sign_data(b"disposable test").unwrap();
        assert!(RepoIdentity::verify_signature(
            &identity.public_key_hex,
            b"disposable test",
            &signature
        ));
        let wire = serde_json::to_string(&identity).unwrap();
        assert!(!wire.contains("private_key_hex"));
        assert!(!wire.contains(&hex::encode(seed)));
        assert!(identity
            .public_identity()
            .sign_data(b"disposable test")
            .is_err());
    }

    #[test]
    fn loaded_signer_discards_legacy_hex_after_conversion() {
        let stored = RepoIdentity::generate(None);
        let message = b"disposable test";
        let signature = stored.sign_data(message).unwrap();
        let loaded = stored.into_transient_signer().unwrap();
        assert!(loaded.private_key_hex.is_none());
        assert_eq!(loaded.sign_data(message).unwrap(), signature);
    }
}
