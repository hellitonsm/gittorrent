//! BIP-39's 256-bit entropy encoding (24 English words + 8 checksum bits).
//! The encoded entropy is the existing `GitTorrent` master key. This does not use
//! the separate BIP-39 wallet-seed derivation or an additional passphrase.
//! Word list: <https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt>
use anyhow::ensure;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const WORDS: &str = include_str!("data/bip39-english.txt");

pub fn encode(key: &[u8; 32]) -> Zeroizing<String> {
    let words: Vec<_> = WORDS.lines().collect();
    let mut bits = Zeroizing::new([0u8; 33]);
    bits[..32].copy_from_slice(key);
    bits[32] = Sha256::digest(key)[0];
    let mut phrase = Zeroizing::new(String::with_capacity(24 * 9));
    for word in 0..24 {
        let mut index = 0usize;
        for offset in 0..11 {
            let bit = word * 11 + offset;
            index = (index << 1) | usize::from((bits[bit / 8] >> (7 - bit % 8)) & 1);
        }
        if word > 0 {
            phrase.push(' ');
        }
        phrase.push_str(words[index]);
    }
    phrase
}

pub fn decode(phrase: &str) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let dictionary: Vec<_> = WORDS.lines().collect();
    let words: Vec<_> = phrase.split_whitespace().collect();
    ensure!(
        words.len() == 24,
        "Informe as 24 palavras de recuperação, na ordem original."
    );
    let mut bits = Zeroizing::new([0u8; 33]);
    for (word, text) in words.iter().enumerate() {
        // Never put an unknown secret word in diagnostics or application logs.
        let lower = Zeroizing::new(text.to_ascii_lowercase());
        let index = dictionary.binary_search(&lower.as_str()).map_err(|_| {
            anyhow::anyhow!("Palavra de recuperação inválida na posição {}.", word + 1)
        })?;
        for offset in 0..11 {
            let bit = word * 11 + offset;
            let value = u8::try_from((index >> (10 - offset)) & 1)?;
            bits[bit / 8] |= value << (7 - bit % 8);
        }
    }
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&bits[..32]);
    ensure!(
        Sha256::digest(key.as_ref())[0] == bits[32],
        "A verificação das palavras falhou. Confira a ordem e a grafia."
    );
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matches_bip39_256_bit_vectors() {
        let zero = format!("{}art", "abandon ".repeat(23));
        let ones = format!("{}vote", "zoo ".repeat(23));
        for (key, expected) in [([0u8; 32], zero), ([255u8; 32], ones)] {
            assert_eq!(encode(&key).as_str(), expected);
            assert_eq!(*decode(&expected).unwrap(), key);
        }
        assert_eq!(WORDS.lines().count(), 2048);
        assert!(WORDS
            .lines()
            .collect::<Vec<_>>()
            .windows(2)
            .all(|pair| pair[0] < pair[1]));
    }
    #[test]
    fn rejects_wrong_length_unknown_words_and_bad_checksum() {
        assert!(decode("abandon").is_err());
        assert!(decode(&"abandon ".repeat(24)).is_err());
        assert!(decode(&"not-a-word ".repeat(24)).is_err());
        let phrase = encode(&[42u8; 32]);
        assert_eq!(*decode(&phrase.to_ascii_uppercase()).unwrap(), [42u8; 32]);
    }
}
