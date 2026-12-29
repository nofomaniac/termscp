//! `crypto` provides utilities for encrypting and decrypting strings.
//!
//! New data is always encrypted with the `v2` format: AES-256-GCM with a key derived
//! from the base key via HKDF-SHA256. The output is `v2:` followed by the Base64 of
//! `nonce || ciphertext`.
//!
//! Older formats are still decrypted, so that existing bookmarks keep working:
//!
//! - AES-128-GCM with an MD5-derived key (Base64 of `nonce || ciphertext`, no prefix);
//! - AES-128-CBC with an MD5-derived key and a zero IV, as produced by `magic-crypt`.
//!
//! Callers should re-encrypt data in a legacy format (see [`SecretFormat::is_legacy`]).

use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockModeDecrypt, KeyIvInit};
use aes_gcm::aead::{Aead, Generate, Nonce};
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use hkdf::Hkdf;
use md5::{Digest, Md5};
use sha2::Sha256;

/// Nonce length for AES-GCM (96 bits).
const GCM_NONCE_LEN: usize = 12;
/// Prefix of the `v2` format
const V2_PREFIX: &str = "v2:";
/// HKDF `info` used to derive the `v2` key; binds the key to its purpose
const V2_HKDF_INFO: &[u8] = b"termscp/bookmarks/v2/aes-256-gcm";

/// Format of an encrypted secret
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretFormat {
    /// `v2:` AES-256-GCM with HKDF-SHA256 key derivation
    V2,
    /// AES-128-GCM with MD5 key derivation
    LegacyGcm,
    /// AES-128-CBC with MD5 key derivation and zero IV (`magic-crypt`)
    LegacyCbc,
}

impl SecretFormat {
    /// Returns whether the secret should be re-encrypted with the current format
    pub fn is_legacy(self) -> bool {
        self != Self::V2
    }
}

/// Encrypt a string with the current format (`v2`: AES-256-GCM, HKDF-SHA256 derived key).
/// The output is `v2:` followed by the standard Base64 encoding of `nonce || ciphertext`.
pub fn encrypt(key: &str, input: &str) -> Result<String, CryptoError> {
    let derived = derive_v2_key(key)?;
    let cipher = Aes256Gcm::new(&derived.into());
    let nonce_bytes = Nonce::<Aes256Gcm>::generate();
    let ciphertext = cipher
        .encrypt(&nonce_bytes, input.as_bytes())
        .map_err(|_| CryptoError::AesGcm)?;

    let mut combined = Vec::with_capacity(GCM_NONCE_LEN + ciphertext.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ciphertext);

    Ok(format!("{V2_PREFIX}{}", B64.encode(combined)))
}

/// Decrypt a secret, returning the plaintext and the format it was encrypted with.
///
/// Secrets with the `v2:` prefix are decrypted only as `v2`. Other secrets are tried
/// first as legacy AES-128-GCM and then as legacy AES-128-CBC (`magic-crypt`).
pub fn decrypt(key: &str, secret: &str) -> Result<(String, SecretFormat), CryptoError> {
    if let Some(payload) = secret.strip_prefix(V2_PREFIX) {
        return decrypt_v2(key, payload).map(|plain| (plain, SecretFormat::V2));
    }
    // Try legacy AES-128-GCM first
    if let Ok(plaintext) = decrypt_legacy_gcm(key, secret) {
        return Ok((plaintext, SecretFormat::LegacyGcm));
    }
    // Fall back to legacy AES-128-CBC (magic-crypt compat)
    decrypt_legacy_cbc(key, secret).map(|plain| (plain, SecretFormat::LegacyCbc))
}

/// AES-256-GCM decryption of the `v2` payload (Base64 of `nonce || ciphertext`).
fn decrypt_v2(key: &str, payload: &str) -> Result<String, CryptoError> {
    let raw = B64.decode(payload)?;
    if raw.len() < GCM_NONCE_LEN {
        return Err(CryptoError::InvalidData);
    }
    let (nonce_bytes, ciphertext) = raw.split_at(GCM_NONCE_LEN);
    let nonce = Nonce::<Aes256Gcm>::try_from(nonce_bytes).map_err(|_| CryptoError::InvalidData)?;
    let derived = derive_v2_key(key)?;
    let cipher = Aes256Gcm::new(&derived.into());
    let plaintext = cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|_| CryptoError::AesGcm)?;
    String::from_utf8(plaintext).map_err(|_| CryptoError::InvalidData)
}

/// Legacy AES-128-GCM decryption. Expects `nonce (12 bytes) || ciphertext` in the
/// Base64-decoded payload.
fn decrypt_legacy_gcm(key: &str, secret: &str) -> Result<String, CryptoError> {
    let raw = B64.decode(secret)?;
    if raw.len() < GCM_NONCE_LEN {
        return Err(CryptoError::InvalidData);
    }
    let (nonce_bytes, ciphertext) = raw.split_at(GCM_NONCE_LEN);
    let nonce = Nonce::<Aes128Gcm>::try_from(nonce_bytes).map_err(|_| CryptoError::InvalidData)?;
    let derived = derive_legacy_key(key);
    let cipher = Aes128Gcm::new(&derived.into());
    let plaintext = cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|_| CryptoError::AesGcm)?;
    String::from_utf8(plaintext).map_err(|_| CryptoError::InvalidData)
}

/// Legacy AES-128-CBC decryption compatible with `magic-crypt` v4.
/// Key is derived via MD5; IV is 16 zero bytes; padding is PKCS7.
fn decrypt_legacy_cbc(key: &str, secret: &str) -> Result<String, CryptoError> {
    type CbcDec = cbc::Decryptor<aes::Aes128>;

    let key_bytes = derive_legacy_key(key);
    let iv = [0u8; 16];
    let raw = B64.decode(secret)?;
    let decryptor = CbcDec::new(&key_bytes.into(), &iv.into());
    let plaintext = decryptor
        .decrypt_padded_vec::<Pkcs7>(&raw)
        .map_err(|_| CryptoError::InvalidData)?;
    String::from_utf8(plaintext).map_err(|_| CryptoError::InvalidData)
}

/// Derive the 256-bit `v2` key from the base key with HKDF-SHA256.
fn derive_v2_key(key: &str) -> Result<[u8; 32], CryptoError> {
    let hk = Hkdf::<Sha256>::new(None, key.as_bytes());
    let mut out = [0u8; 32];
    hk.expand(V2_HKDF_INFO, &mut out)
        .map_err(|_| CryptoError::KeyDerivation)?;
    Ok(out)
}

/// Derive the 128-bit legacy key by hashing the input with MD5.
fn derive_legacy_key(key: &str) -> [u8; 16] {
    Md5::digest(key.as_bytes()).into()
}

/// Errors that can occur during crypto operations.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("AES-GCM decryption failed")]
    AesGcm,
    #[error("invalid encrypted data")]
    InvalidData,
    #[error("key derivation failed")]
    KeyDerivation,
}

#[cfg(test)]
pub(crate) mod test_utils {
    use super::*;

    /// Encrypt with the legacy AES-128-GCM format (as termscp did before `v2`)
    pub fn encrypt_legacy_gcm(key: &str, input: &str) -> String {
        let cipher = Aes128Gcm::new(&derive_legacy_key(key).into());
        let nonce = Nonce::<Aes128Gcm>::generate();
        let ciphertext = cipher.encrypt(&nonce, input.as_bytes()).unwrap();
        let mut combined = nonce.to_vec();
        combined.extend_from_slice(&ciphertext);
        B64.encode(combined)
    }
}

#[cfg(test)]
mod tests {
    use pretty_assertions::assert_eq;

    use super::test_utils::encrypt_legacy_gcm;
    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let key = "MYSUPERSECRETKEY";
        let input = "Hello world!";
        let secret = encrypt(key, input).unwrap();
        assert!(secret.starts_with("v2:"));
        let (decrypted, format) = decrypt(key, &secret).unwrap();
        assert_eq!(decrypted, input);
        assert_eq!(format, SecretFormat::V2);
        assert!(!format.is_legacy());
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip_unicode_and_empty() {
        let key = "MYSUPERSECRETKEY";
        for input in ["", "Супер-Секрет 🔑", "a:b@c"] {
            let secret = encrypt(key, input).unwrap();
            assert_eq!(decrypt(key, &secret).unwrap().0, input);
        }
    }

    #[test]
    fn test_decrypt_legacy_magic_crypt_ciphertext() {
        // This ciphertext was produced by magic-crypt v4:
        //   new_magic_crypt!("MYSUPERSECRETKEY", 128).encrypt_str_to_base64("Hello world!")
        let key = "MYSUPERSECRETKEY";
        let legacy_secret = "z4Z6LpcpYqBW4+bkIok+5A==";
        let (decrypted, format) = decrypt(key, legacy_secret).unwrap();
        assert_eq!(decrypted, "Hello world!");
        assert_eq!(format, SecretFormat::LegacyCbc);
        assert!(format.is_legacy());
    }

    #[test]
    fn test_decrypt_legacy_gcm_ciphertext() {
        let key = "MYSUPERSECRETKEY";
        let secret = encrypt_legacy_gcm(key, "Hello world!");
        let (decrypted, format) = decrypt(key, &secret).unwrap();
        assert_eq!(decrypted, "Hello world!");
        assert_eq!(format, SecretFormat::LegacyGcm);
        assert!(format.is_legacy());
    }

    #[test]
    fn test_different_encryptions_produce_different_ciphertexts() {
        let key = "MYSUPERSECRETKEY";
        let input = "Hello world!";
        let secret1 = encrypt(key, input).unwrap();
        let secret2 = encrypt(key, input).unwrap();
        // Due to random nonces, ciphertexts must differ
        assert_ne!(secret1, secret2);
        // But both decrypt to the same plaintext
        assert_eq!(decrypt(key, &secret1).unwrap().0, input);
        assert_eq!(decrypt(key, &secret2).unwrap().0, input);
    }

    #[test]
    fn test_wrong_key_fails() {
        let secret = encrypt("correct-key", "sensitive data").unwrap();
        assert!(decrypt("wrong-key", &secret).is_err());
        let legacy = encrypt_legacy_gcm("correct-key", "sensitive data");
        assert!(decrypt("wrong-key", &legacy).is_err());
    }

    #[test]
    fn test_tampered_v2_fails() {
        let key = "MYSUPERSECRETKEY";
        let secret = encrypt(key, "sensitive data").unwrap();
        let mut raw = B64.decode(secret.strip_prefix(V2_PREFIX).unwrap()).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let tampered = format!("{V2_PREFIX}{}", B64.encode(raw));
        assert!(decrypt(key, &tampered).is_err());
    }

    #[test]
    fn test_v2_does_not_fall_back_to_legacy() {
        // A `v2:` secret which is not valid must not be tried with the legacy formats
        assert!(decrypt("MYSUPERSECRETKEY", "v2:z4Z6LpcpYqBW4+bkIok+5A==").is_err());
        assert!(decrypt("MYSUPERSECRETKEY", "v2:").is_err());
    }

    #[test]
    fn test_invalid_base64_fails() {
        assert!(decrypt("key", "not-valid-base64!!!").is_err());
        assert!(decrypt("key", "v2:not-valid-base64!!!").is_err());
    }
}
