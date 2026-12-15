//! Signatures, random tokens and token hashing.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::WireError;

/// Base64url without padding, used for every binary value on the wire.
pub fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode<const N: usize>(value: &str) -> Result<[u8; N], WireError> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| WireError::Encoding)?
        .try_into()
        .map_err(|_| WireError::Encoding)
}

/// 32 bytes from the OS: a private key seed, chain token or API key secret.
pub fn random_secret() -> Result<[u8; 32], WireError> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| WireError::Random)?;
    Ok(bytes)
}

pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

pub fn sign(seed: &[u8; 32], message: &[u8]) -> String {
    encode(&SigningKey::from_bytes(seed).sign(message).to_bytes())
}

/// Strict verification: also rejects weak public keys and malleable signatures.
pub fn verify(pubkey: &[u8; 32], message: &[u8], signature: &str) -> Result<(), WireError> {
    let signature = Signature::from_bytes(&decode::<64>(signature)?);
    VerifyingKey::from_bytes(pubkey)
        .and_then(|key| key.verify_strict(message, &signature))
        .map_err(|_| WireError::BadSignature)
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub fn hash_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_round_trip_and_tampering() {
        let seed = random_secret().unwrap();
        let signature = sign(&seed, b"message");
        let key = public_key(&seed);
        assert_eq!(verify(&key, b"message", &signature), Ok(()));
        assert_eq!(
            verify(&key, b"messagf", &signature),
            Err(WireError::BadSignature)
        );
        let other = public_key(&random_secret().unwrap());
        assert!(verify(&other, b"message", &signature).is_err());
    }

    #[test]
    fn decode_requires_exact_length() {
        assert_eq!(decode::<32>(&encode(&[7; 32])), Ok([7; 32]));
        assert_eq!(decode::<32>(&encode(&[7; 31])), Err(WireError::Encoding));
        assert_eq!(decode::<32>("not base64!"), Err(WireError::Encoding));
    }
}
