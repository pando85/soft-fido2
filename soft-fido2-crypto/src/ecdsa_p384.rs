//! ECDSA P-384 / SHA-384 for ES384 and ESP384.
//! WebAuthn signatures use ASN.1 DER, not COSE's raw r || s encoding.

extern crate alloc;

use alloc::vec::Vec;
use p384::ecdsa::signature::{Signer, Verifier};
use p384::ecdsa::{Signature, SigningKey, VerifyingKey};
use rand::{TryRng, rngs::SysRng};
use zeroize::Zeroizing;

use crate::{CryptoError, Result};

/// Generate an unbiased nonzero scalar by rejection sampling from the OS CSPRNG.
/// An RNG failure is propagated instead of panicking.
pub fn generate_keypair() -> Result<(Zeroizing<[u8; 48]>, Vec<u8>)> {
    let mut scalar = Zeroizing::new([0u8; 48]);
    loop {
        SysRng
            .try_fill_bytes(&mut *scalar)
            .map_err(|_| CryptoError::InvalidPrivateKey)?;
        if let Ok(key) = SigningKey::from_bytes((&*scalar).into()) {
            let public = key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
            return Ok((scalar, public));
        }
    }
}

/// Validate the uncompressed SEC1 P-384 point.
pub fn valid_public_key(public: &[u8]) -> bool {
    public.len() == 97 && public[0] == 4 && VerifyingKey::from_sec1_bytes(public).is_ok()
}

/// Validate a serialized 48-byte nonzero scalar before importing a credential.
pub fn valid_private_key(private: &[u8]) -> bool {
    let Ok(bytes) = <&[u8; 48]>::try_from(private) else {
        return false;
    };
    SigningKey::from_bytes(bytes.into()).is_ok()
}

/// Sign the exact WebAuthn message using ECDSA with SHA-384.
pub fn sign(private: &[u8; 48], message: &[u8]) -> Result<Vec<u8>> {
    let key = SigningKey::from_bytes(private.into()).map_err(|_| CryptoError::InvalidPrivateKey)?;
    let signature: Signature = key.sign(message);
    Ok(signature.to_der().to_bytes().to_vec())
}

/// Verify an ASN.1 DER encoded ECDSA P-384 signature.
pub fn verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    if !valid_public_key(public) {
        return Err(CryptoError::InvalidPublicKey);
    }
    let key = VerifyingKey::from_sec1_bytes(public).map_err(|_| CryptoError::InvalidPublicKey)?;
    let signature = Signature::from_der(signature).map_err(|_| CryptoError::InvalidSignature)?;
    key.verify(message, &signature)
        .map_err(|_| CryptoError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p384_roundtrip_and_negative_cases() {
        let (private, public) = generate_keypair().unwrap();
        assert!(valid_public_key(&public));
        assert!(valid_private_key(&private[..]));
        assert!(!valid_private_key(&[0; 48]));
        assert!(!valid_private_key(&[255; 48]));
        assert!(!valid_private_key(&[1; 32]));
        let signature = sign(&private, b"message").unwrap();
        verify(&public, b"message", &signature).unwrap();
        assert!(verify(&public, b"wrong", &signature).is_err());
        assert!(verify(&public, b"message", &signature[..signature.len() - 1]).is_err());
        assert!(sign(&[0; 48], b"message").is_err());
        assert!(sign(&[255; 48], b"message").is_err());
        let (_, other) = generate_keypair().unwrap();
        assert!(verify(&other, b"message", &signature).is_err());
    }
}
