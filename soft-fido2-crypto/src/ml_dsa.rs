//! Experimental FIPS 204 pure ML-DSA primitives.
//!
//! Not enabled by default or advertised by CTAP. The upstream implementation
//! has not completed an independent audit; interoperability and security review
//! are required before enabling credential generation.

extern crate alloc;

use alloc::vec::Vec;
use ml_dsa::{
    EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, MlDsa65, Seed, Signature, VerifyingKey,
};
use rand::{TryRng, rngs::SysRng};
use zeroize::Zeroizing;

use crate::{CryptoError, Result};

/// Initial supported parameter sets. ML-DSA-87 is deferred to transport review.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParameterSet {
    MlDsa44,
    MlDsa65,
}

impl ParameterSet {
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
        }
    }

    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
        }
    }
}

/// Generate a 32-byte seed using the OS CSPRNG; propagate RNG failures.
pub fn generate_keypair(params: ParameterSet) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>)> {
    let mut seed = Zeroizing::new([0u8; 32]);
    SysRng
        .try_fill_bytes(&mut *seed)
        .map_err(|_| CryptoError::InvalidPrivateKey)?;
    let public = public_from_seed(params, &seed);
    Ok((seed, public))
}

/// Derive the FIPS 204 public key from a seed, using zeroized key material.
pub fn public_from_seed(params: ParameterSet, seed: &[u8; 32]) -> Vec<u8> {
    let seed = Zeroizing::new(Seed::from(*seed));
    match params {
        ParameterSet::MlDsa44 => ExpandedSigningKey::<MlDsa44>::from_seed(&seed)
            .verifying_key()
            .encode()
            .to_vec(),
        ParameterSet::MlDsa65 => ExpandedSigningKey::<MlDsa65>::from_seed(&seed)
            .verifying_key()
            .encode()
            .to_vec(),
    }
}

/// Randomized pure ML-DSA with empty context, over the supplied exact message.
pub fn sign(params: ParameterSet, seed: &[u8; 32], message: &[u8]) -> Result<Vec<u8>> {
    let seed = Zeroizing::new(Seed::from(*seed));
    match params {
        ParameterSet::MlDsa44 => ExpandedSigningKey::<MlDsa44>::from_seed(&seed)
            .sign_randomized(message, b"", &mut SysRng)
            .map(|sig| sig.encode().to_vec()),
        ParameterSet::MlDsa65 => ExpandedSigningKey::<MlDsa65>::from_seed(&seed)
            .sign_randomized(message, b"", &mut SysRng)
            .map(|sig| sig.encode().to_vec()),
    }
    .map_err(|_| CryptoError::InvalidSignature)
}

/// Verify a pure ML-DSA signature, rejecting malformed lengths/encodings.
pub fn verify(params: ParameterSet, public: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    macro_rules! verify_with {
        ($params:ty) => {{
            let key = EncodedVerifyingKey::<$params>::try_from(public)
                .map_err(|_| CryptoError::InvalidPublicKey)?;
            let signature = Signature::<$params>::try_from(signature)
                .map_err(|_| CryptoError::InvalidSignature)?;
            VerifyingKey::<$params>::decode(&key).verify_with_context(message, b"", &signature)
        }};
    }
    let valid = match params {
        ParameterSet::MlDsa44 => verify_with!(MlDsa44),
        ParameterSet::MlDsa65 => verify_with!(MlDsa65),
    };
    if valid {
        Ok(())
    } else {
        Err(CryptoError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn randomized_roundtrip_and_negative_cases() {
        for params in [ParameterSet::MlDsa44, ParameterSet::MlDsa65] {
            let (seed, public) = generate_keypair(params).unwrap();
            assert_eq!(public.len(), params.public_key_len());
            assert_eq!(public_from_seed(params, &seed), public);
            let message = b"WebAuthn signed message fixture";
            let sig = sign(params, &seed, message).unwrap();
            assert_eq!(sig.len(), params.signature_len());
            verify(params, &public, message, &sig).unwrap();
            assert!(verify(params, &public, b"wrong", &sig).is_err());
            assert!(verify(params, &public[..public.len() - 1], message, &sig).is_err());
            assert!(verify(params, &public, message, &sig[..sig.len() - 1]).is_err());
            let (_, wrong_key) = generate_keypair(params).unwrap();
            assert!(verify(params, &wrong_key, message, &sig).is_err());
        }
    }
}
