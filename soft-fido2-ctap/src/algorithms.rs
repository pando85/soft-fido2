//! Shared COSE algorithm identifiers, policy checks and public-key encoding.

use alloc::vec::Vec;

use crate::{
    cbor::MapBuilder,
    status::{Result, StatusCode},
};

/// Algorithms currently implemented by the software provider.
pub const ES256: i32 = -7;
pub const EDDSA: i32 = -8;
pub const ED25519: i32 = -19;
pub const ES384: i32 = -35;
pub const ESP384: i32 = -51;
/// RFC 9964 ML-DSA-44 identifier (experimental software support).
pub const ML_DSA_44: i32 = -48;
/// RFC 9964 ML-DSA-65 identifier (experimental software support).
pub const ML_DSA_65: i32 = -49;

/// Whether a COSE identifier has a built-in software implementation.
pub fn software_supports_algorithm(algorithm: i32) -> bool {
    matches!(algorithm, ES256 | EDDSA | ED25519 | ES384 | ESP384)
        || (cfg!(feature = "experimental-ml-dsa") && matches!(algorithm, ML_DSA_44 | ML_DSA_65))
}

/// Check configured registration policy, retaining the existing Ed25519 alias
/// interoperability only when at least one of its identifiers is enabled.
pub fn algorithm_enabled(allowed: &[i32], algorithm: i32) -> bool {
    allowed.contains(&algorithm)
        || (matches!(algorithm, EDDSA | ED25519)
            && allowed.iter().any(|a| matches!(*a, EDDSA | ED25519)))
}

/// Encode raw provider public key bytes as a canonical CTAP COSE_Key.
/// ECDSA uses uncompressed SEC1 points; Ed25519 and ML-DSA use raw public keys.
/// Unknown algorithms are rejected rather than being interpreted as ES256.
pub fn encode_cose_public_key(public_key: &[u8], algorithm: i32) -> Result<Vec<u8>> {
    match algorithm {
        EDDSA | ED25519 => {
            if public_key.len() != 32 {
                return Err(StatusCode::InvalidParameter);
            }
            MapBuilder::new()
                .insert(1, 1)?
                .insert(3, algorithm)?
                .insert(-1, 6)?
                .insert_bytes(-2, public_key)?
                .build()
        }
        ES256 => {
            if public_key.len() != 65 || public_key[0] != 0x04 {
                return Err(StatusCode::InvalidParameter);
            }
            MapBuilder::new()
                .insert(1, 2)?
                .insert(3, algorithm)?
                .insert(-1, 1)?
                .insert_bytes(-2, &public_key[1..33])?
                .insert_bytes(-3, &public_key[33..65])?
                .build()
        }
        ES384 | ESP384 => {
            if public_key.len() != 97
                || public_key[0] != 0x04
                || !soft_fido2_crypto::ecdsa_p384::valid_public_key(public_key)
            {
                return Err(StatusCode::InvalidParameter);
            }
            MapBuilder::new()
                .insert(1, 2)?
                .insert(3, algorithm)?
                .insert(-1, 2)?
                .insert_bytes(-2, &public_key[1..49])?
                .insert_bytes(-3, &public_key[49..97])?
                .build()
        }
        ML_DSA_44 | ML_DSA_65 => {
            let expected = if algorithm == ML_DSA_44 { 1312 } else { 1952 };
            if public_key.len() != expected {
                return Err(StatusCode::InvalidParameter);
            }
            // RFC 9964 AKP: kty=7, alg, pub=-1; never include private material.
            MapBuilder::new()
                .insert(1, 7)?
                .insert(3, algorithm)?
                .insert_bytes(-1, public_key)?
                .build()
        }
        _ => Err(StatusCode::UnsupportedAlgorithm),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_require_explicit_policy() {
        assert!(!algorithm_enabled(&[ES256], EDDSA));
        assert!(!algorithm_enabled(&[ES256], ED25519));
        assert!(algorithm_enabled(&[ED25519], EDDSA));
        assert!(algorithm_enabled(&[EDDSA], ED25519));
    }

    #[test]
    fn p384_cose_encoding_preserves_identifier_and_curve() {
        let (_, public) = soft_fido2_crypto::ecdsa_p384::generate_keypair().unwrap();
        for (algorithm, alg_byte) in [(ES384, 0x22), (ESP384, 0x32)] {
            let encoded = encode_cose_public_key(&public, algorithm).unwrap();
            assert_eq!(
                &encoded[..10],
                &[0xa5, 1, 2, 3, 0x38, alg_byte, 0x20, 2, 0x21, 0x58]
            );
            assert_eq!(encoded[10], 48);
            assert_eq!(&encoded[11..59], &public[1..49]);
            assert_eq!(&encoded[59..62], &[0x22, 0x58, 48]);
            assert_eq!(&encoded[62..], &public[49..]);
            assert_eq!(
                encode_cose_public_key(&public[..96], algorithm),
                Err(StatusCode::InvalidParameter)
            );
            let mut invalid = [0u8; 97];
            invalid[0] = 4;
            assert_eq!(
                encode_cose_public_key(&invalid, algorithm),
                Err(StatusCode::InvalidParameter)
            );
        }
    }

    #[test]
    fn ml_dsa_cose_encoding_and_lengths() {
        for (algorithm, size) in [(ML_DSA_44, 1312usize), (ML_DSA_65, 1952)] {
            let key = alloc::vec![0u8; size];
            let encoded = encode_cose_public_key(&key, algorithm).unwrap();
            let alg_byte = if algorithm == ML_DSA_44 { 0x2f } else { 0x30 };
            let [hi, lo] = (size as u16).to_be_bytes();
            assert_eq!(
                &encoded[..10],
                &[0xa3, 0x01, 0x07, 0x03, 0x38, alg_byte, 0x20, 0x59, hi, lo]
            );
            assert_eq!(&encoded[10..], key.as_slice());
            assert_eq!(
                encode_cose_public_key(&key[..size - 1], algorithm),
                Err(StatusCode::InvalidParameter)
            );
            assert_eq!(
                software_supports_algorithm(algorithm),
                cfg!(feature = "experimental-ml-dsa")
            );
        }
    }

    #[test]
    fn unknown_algorithm_is_not_encoded_as_ec2() {
        let mut point = [0u8; 65];
        point[0] = 4;
        assert_eq!(
            encode_cose_public_key(&point, -50),
            Err(StatusCode::UnsupportedAlgorithm)
        );
    }
}
