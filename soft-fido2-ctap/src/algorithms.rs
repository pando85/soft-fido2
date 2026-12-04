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

/// Whether a COSE identifier has a built-in software implementation.
pub fn software_supports_algorithm(algorithm: i32) -> bool {
    matches!(algorithm, ES256 | EDDSA | ED25519)
}

/// Check configured registration policy, retaining the existing Ed25519 alias
/// interoperability only when at least one of its identifiers is enabled.
pub fn algorithm_enabled(allowed: &[i32], algorithm: i32) -> bool {
    allowed.contains(&algorithm)
        || (matches!(algorithm, EDDSA | ED25519)
            && allowed.iter().any(|a| matches!(*a, EDDSA | ED25519)))
}

/// Encode raw provider public key bytes as a canonical CTAP COSE_Key.
/// ES256 uses an uncompressed SEC1 point; Ed25519 uses its raw 32-byte key.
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
    fn unknown_algorithm_is_not_encoded_as_ec2() {
        let mut point = [0u8; 65];
        point[0] = 4;
        assert_eq!(
            encode_cose_public_key(&point, -49),
            Err(StatusCode::UnsupportedAlgorithm)
        );
    }
}
