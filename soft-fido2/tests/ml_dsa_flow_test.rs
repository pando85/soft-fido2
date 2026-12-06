//! Experimental ML-DSA CTAP ceremonies; same-library verification, not independent validation.
#![cfg(all(feature = "std", feature = "experimental-ml-dsa"))]

mod common;

use common::TestCallbacks;
use soft_fido2_crypto::ml_dsa::{self, ParameterSet};
use sha2::{Digest, Sha256};
use soft_fido2::{Authenticator, AuthenticatorConfig, AuthenticatorOptions};
use soft_fido2_ctap::cbor::{MapParser, Value};

const RP: &str = "ml-dsa-test.example";

fn int(n: i32) -> Value {
    Value::Integer(n.into())
}

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

fn command(code: u8, map: Vec<(Value, Value)>) -> Vec<u8> {
    let mut request = vec![code];
    soft_fido2_ctap::cbor::into_writer(&Value::Map(map), &mut request).unwrap();
    request
}

fn verify(
    params: ParameterSet,
    key: &[u8],
    auth_data: &[u8],
    hash: &[u8],
    signature: &[u8],
) {
    let mut message = auth_data.to_vec();
    message.extend_from_slice(hash);
    assert_eq!(signature.len(), params.signature_len());
    ml_dsa::verify(params, key, &message, signature).unwrap();
    message[0] ^= 1;
    assert!(ml_dsa::verify(params, key, &message, signature).is_err());
}

#[test]
fn ml_dsa_resident_and_nonresident_ctap_ceremonies() {
    for (algorithm, params) in [(-48, ParameterSet::MlDsa44), (-49, ParameterSet::MlDsa65)] {
        for resident in [true, false] {
            let callbacks = TestCallbacks::new();
            let config = AuthenticatorConfig::builder()
                .algorithms(vec![-7, -48, -49])
                .force_resident_keys(false)
                .options(
                    AuthenticatorOptions::new()
                        .with_resident_keys(true)
                        .with_user_verification(Some(true)),
                )
                .build();
            let mut auth = Authenticator::with_config(callbacks.clone(), config).unwrap();
            let registration_hash = [0x42; 32];
            let registration = command(
                0x01,
                vec![
                    (int(1), Value::Bytes(registration_hash.to_vec())),
                    (int(2), Value::Map(vec![(text("id"), text(RP))])),
                    (
                        int(3),
                        Value::Map(vec![
                            (text("id"), Value::Bytes(vec![1])),
                            (text("name"), text("test")),
                        ]),
                    ),
                    (
                        int(4),
                        Value::Array(vec![
                            Value::Map(vec![
                                (text("type"), text("public-key")),
                                (text("alg"), int(algorithm)),
                            ]),
                            Value::Map(vec![
                                (text("type"), text("public-key")),
                                (text("alg"), int(-7)),
                            ]),
                        ]),
                    ),
                    (
                        int(7),
                        Value::Map(vec![
                            (text("rk"), Value::Bool(resident)),
                            (text("uv"), Value::Bool(true)),
                        ]),
                    ),
                ],
            );
            let mut response = Vec::new();
            auth.handle(&registration, &mut response).unwrap();
            assert_eq!(response[0], 0, "MakeCredential: {algorithm}, rk={resident}");
            assert!(response.len() <= 7609);
            let registration = MapParser::from_bytes(&response[1..]).unwrap();
            let auth_data = registration.get_bytes(2).unwrap();
            assert_eq!(&auth_data[..32], Sha256::digest(RP.as_bytes()).as_slice());
            assert_eq!(auth_data[32] & 0x45, 0x45);
            let id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
            let id = auth_data[55..55 + id_len].to_vec();
            assert!(id.len() <= 128);
            let cose = MapParser::from_bytes(&auth_data[55 + id_len..]).unwrap();
            assert_eq!(cose.get::<i32>(1).unwrap(), 7);
            assert_eq!(cose.get::<i32>(3).unwrap(), algorithm);
            let key = cose.get_bytes(-1).unwrap();
            assert_eq!(key.len(), params.public_key_len());
            let Value::Map(statement) = registration.get_raw(3).unwrap() else {
                panic!("expected packed attestation statement");
            };
            let signature = statement
                .iter()
                .find_map(|(k, v)| match (k, v) {
                    (Value::Text(k), Value::Bytes(v)) if k == "sig" => Some(v),
                    _ => None,
                })
                .unwrap();
            assert!(
                statement
                    .iter()
                    .any(|(k, v)| { *k == text("alg") && *v == int(algorithm) })
            );
            verify(params, &key, &auth_data, &registration_hash, signature);
            assert_eq!(callbacks.credential_count(), usize::from(resident));

            let assertion_hash = [0x43; 32];
            let assertion = command(
                0x02,
                vec![
                    (int(1), text(RP)),
                    (int(2), Value::Bytes(assertion_hash.to_vec())),
                    (
                        int(3),
                        Value::Array(vec![Value::Map(vec![
                            (text("type"), text("public-key")),
                            (text("id"), Value::Bytes(id)),
                        ])]),
                    ),
                    (
                        int(5),
                        Value::Map(vec![
                            (text("up"), Value::Bool(true)),
                            (text("uv"), Value::Bool(true)),
                        ]),
                    ),
                ],
            );
            response.clear();
            auth.handle(&assertion, &mut response).unwrap();
            assert_eq!(response[0], 0, "GetAssertion: {algorithm}, rk={resident}");
            assert!(response.len() <= 7609);
            let assertion = MapParser::from_bytes(&response[1..]).unwrap();
            let auth_data = assertion.get_bytes(2).unwrap();
            assert_eq!(&auth_data[..32], Sha256::digest(RP.as_bytes()).as_slice());
            assert_eq!(auth_data[32] & 0x05, 0x05);
            let signature = assertion.get_bytes(3).unwrap();
            verify(params, &key, &auth_data, &assertion_hash, &signature);
        }
    }
}
