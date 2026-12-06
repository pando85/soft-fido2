//! ML-DSA ceremonies over CTAPHID framing, with mandatory OpenSSL verification in dedicated CI.
#![cfg(all(feature = "std", feature = "experimental-ml-dsa"))]

mod common;

use common::TestCallbacks;
use sha2::{Digest, Sha256};
use soft_fido2::{Authenticator, AuthenticatorConfig, AuthenticatorOptions};
use soft_fido2_crypto::ml_dsa::{self, ParameterSet};
use soft_fido2_ctap::cbor::{MapParser, Value};
use soft_fido2_transport::{Cmd, CommandHandler, CtapHidHandler, Message};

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

struct Handler(Authenticator<TestCallbacks>);

impl CommandHandler for Handler {
    fn handle_command(&mut self, cmd: Cmd, data: &[u8]) -> soft_fido2_transport::Result<Vec<u8>> {
        assert_eq!(cmd, Cmd::Cbor);
        let mut response = Vec::new();
        self.0.handle(data, &mut response).unwrap();
        Ok(response)
    }
}

fn exchange(handler: &mut CtapHidHandler<Handler>, cid: u32, cmd: Cmd, data: Vec<u8>) -> Vec<u8> {
    let packets = Message::new(cid, cmd, data, Some(7609))
        .to_packets()
        .unwrap();
    let mut response = Vec::new();
    let count = packets.len();
    for (i, packet) in packets.into_iter().enumerate() {
        let reply = handler.process_packet(packet).unwrap();
        if i + 1 < count {
            assert!(reply.is_empty());
        }
        response.extend(reply);
    }
    let decoded = Message::from_packets(&response, Some(7609)).unwrap();
    assert_eq!(decoded.cid, cid);
    assert_eq!(decoded.cmd, cmd);
    if cmd == Cmd::Cbor {
        assert!(response.len() > 1, "ML-DSA response must be fragmented");
        assert_eq!(
            response.len(),
            1 + decoded.data.len().saturating_sub(57).div_ceil(59)
        );
        assert!(Message::from_packets(&response[..response.len() - 1], Some(7609)).is_err());
    }
    decoded.data
}

// RFC 9881 SubjectPublicKeyInfo: AlgorithmIdentifier with OID only, then
// a BIT STRING containing the raw public key (zero unused bits).
fn spki(params: ParameterSet, public: &[u8]) -> Vec<u8> {
    let oid_last = match params {
        ParameterSet::MlDsa44 => 17,
        ParameterSet::MlDsa65 => 18,
    };
    let algorithm = [
        0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, oid_last,
    ];
    let length = (public.len() + 1) as u16;
    let outer = (algorithm.len() + 4 + usize::from(length)) as u16;
    let mut der = vec![0x30, 0x82];
    der.extend_from_slice(&outer.to_be_bytes());
    der.extend_from_slice(&algorithm);
    der.extend_from_slice(&[0x03, 0x82]);
    der.extend_from_slice(&length.to_be_bytes());
    der.push(0);
    der.extend_from_slice(public);
    der
}

fn verify_openssl(params: ParameterSet, key: &[u8], message: &[u8], signature: &[u8]) {
    // The dedicated job sets this flag; it must fail rather than skip if
    // OpenSSL is unavailable or lacks ML-DSA support.
    if std::env::var_os("SOFT_FIDO2_REQUIRE_OPENSSL_ML_DSA").is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("key.der");
    let msg_file = dir.path().join("message");
    let sig_file = dir.path().join("signature");
    std::fs::write(&key_file, spki(params, key)).unwrap();
    std::fs::write(&sig_file, signature).unwrap();
    let run = |message: &[u8]| {
        std::fs::write(&msg_file, message).unwrap();
        std::process::Command::new("openssl")
            .args([
                "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey",
            ])
            .arg(&key_file)
            .arg("-in")
            .arg(&msg_file)
            .arg("-sigfile")
            .arg(&sig_file)
            .output()
            .expect("OpenSSL ML-DSA verifier required")
    };
    let result = run(message);
    assert!(
        result.status.success(),
        "OpenSSL verification failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let mut tampered = message.to_vec();
    tampered[0] ^= 1;
    assert!(!run(&tampered).status.success());
}

fn verify(params: ParameterSet, key: &[u8], auth_data: &[u8], hash: &[u8], signature: &[u8]) {
    let mut message = auth_data.to_vec();
    message.extend_from_slice(hash);
    assert_eq!(signature.len(), params.signature_len());
    ml_dsa::verify(params, key, &message, signature).unwrap();
    verify_openssl(params, key, &message, signature);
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
            let auth = Authenticator::with_config(callbacks.clone(), config).unwrap();
            let mut handler = CtapHidHandler::new(Handler(auth));
            let nonce = vec![0x42; 8];
            let init = exchange(&mut handler, 0xffffffff, Cmd::Init, nonce.clone());
            assert_eq!(&init[..8], nonce.as_slice());
            let cid = u32::from_be_bytes(init[8..12].try_into().unwrap());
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
            let response = exchange(&mut handler, cid, Cmd::Cbor, registration);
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
            let response = exchange(&mut handler, cid, Cmd::Cbor, assertion);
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
