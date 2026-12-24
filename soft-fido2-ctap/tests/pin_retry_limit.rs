//! The PIN retry rules of CTAP 2.1, 6.5.5.6 and 6.5.5.7, for every clientPIN subcommand that takes
//! the current PIN: changePIN (0x04), getPinToken (0x05) and
//! getPinUvAuthTokenUsingPinWithPermissions (0x09).

use soft_fido2_crypto::{ecdh::KeyPair, pin_protocol};
use soft_fido2_ctap::{
    Authenticator, AuthenticatorConfig, CommandDispatcher, Credential, CredentialStorageCallbacks,
    PinState, SecPinHash, StatusCode, UpResult, UserInteractionCallbacks, UvResult,
    callbacks::{PinStorageCallbacks, PlatformCallbacks},
    cbor::{MapBuilder, MapParser, Value},
};

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

const PIN: &str = "1234";
const NEW_PIN: &str = "5678";
const WRONG_PIN: &str = "0000";
const MAX_RETRIES: u8 = 8;
const START_MS: u64 = 1_000_000;

const CHANGE_PIN: u8 = 0x04;
const GET_PIN_TOKEN: u8 = 0x05;
const GET_TOKEN_WITH_PERMISSIONS: u8 = 0x09;

/// Every subcommand that takes the current PIN, with every PIN/UV auth protocol.
const CASES: [(u8, u8); 6] = [
    (CHANGE_PIN, 1),
    (CHANGE_PIN, 2),
    (GET_PIN_TOKEN, 1),
    (GET_PIN_TOKEN, 2),
    (GET_TOKEN_WITH_PERMISSIONS, 1),
    (GET_TOKEN_WITH_PERMISSIONS, 2),
];

/// A clock the test moves.
#[derive(Clone)]
struct Clock(Arc<AtomicU64>);

impl Clock {
    fn new() -> Self {
        Self(Arc::new(AtomicU64::new(START_MS)))
    }

    fn advance_secs(&self, secs: u64) {
        self.0.fetch_add(secs * 1000, Ordering::SeqCst);
    }
}

impl PlatformCallbacks for Clock {
    fn get_timestamp_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

impl UserInteractionCallbacks for Clock {
    fn request_up(&self, _: &str, _: Option<&str>, _: &str) -> Result<UpResult, StatusCode> {
        Ok(UpResult::Accepted)
    }

    fn request_uv(&self, _: &str, _: Option<&str>, _: &str) -> Result<UvResult, StatusCode> {
        Ok(UvResult::Accepted)
    }

    fn select_credential(&self, _: &str, _: &[String]) -> Result<usize, StatusCode> {
        Ok(0)
    }
}

impl CredentialStorageCallbacks for Clock {
    fn write_credential(&self, _: &Credential) -> Result<(), StatusCode> {
        Ok(())
    }

    fn delete_credential(&self, _: &[u8]) -> Result<(), StatusCode> {
        Ok(())
    }

    fn read_credentials(&self, _: &str, _: Option<&[u8]>) -> Result<Vec<Credential>, StatusCode> {
        Ok(Vec::new())
    }

    fn credential_exists(&self, _: &[u8]) -> Result<bool, StatusCode> {
        Ok(false)
    }

    fn get_credential(&self, _: &[u8]) -> Result<Credential, StatusCode> {
        Err(StatusCode::NoCredentials)
    }

    fn update_credential(&self, _: &Credential) -> Result<(), StatusCode> {
        Ok(())
    }

    fn enumerate_rps(&self) -> Result<Vec<(String, Option<String>, usize)>, StatusCode> {
        Ok(Vec::new())
    }

    fn credential_count(&self) -> Result<usize, StatusCode> {
        Ok(0)
    }
}

/// The PIN state on disk. `saves_left` limits how many more saves succeed.
#[derive(Clone)]
struct Disk(Arc<Mutex<DiskInner>>);

struct DiskInner {
    state: PinState,
    saved_retries: Vec<u8>,
    saves_left: usize,
}

impl Disk {
    fn with_retries(retries: u8) -> Self {
        let mut state = PinState::new();
        state.pin_hash = Some(SecPinHash::new(Sha256::digest(PIN).into()));
        state.retries = retries;
        Self(Arc::new(Mutex::new(DiskInner {
            state,
            saved_retries: Vec::new(),
            saves_left: usize::MAX,
        })))
    }

    fn state(&self) -> PinState {
        self.0.lock().unwrap().state.clone()
    }

    fn allow_saves(&self, count: usize) {
        self.0.lock().unwrap().saves_left = count;
    }

    /// The retry counters saved since the last call.
    fn take_saved_retries(&self) -> Vec<u8> {
        std::mem::take(&mut self.0.lock().unwrap().saved_retries)
    }
}

impl PinStorageCallbacks for Disk {
    fn load_pin_state(&self) -> Result<PinState, StatusCode> {
        Ok(self.state())
    }

    fn save_pin_state(&self, state: &PinState) -> Result<(), StatusCode> {
        let mut disk = self.0.lock().unwrap();
        if disk.saves_left == 0 {
            return Err(StatusCode::Other);
        }
        disk.saves_left -= 1;
        disk.saved_retries.push(state.retries);
        disk.state = state.clone();
        Ok(())
    }
}

struct Device {
    dispatcher: CommandDispatcher<Clock>,
}

impl Device {
    /// Start an authenticator on `disk`, as after a power cycle.
    fn start(disk: &Disk) -> Self {
        Self::start_with(disk, &Clock::new(), AuthenticatorConfig::new())
    }

    fn start_with(disk: &Disk, clock: &Clock, config: AuthenticatorConfig) -> Self {
        let auth = Authenticator::new(config, clock.clone()).with_pin_storage(disk.clone());
        Self {
            dispatcher: CommandDispatcher::new(auth),
        }
    }

    fn client_pin(&mut self, params: MapBuilder) -> Result<Vec<u8>, StatusCode> {
        let mut request = vec![0x06];
        request.extend(params.build().unwrap());
        self.dispatcher.dispatch(&request)
    }

    /// Send `subcommand` with `pin` as the current PIN, after a fresh key agreement.
    fn attempt(&mut self, (subcommand, protocol): (u8, u8), pin: &str) -> Result<(), StatusCode> {
        let request = self.pin_request((subcommand, protocol), pin);
        self.client_pin(request).map(|_| ())
    }

    fn pin_request(&mut self, (subcommand, protocol): (u8, u8), pin: &str) -> MapBuilder {
        let response = self
            .client_pin(
                MapBuilder::new()
                    .insert(1, protocol)
                    .unwrap()
                    .insert(2, 0x02u8)
                    .unwrap(),
            )
            .expect("getKeyAgreement");
        let peer: Value = MapParser::from_bytes(&response).unwrap().get(1).unwrap();
        let platform = KeyPair::generate().unwrap();
        let secret = platform.shared_secret(&sec1(&peer)).unwrap();
        let (x, y) = platform.public_key_cose();
        let key_agreement = Value::Map(vec![
            (int(1), int(2)),
            (int(3), int(-25)),
            (int(-1), int(1)),
            (int(-2), Value::Bytes(x.to_vec())),
            (int(-3), Value::Bytes(y.to_vec())),
        ]);

        let encrypt = |data: &[u8]| {
            match protocol {
                1 => pin_protocol::v1::encrypt(&pin_protocol::v1::derive_keys(&secret).0, data),
                _ => pin_protocol::v2::encrypt(
                    &pin_protocol::v2::derive_encryption_key(&secret),
                    data,
                ),
            }
            .unwrap()
        };
        let authenticate = |data: &[u8]| match protocol {
            1 => pin_protocol::v1::authenticate(&pin_protocol::v1::derive_keys(&secret).1, data)
                .to_vec(),
            _ => pin_protocol::v2::authenticate(&pin_protocol::v2::derive_hmac_key(&secret), data)
                .to_vec(),
        };

        let pin_hash_enc = encrypt(&Sha256::digest(pin)[..16]);
        let request = MapBuilder::new()
            .insert(1, protocol)
            .unwrap()
            .insert(2, subcommand)
            .unwrap()
            .insert(3, &key_agreement)
            .unwrap();
        match subcommand {
            CHANGE_PIN => {
                let mut padded = [0u8; 64];
                padded[..NEW_PIN.len()].copy_from_slice(NEW_PIN.as_bytes());
                let new_pin_enc = encrypt(&padded);
                let param = authenticate(&[new_pin_enc.as_slice(), &pin_hash_enc].concat());
                request
                    .insert_bytes(4, &param)
                    .unwrap()
                    .insert_bytes(5, &new_pin_enc)
                    .unwrap()
                    .insert_bytes(6, &pin_hash_enc)
                    .unwrap()
            }
            GET_PIN_TOKEN => request.insert_bytes(6, &pin_hash_enc).unwrap(),
            _ => request
                .insert_bytes(6, &pin_hash_enc)
                .unwrap()
                .insert(9, 0x01u8)
                .unwrap()
                .insert(10, "example.com")
                .unwrap(),
        }
    }

    /// getPINRetries: the counter and whether a power cycle is needed.
    fn reported_retries(&mut self) -> (u8, bool) {
        let response = self
            .client_pin(MapBuilder::new().insert(2, 0x01u8).unwrap())
            .expect("getPINRetries");
        let parser = MapParser::from_bytes(&response).unwrap();
        (parser.get(3).unwrap(), parser.get(4).unwrap())
    }

    fn has_token(&self) -> bool {
        self.dispatcher.authenticator().has_valid_pin_token()
    }
}

fn int(value: i64) -> Value {
    Value::Integer(value.into())
}

/// SEC1 form of the authenticator's COSE key.
fn sec1(cose: &Value) -> [u8; 65] {
    let Value::Map(entries) = cose else {
        panic!("expected a COSE key, got {cose:?}");
    };
    let coordinate = |label: i64| {
        entries
            .iter()
            .find_map(|(key, value)| match value {
                Value::Bytes(bytes) if *key == int(label) => Some(bytes.clone()),
                _ => None,
            })
            .expect("coordinate")
    };
    let mut point = [0x04; 65];
    point[1..33].copy_from_slice(&coordinate(-2));
    point[33..].copy_from_slice(&coordinate(-3));
    point
}

/// The PIN on disk is still the original one.
fn pin_unchanged(disk: &Disk) -> bool {
    disk.state()
        .pin_hash
        .is_some_and(|hash| hash.verify(&Sha256::digest(PIN)))
}

#[test]
fn the_right_pin_is_accepted_and_restores_the_retries() {
    for case in CASES {
        let disk = Disk::with_retries(5);
        let mut device = Device::start(&disk);

        assert_eq!(device.attempt(case, PIN), Ok(()), "{case:02x?}");
        assert_eq!(
            device.reported_retries(),
            (MAX_RETRIES, false),
            "{case:02x?}"
        );
        assert_eq!(disk.state().retries, MAX_RETRIES, "{case:02x?}");
        assert_eq!(device.has_token(), case.0 != CHANGE_PIN, "{case:02x?}");
        assert_eq!(pin_unchanged(&disk), case.0 != CHANGE_PIN, "{case:02x?}");
    }
}

/// What each subcommand and protocol answers to the right PIN.
fn answers_to_the_right_pin(
    prepare: impl Fn((u8, u8)) -> Device,
) -> Vec<((u8, u8), Result<(), StatusCode>)> {
    CASES
        .into_iter()
        .map(|case| (case, prepare(case).attempt(case, PIN)))
        .collect()
}

#[test]
fn a_blocked_pin_is_refused_by_every_subcommand() {
    assert_eq!(
        answers_to_the_right_pin(|_| Device::start(&Disk::with_retries(0))),
        CASES.map(|case| (case, Err(StatusCode::PinBlocked)))
    );
}

#[test]
fn a_pin_that_needs_a_restart_is_refused_by_every_subcommand() {
    assert_eq!(
        answers_to_the_right_pin(|case| {
            let mut device = Device::start(&Disk::with_retries(MAX_RETRIES));
            for _ in 0..3 {
                assert!(device.attempt(case, WRONG_PIN).is_err());
            }
            device
        }),
        CASES.map(|case| (case, Err(StatusCode::PinAuthBlocked)))
    );
}

#[test]
fn no_retries_left_refuses_the_right_pin() {
    for case in CASES {
        let disk = Disk::with_retries(0);
        let mut device = Device::start(&disk);

        for pin in [PIN, WRONG_PIN, PIN] {
            assert_eq!(
                device.attempt(case, pin),
                Err(StatusCode::PinBlocked),
                "{case:02x?}, PIN {pin}"
            );
        }
        assert_eq!(device.reported_retries(), (0, false), "{case:02x?}");
        assert_eq!(disk.take_saved_retries(), [], "{case:02x?}");
        assert!(!device.has_token(), "{case:02x?}");
        assert!(pin_unchanged(&disk), "{case:02x?}");
    }
}

#[test]
fn three_failures_in_a_row_refuse_the_right_pin_until_a_restart() {
    for case in CASES {
        let disk = Disk::with_retries(MAX_RETRIES);
        let mut device = Device::start(&disk);

        assert_eq!(device.attempt(case, WRONG_PIN), Err(StatusCode::PinInvalid));
        assert_eq!(device.attempt(case, WRONG_PIN), Err(StatusCode::PinInvalid));
        assert_eq!(
            device.attempt(case, WRONG_PIN),
            Err(StatusCode::PinAuthBlocked)
        );

        // The block holds for every subcommand, not only the one that caused it.
        for blocked in CASES {
            for pin in [PIN, WRONG_PIN] {
                assert_eq!(
                    device.attempt(blocked, pin),
                    Err(StatusCode::PinAuthBlocked),
                    "{case:02x?}, then {blocked:02x?} with PIN {pin}"
                );
            }
        }
        assert_eq!(device.reported_retries(), (MAX_RETRIES - 3, true));
        assert_eq!(disk.state().retries, MAX_RETRIES - 3, "{case:02x?}");
        assert!(!device.has_token(), "{case:02x?}");
        assert!(pin_unchanged(&disk), "{case:02x?}");

        let mut restarted = Device::start(&disk);
        assert_eq!(restarted.attempt(case, PIN), Ok(()), "{case:02x?}");
    }
}

#[test]
fn restarts_do_not_give_more_than_the_maximum_of_guesses() {
    for case in CASES {
        let disk = Disk::with_retries(MAX_RETRIES);
        let mut compared = 0;
        for _ in 0..MAX_RETRIES {
            let mut device = Device::start(&disk);
            for _ in 0..4 {
                let before = disk.state().retries;
                assert!(device.attempt(case, WRONG_PIN).is_err());
                compared += before - disk.state().retries;
            }
        }
        assert_eq!(compared, MAX_RETRIES, "{case:02x?}");
        assert_eq!(
            Device::start(&disk).attempt(case, PIN),
            Err(StatusCode::PinBlocked),
            "{case:02x?}"
        );
    }
}

#[test]
fn a_retry_is_persisted_before_the_pin_is_compared() {
    for case in CASES {
        let disk = Disk::with_retries(MAX_RETRIES);
        let mut device = Device::start(&disk);

        assert_eq!(device.attempt(case, WRONG_PIN), Err(StatusCode::PinInvalid));
        assert_eq!(disk.take_saved_retries(), [MAX_RETRIES - 1], "{case:02x?}");

        // The right PIN spends its retry first too, and gets it back afterwards.
        assert_eq!(device.attempt(case, PIN), Ok(()), "{case:02x?}");
        assert_eq!(
            disk.take_saved_retries()[..2],
            [MAX_RETRIES - 2, MAX_RETRIES],
            "{case:02x?}"
        );
    }
}

#[test]
fn a_failed_save_refuses_the_attempt_without_telling_whether_the_pin_was_right() {
    for case in CASES {
        let disk = Disk::with_retries(MAX_RETRIES);
        let mut device = Device::start(&disk);

        disk.allow_saves(0);
        for pin in [PIN, WRONG_PIN, WRONG_PIN, WRONG_PIN, PIN] {
            assert_eq!(
                device.attempt(case, pin),
                Err(StatusCode::Other),
                "{case:02x?}, PIN {pin}"
            );
        }
        assert!(!device.has_token(), "{case:02x?}");

        // Nothing was compared, so nothing was spent: the user can go on once saving works.
        assert_eq!(device.reported_retries(), (MAX_RETRIES, false));
        disk.allow_saves(usize::MAX);
        assert_eq!(device.attempt(case, PIN), Ok(()), "{case:02x?}");
    }
}

#[test]
fn a_right_pin_whose_reset_is_not_saved_gives_nothing() {
    for case in CASES {
        let disk = Disk::with_retries(1);
        let mut device = Device::start(&disk);

        disk.allow_saves(1);
        assert_eq!(device.attempt(case, PIN), Err(StatusCode::Other));
        assert_eq!(disk.state().retries, 0, "{case:02x?}");
        assert!(!device.has_token(), "{case:02x?}");

        // The user proved to know the PIN: the last retry is not lost in this session.
        disk.allow_saves(usize::MAX);
        assert_eq!(device.attempt(case, PIN), Ok(()), "{case:02x?}");
    }
}

#[test]
fn a_failed_change_leaves_the_old_pin_in_force() {
    for protocol in [1, 2] {
        let disk = Disk::with_retries(MAX_RETRIES);
        let mut device = Device::start(&disk);

        // The retry and its reset are saved, the new PIN is not.
        disk.allow_saves(2);
        assert_eq!(
            device.attempt((CHANGE_PIN, protocol), PIN),
            Err(StatusCode::Other)
        );
        disk.allow_saves(usize::MAX);
        assert_eq!(
            device.attempt((GET_PIN_TOKEN, protocol), NEW_PIN),
            Err(StatusCode::PinInvalid)
        );
        assert_eq!(device.attempt((GET_PIN_TOKEN, protocol), PIN), Ok(()));
    }
}

#[test]
fn a_wrong_pin_ends_the_key_agreement() {
    for case in CASES {
        let disk = Disk::with_retries(MAX_RETRIES);
        let mut device = Device::start(&disk);

        let request = device.pin_request(case, WRONG_PIN);
        let mut message = vec![0x06];
        message.extend(request.build().unwrap());
        assert_eq!(
            device.dispatcher.dispatch(&message),
            Err(StatusCode::PinInvalid)
        );
        // The same request again uses a key that is gone. It is no attempt.
        assert_eq!(
            device.dispatcher.dispatch(&message),
            Err(StatusCode::PinAuthInvalid),
            "{case:02x?}"
        );
        assert_eq!(device.reported_retries(), (MAX_RETRIES - 1, false));
    }
}

#[test]
fn a_changed_pin_ends_the_token_of_the_old_one() {
    for protocol in [1, 2] {
        let mut device = Device::start(&Disk::with_retries(MAX_RETRIES));
        assert_eq!(device.attempt((GET_PIN_TOKEN, protocol), PIN), Ok(()));
        assert!(device.has_token());
        assert_eq!(device.attempt((CHANGE_PIN, protocol), PIN), Ok(()));
        assert!(!device.has_token());
    }
}

#[test]
fn the_auto_lock_blocks_for_its_time_and_then_ends() {
    for case in CASES {
        let config = || {
            AuthenticatorConfig::new()
                .with_max_pin_retries(3)
                .with_auto_lock_timeout(60)
        };
        for restart in [false, true] {
            let context = format!("{case:02x?}, restart {restart}");
            let disk = Disk::with_retries(3);
            let clock = Clock::new();
            let mut device = Device::start_with(&disk, &clock, config());

            assert_eq!(device.attempt(case, WRONG_PIN), Err(StatusCode::PinInvalid));
            assert_eq!(device.attempt(case, WRONG_PIN), Err(StatusCode::PinInvalid));
            assert_eq!(device.attempt(case, WRONG_PIN), Err(StatusCode::PinBlocked));
            assert_eq!(disk.state().locked_until, Some(START_MS + 60_000));

            if restart {
                device = Device::start_with(&disk, &clock, config());
            }
            clock.advance_secs(59);
            assert_eq!(
                device.attempt(case, PIN),
                Err(StatusCode::PinBlocked),
                "{context}"
            );
            assert_eq!(device.reported_retries().0, 0, "{context}");

            // Platforms ask for the retries first and do not offer the PIN at 0.
            clock.advance_secs(1);
            assert_eq!(device.reported_retries(), (3, false), "{context}");
            assert_eq!(device.attempt(case, PIN), Ok(()), "{context}");
            assert_eq!(disk.state().locked_until, None, "{context}");
            assert_eq!(disk.state().retries, 3, "{context}");
        }
    }
}

#[test]
fn a_blocked_pin_stored_without_a_lock_gets_one_when_it_is_loaded() {
    let config = || AuthenticatorConfig::new().with_auto_lock_timeout(60);
    for case in CASES {
        for saves in [usize::MAX, 0] {
            let context = format!("{case:02x?}, saves {saves}");
            let disk = Disk::with_retries(0);
            let clock = Clock::new();
            disk.allow_saves(saves);
            let mut device = Device::start_with(&disk, &clock, config());
            disk.allow_saves(usize::MAX);
            assert_eq!(
                disk.state().locked_until,
                (saves > 0).then_some(START_MS + 60_000),
                "{context}"
            );

            clock.advance_secs(59);
            assert_eq!(
                device.attempt(case, PIN),
                Err(StatusCode::PinBlocked),
                "{context}"
            );
            if saves > 0 {
                // A restart does not start the time again.
                device = Device::start_with(&disk, &clock, config());
            }
            clock.advance_secs(1);
            assert_eq!(device.reported_retries(), (MAX_RETRIES, false), "{context}");
            assert_eq!(device.attempt(case, PIN), Ok(()), "{context}");
        }
    }
}

#[test]
fn loading_starts_no_lock_without_need() {
    // The auto-lock is off: the block stays.
    let disk = Disk::with_retries(0);
    Device::start(&disk);
    assert_eq!(disk.take_saved_retries(), []);
    assert_eq!(disk.state().locked_until, None);

    // Retries are left.
    let disk = Disk::with_retries(1);
    let config = AuthenticatorConfig::new().with_auto_lock_timeout(60);
    Device::start_with(&disk, &Clock::new(), config);
    assert_eq!(disk.take_saved_retries(), []);
    assert_eq!(disk.state().locked_until, None);
}
