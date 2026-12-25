//! CTAP Authenticator state machine
//!
//! This module implements the core authenticator logic including configuration,
//! PIN management, and overall state coordination.

use crate::{
    CoseAlgorithm, SecBytes, SecPinHash, StatusCode,
    callbacks::{AuthenticatorCallbacks, PinStorageCallbacks},
    cbor::MAX_CTAP_MESSAGE_SIZE,
    key_provider::{CredentialKey, CredentialKeyProvider, SoftwareCredentialKeyProvider},
    pin_token::{Permission, PinToken, PinTokenManager},
    types::{CredProtect, CredentialBackupState, PinState},
};

use soft_fido2_crypto::pin_protocol::{self, v2};

use zeroize::Zeroizing;

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    string::{String, ToString},
    sync::Arc,
    vec,
    vec::Vec,
};

use rand::Rng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Type alias for custom command handlers
type CustomCommandHandler = Box<dyn Fn(&[u8]) -> Result<Vec<u8>, StatusCode> + Send + Sync>;

/// Authenticator configuration
///
/// Defines the capabilities and settings of a FIDO2 authenticator.
#[derive(Debug, Clone)]
pub struct AuthenticatorConfig {
    /// Authenticator Attestation GUID (16 bytes)
    ///
    /// Unique identifier for the authenticator model.
    pub aaguid: [u8; 16],

    /// Supported COSE algorithms
    pub algorithms: Vec<i32>,

    /// Authenticator options
    pub options: AuthenticatorOptions,

    /// Maximum number of credentials
    pub max_credentials: usize,

    /// Supported extensions
    pub extensions: Vec<String>,

    /// Firmware version
    pub firmware_version: Option<u32>,

    /// Maximum message size
    pub max_msg_size: Option<usize>,

    /// Supported PIN/UV auth protocols (1 = V1, 2 = V2)
    pub pin_uv_auth_protocols: Vec<u8>,

    /// Maximum credential ID length
    pub max_credential_id_length: Option<usize>,

    /// Transports supported
    pub transports: Vec<String>,

    /// Maximum credential blob length
    pub max_cred_blob_length: Option<usize>,

    /// Minimum PIN length
    pub min_pin_length: Option<usize>,

    /// Maximum PIN retry attempts (1-8)
    ///
    /// Default is 8. After this many failed PIN attempts, the PIN is blocked.
    /// If `auto_lock_timeout` is set, the PIN will be temporarily locked for that
    /// duration instead of permanently blocked.
    pub max_pin_retries: u8,

    /// Auto-lock timeout in seconds (0 = permanent lock)
    ///
    /// When set to a non-zero value and PIN retries are exhausted, the PIN is
    /// temporarily locked for this many seconds. After the timeout expires,
    /// the retry counter is reset and PIN authentication can be attempted again.
    ///
    /// When set to 0 (default), PIN is permanently blocked after max retries
    /// until the authenticator is reset.
    ///
    /// The timeout replaces the permanent block, so it sets the rate at which a PIN can be
    /// guessed: `max_pin_retries` attempts per timeout, without end. With `max_pin_retries` of 3
    /// or less no restart is needed in between, because the three consecutive failures that
    /// otherwise need one end with the lock. Use a long timeout or a long PIN.
    pub auto_lock_timeout: u32,

    /// Credential wrapping key for non-resident credentials
    ///
    /// Used to encrypt private keys into credential IDs when rk=false.
    /// If None, a random key will be generated at runtime.
    ///
    /// # Security Warning
    ///
    /// **For production use, you MUST provide and persist this key.**
    ///
    /// If not provided, a random key is generated at runtime which means:
    /// - Non-resident credentials become **unrecoverable** after authenticator restart
    /// - Users cannot authenticate with credentials created before the restart
    ///
    /// The key must be:
    /// - 32 cryptographically random bytes
    /// - Stored in secure, persistent storage (e.g., TPM, HSM, encrypted file)
    /// - Never exposed or logged
    ///
    /// For testing/development, leaving this as None is acceptable.
    pub credential_wrapping_key: Option<[u8; 32]>,

    /// Force all credentials to be resident keys (for testing)
    ///
    /// When true, all credentials are stored regardless of the rk option
    /// in makeCredential requests. This is useful for testing without a
    /// proper client that saves credential IDs.
    ///
    /// Default: true (optimized for testing/virtual authenticator use cases)
    pub force_resident_keys: bool,

    /// Backup state assigned to newly created stored credentials.
    pub default_credential_backup_state: CredentialBackupState,

    /// credProtect level stored for new discoverable credentials when user
    /// verification was performed and the client did not send a `credProtect`
    /// extension.
    ///
    /// CTAP 2.1 lets the authenticator choose this default. Level 2
    /// (`UserVerificationOptionalWithCredentialIdList`) keeps discoverable
    /// credentials hidden from unverified requests without an allowList, while
    /// allowList signing with `up` only (e.g. OpenSSH `ed25519-sk`) keeps
    /// working. Level 3 would reject such signing without UV.
    ///
    /// When UV was not performed, level 1 is stored. An explicit client
    /// `credProtect` request always takes precedence. The level is stored per
    /// credential at creation time; changing this does not affect existing
    /// credentials.
    ///
    /// Default: `CredProtect::UserVerificationOptionalWithCredentialIdList`
    pub default_cred_protect_with_uv: CredProtect,

    /// Use constant signature counter (for privacy)
    ///
    /// When true, the signature counter will not increment and remain at 0.
    /// This enhances privacy by preventing cross-site tracking via counter correlation.
    /// Some authenticators use this mode to avoid leaking usage patterns.
    ///
    /// Default: false (counter increments normally)
    pub constant_sign_count: bool,
}

impl AuthenticatorConfig {
    /// Create a new authenticator configuration with defaults
    pub fn new() -> Self {
        Self {
            aaguid: [0u8; 16],
            algorithms: vec![CoseAlgorithm::ES256.to_i32()],
            options: AuthenticatorOptions::default(),
            max_credentials: 100,
            extensions: vec![],
            firmware_version: None,
            max_msg_size: Some(MAX_CTAP_MESSAGE_SIZE), // CTAP max message size
            pin_uv_auth_protocols: vec![2],            // Only V2 (V1 is associated with U2F)
            max_credential_id_length: Some(128),
            transports: vec!["usb".to_string()], // Only USB (NFC might trigger U2F probing)
            max_cred_blob_length: Some(32),
            min_pin_length: Some(4),       // CTAP default minimum PIN length
            max_pin_retries: 8,            // Default max PIN retries
            auto_lock_timeout: 0,          // 0 = permanent lock (no auto-unlock)
            credential_wrapping_key: None, // Will be generated if needed
            force_resident_keys: true,
            default_credential_backup_state: CredentialBackupState::NotEligible,
            default_cred_protect_with_uv: CredProtect::UserVerificationOptionalWithCredentialIdList,
            constant_sign_count: false,
        }
    }

    /// Set AAGUID
    pub fn with_aaguid(mut self, aaguid: [u8; 16]) -> Self {
        self.aaguid = aaguid;
        self
    }

    /// Set supported algorithms
    pub fn with_algorithms(mut self, algorithms: Vec<i32>) -> Self {
        self.algorithms = algorithms;
        self
    }

    /// Set authenticator options
    pub fn with_options(mut self, options: AuthenticatorOptions) -> Self {
        self.options = options;
        self
    }

    /// Set maximum credentials
    pub fn with_max_credentials(mut self, max: usize) -> Self {
        self.max_credentials = max;
        self
    }

    /// Add extension
    pub fn with_extension(mut self, ext: String) -> Self {
        self.extensions.push(ext);
        self
    }

    /// Set extensions
    pub fn with_extensions(mut self, extensions: Vec<String>) -> Self {
        self.extensions = extensions;
        self
    }

    /// Set firmware version
    pub fn with_firmware_version(mut self, version: u32) -> Self {
        self.firmware_version = Some(version);
        self
    }

    /// Force all credentials to be resident keys (for testing)
    pub fn with_force_resident_keys(mut self, force: bool) -> Self {
        self.force_resident_keys = force;
        self
    }

    /// Set the backup state assigned to newly created stored credentials.
    pub fn with_default_credential_backup_state(mut self, state: CredentialBackupState) -> Self {
        self.default_credential_backup_state = state;
        self
    }

    /// Set the credProtect level stored for new discoverable credentials when
    /// UV was performed and the client did not request `credProtect`.
    ///
    /// See [`AuthenticatorConfig::default_cred_protect_with_uv`].
    pub fn with_default_cred_protect_with_uv(mut self, level: CredProtect) -> Self {
        self.default_cred_protect_with_uv = level;
        self
    }

    /// Use constant signature counter (for privacy)
    ///
    /// When enabled, the signature counter will not increment and remain at 0.
    /// This enhances privacy by preventing cross-site tracking via counter correlation.
    pub fn with_constant_sign_count(mut self, constant: bool) -> Self {
        self.constant_sign_count = constant;
        self
    }

    /// Set maximum PIN retry attempts (1-8)
    ///
    /// After this many failed PIN attempts, the PIN will be blocked.
    /// Default is 8.
    ///
    /// # Panics
    ///
    /// Panics if `retries` is 0 or greater than 8.
    pub fn with_max_pin_retries(mut self, retries: u8) -> Self {
        assert!(retries > 0 && retries <= 8, "max_pin_retries must be 1-8");
        self.max_pin_retries = retries;
        self
    }

    /// Set auto-lock timeout in seconds
    ///
    /// When set to a non-zero value and PIN retries are exhausted, the PIN is
    /// temporarily locked for this many seconds. After the timeout expires,
    /// the retry counter is reset and PIN authentication can be attempted again.
    ///
    /// When set to 0 (default), PIN is permanently blocked after max retries
    /// until the authenticator is reset.
    ///
    /// The timeout replaces the permanent block, so it sets the rate at which a PIN can be
    /// guessed: `max_pin_retries` attempts per timeout, without end. With `max_pin_retries` of 3
    /// or less no restart is needed in between, because the three consecutive failures that
    /// otherwise need one end with the lock. Use a long timeout or a long PIN.
    pub fn with_auto_lock_timeout(mut self, timeout_seconds: u32) -> Self {
        self.auto_lock_timeout = timeout_seconds;
        self
    }

    /// Set maximum message size
    pub fn with_max_msg_size(mut self, size: usize) -> Self {
        assert!(
            size >= 1024,
            "maxMsgSize must be at least 1024 bytes per CTAP spec"
        );
        assert!(
            size <= MAX_CTAP_MESSAGE_SIZE,
            "maxMsgSize cannot exceed 7609 bytes (CTAP HID limit)"
        );
        self.max_msg_size = Some(size);
        self
    }
}

impl Default for AuthenticatorConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Authenticator options
///
/// Boolean capabilities of the authenticator.
#[derive(Debug, Clone, Default)]
pub struct AuthenticatorOptions {
    /// Platform device (vs roaming authenticator)
    pub plat: bool,

    /// Resident key (discoverable credential) support
    pub rk: bool,

    /// Client PIN supported
    pub client_pin: Option<bool>,

    /// User presence supported
    pub up: bool,

    /// User verification supported
    pub uv: Option<bool>,

    /// Always require user verification
    pub always_uv: bool,

    /// Credential management supported
    pub cred_mgmt: bool,

    /// Authenticator configuration supported
    pub authnr_cfg: bool,

    /// Bio enrollment supported
    pub bio_enroll: Option<bool>,

    /// Enterprise attestation supported
    pub ep: Option<bool>,

    /// Large blobs supported
    pub large_blobs: Option<bool>,

    /// PIN/UV auth token supported
    pub pin_uv_auth_token: bool,

    /// Set minimum PIN length supported
    pub set_min_pin_length: bool,

    /// Make credential with UV optional supported
    pub make_cred_uv_not_rqd: bool,
}

impl AuthenticatorOptions {
    /// Create new options with common defaults
    pub fn new() -> Self {
        Self {
            plat: false,
            rk: true,
            client_pin: Some(true),
            up: true,
            uv: Some(true),
            always_uv: false,
            cred_mgmt: true,
            authnr_cfg: false,
            bio_enroll: Some(false),
            ep: None,
            large_blobs: None,
            pin_uv_auth_token: false,
            set_min_pin_length: false,
            make_cred_uv_not_rqd: false,
        }
    }
}

/// Runtime state of the authenticator's built-in user-verification method.
///
/// This mirrors the CTAP `authenticatorGetInfo.options.uv` tri-state while
/// keeping runtime provisioning separate from immutable capability support.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltInUvState {
    /// Built-in UV is not implemented by this authenticator.
    Unsupported,
    /// Built-in UV is supported but is not currently configured or available.
    SupportedNotConfigured,
    /// Built-in UV is supported and currently configured and available.
    Configured,
}

impl BuiltInUvState {
    /// Build the runtime state from the CTAP `uv` tri-state.
    pub const fn from_get_info_value(value: Option<bool>) -> Self {
        match value {
            None => Self::Unsupported,
            Some(false) => Self::SupportedNotConfigured,
            Some(true) => Self::Configured,
        }
    }

    /// Return the value that must be advertised in `authenticatorGetInfo`.
    pub const fn get_info_value(self) -> Option<bool> {
        match self {
            Self::Unsupported => None,
            Self::SupportedNotConfigured => Some(false),
            Self::Configured => Some(true),
        }
    }

    /// Whether this authenticator implements a built-in UV method.
    pub const fn is_supported(self) -> bool {
        !matches!(self, Self::Unsupported)
    }

    /// Whether built-in UV may currently be used by CTAP commands.
    pub const fn is_configured(self) -> bool {
        matches!(self, Self::Configured)
    }
}

const ASSERTION_STATE_TIMEOUT_MS: u64 = 30_000;

/// Wrapped credential ID format that binds the RP ID into the MAC instead of
/// storing it (see `Authenticator::wrap_credential`).
const WRAPPED_V3: u8 = 3;
const WRAPPED_V4: u8 = 4;

/// Derive independent keys for the v4 encrypt-then-MAC construction.
fn wrapped_v4_keys(master: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let hkdf = hkdf::Hkdf::<Sha256>::new(None, master);
    let mut encryption = Zeroizing::new([0u8; 32]);
    let mut authentication = Zeroizing::new([0u8; 32]);
    hkdf.expand(
        b"soft-fido2 wrapped credential v4 encryption",
        &mut *encryption,
    )
    .expect("32 bytes is a valid HKDF output length");
    hkdf.expand(
        b"soft-fido2 wrapped credential v4 authentication",
        &mut *authentication,
    )
    .expect("32 bytes is a valid HKDF output length");
    (encryption, authentication)
}

/// MAC of a wrapped credential ID: the first 16 bytes of
/// HMAC-SHA-256(key, id_without_mac || SHA-256(rp_id)).
fn wrapped_id_mac(key: &[u8; 32], id_without_mac: &[u8], rp_id: &str) -> [u8; 16] {
    let rp_id_hash = Sha256::digest(rp_id.as_bytes());
    let mut data = Vec::with_capacity(id_without_mac.len() + rp_id_hash.len());
    data.extend_from_slice(id_without_mac);
    data.extend_from_slice(&rp_id_hash);
    let mac = v2::authenticate(key, &data);
    let mut out = [0u8; 16];
    out.copy_from_slice(&mac[..16]);
    out
}

/// Context shared by authenticatorGetAssertion and authenticatorGetNextAssertion.
#[derive(Clone)]
pub struct AssertionContext {
    pub client_data_hash: Vec<u8>,
    pub rp_id: String,
    pub up: bool,
    pub uv: bool,
    pub extensions: crate::extensions::GetAssertionExtensions,
}

struct AssertionState {
    remaining_credentials: Vec<crate::types::Credential>,
    context: AssertionContext,
    created_at: u64,
}

/// Authenticator state machine
///
/// Central component managing authenticator configuration, PIN state,
/// and command processing.
///
/// The second generic parameter `K` is the credential key provider.
/// It defaults to `SoftwareCredentialKeyProvider` for standard ES256/EdDSA
/// software key operations. External providers (TPM, PKCS#11, etc.) can
/// be supplied to delegate key generation and signing.
pub struct Authenticator<
    C: AuthenticatorCallbacks,
    K: CredentialKeyProvider = SoftwareCredentialKeyProvider,
> {
    /// Authenticator configuration and immutable capabilities.
    config: AuthenticatorConfig,

    /// Runtime provisioning/availability of built-in user verification.
    built_in_uv_state: BuiltInUvState,

    /// Callbacks for user interaction and storage
    callbacks: Arc<C>,

    /// Credential key provider for key generation and signing
    key_provider: K,

    /// PIN state (may be synced with persistent storage)
    pin_state: PinState,

    /// Optional persistent PIN storage
    pin_storage: Option<Arc<dyn PinStorageCallbacks + Send + Sync>>,

    /// PIN token manager
    pin_tokens: PinTokenManager,

    /// Consecutive failed PIN attempts in the current software-device session.
    /// A process/device restart clears this temporary block but not persistent retries.
    pin_consecutive_failures: u8,

    /// User verification retry counter
    uv_retries: u8,

    /// Custom command handlers (command code -> handler)
    custom_commands: BTreeMap<u8, CustomCommandHandler>,

    /// Ephemeral ECDH keypair for PIN protocol (protocol version -> keypair)
    /// This is used for key agreement in PIN operations
    pin_protocol_keypairs: BTreeMap<u8, soft_fido2_crypto::ecdh::KeyPair>,

    /// Credential wrapping key for non-resident credentials
    /// Generated at runtime if not provided in config (mlock + zeroed on drop)
    credential_wrapping_key: SecBytes,

    /// RP enumeration state (for enumerateRPsBegin/GetNext)
    /// Format: Vec<(rp_id, rp_name, credential_count)>
    rp_enumeration_state: Option<Vec<(String, Option<String>, usize)>>,

    /// Current index in RP enumeration
    rp_enumeration_index: usize,

    /// Credential enumeration state (for enumerateCredentialsBegin/GetNext)
    credential_enumeration_state: Option<Vec<crate::types::Credential>>,

    /// Current index in credential enumeration
    credential_enumeration_index: usize,

    /// Assertion state for getNextAssertion
    assertion_state: Option<AssertionState>,
}

impl<C: AuthenticatorCallbacks> Authenticator<C, SoftwareCredentialKeyProvider> {
    /// Create a new authenticator with configuration and callbacks
    ///
    /// Uses the default software credential key provider.
    ///
    /// # Arguments
    ///
    /// * `config` - Authenticator configuration
    /// * `callbacks` - User interaction and storage callbacks
    pub fn new(config: AuthenticatorConfig, callbacks: C) -> Self {
        Self::new_with_key_provider(config, callbacks, SoftwareCredentialKeyProvider)
    }
}

impl<C: AuthenticatorCallbacks, K: CredentialKeyProvider> Authenticator<C, K> {
    /// Create a new authenticator with a custom key provider
    ///
    /// # Arguments
    ///
    /// * `config` - Authenticator configuration
    /// * `callbacks` - User interaction and storage callbacks
    /// * `key_provider` - Credential key provider for key generation and signing
    pub fn new_with_key_provider(
        config: AuthenticatorConfig,
        callbacks: C,
        key_provider: K,
    ) -> Self {
        // Generate or use provided wrapping key (mlock + zeroed on drop)
        let credential_wrapping_key =
            SecBytes::from_array(config.credential_wrapping_key.unwrap_or_else(|| {
                let mut key = [0u8; 32];
                rand::rng().fill_bytes(&mut key);
                key
            }));

        let built_in_uv_state = BuiltInUvState::from_get_info_value(config.options.uv);
        let max_pin_retries = config.max_pin_retries;
        let mut pin_state = PinState::new();
        pin_state.uv_retries = max_pin_retries;

        Self {
            config,
            built_in_uv_state,
            callbacks: Arc::new(callbacks),
            key_provider,
            pin_state,
            pin_storage: None,
            pin_tokens: PinTokenManager::new(),
            pin_consecutive_failures: 0,
            uv_retries: max_pin_retries,
            custom_commands: BTreeMap::new(),
            pin_protocol_keypairs: BTreeMap::new(),
            credential_wrapping_key,
            rp_enumeration_state: None,
            rp_enumeration_index: 0,
            credential_enumeration_state: None,
            credential_enumeration_index: 0,
            assertion_state: None,
        }
    }

    /// Enable persistent PIN storage
    ///
    /// Loads initial PIN state from storage and persists changes on every modification.
    pub fn with_pin_storage<P>(mut self, storage: P) -> Self
    where
        P: PinStorageCallbacks + Send + Sync + 'static,
    {
        let storage = Arc::new(storage);

        if let Ok(state) = storage.load_pin_state() {
            // Synchronize UV retries from persistent state
            self.uv_retries = state.uv_retries;
            self.pin_state = state;
        }

        self.pin_storage = Some(storage);
        self.start_missing_pin_lock();
        self
    }

    /// Start the auto-lock for a PIN that has no retries left and no end of the lock
    ///
    /// Such a state was stored without the auto-lock, for example by an earlier version. When it
    /// cannot be saved, the lock holds in memory and starts again at the next load.
    fn start_missing_pin_lock(&mut self) {
        if self.config.auto_lock_timeout > 0
            && self.is_pin_set()
            && self.is_pin_blocked()
            && self.pin_state.locked_until.is_none()
        {
            self.pin_state.lock(self.pin_lock_end());
            let _ = self.save_pin_state();
        }
    }

    /// When an auto-lock that starts now ends (milliseconds since UNIX epoch)
    fn pin_lock_end(&self) -> u64 {
        self.callbacks
            .get_timestamp_ms()
            .saturating_add(u64::from(self.config.auto_lock_timeout) * 1000)
    }

    /// Save PIN state to persistent storage (if configured)
    fn save_pin_state(&mut self) -> Result<(), StatusCode> {
        if let Some(storage) = &self.pin_storage {
            self.pin_state.increment_version();
            storage.save_pin_state(&self.pin_state)?;
        }
        Ok(())
    }

    /// Persist a new PIN state, then make it the current one
    ///
    /// When saving fails, the current state stays as it was.
    fn commit_pin_state(&mut self, mut state: PinState) -> Result<(), StatusCode> {
        if let Some(storage) = &self.pin_storage {
            state.increment_version();
            storage.save_pin_state(&state)?;
        }
        self.pin_state = state;
        Ok(())
    }

    /// Get authenticator configuration
    pub fn config(&self) -> &AuthenticatorConfig {
        &self.config
    }

    /// Get callbacks reference
    pub fn callbacks(&self) -> &C {
        &self.callbacks
    }

    /// Get key provider reference
    pub fn key_provider(&self) -> &K {
        &self.key_provider
    }

    /// Check if PIN is set
    pub fn is_pin_set(&self) -> bool {
        self.pin_state.is_pin_set()
    }

    /// Get PIN retry counter
    pub fn pin_retries(&self) -> u8 {
        self.pin_state.retries
    }

    /// Check if PIN is blocked
    pub fn is_pin_blocked(&self) -> bool {
        self.pin_state.is_blocked()
    }

    /// Check whether three consecutive failures require a software-device restart.
    pub fn is_pin_auth_blocked(&self) -> bool {
        self.pin_consecutive_failures >= 3
    }

    /// Check if PIN is temporarily locked (auto-lock feature)
    ///
    /// Returns `true` if the PIN is currently in a temporary lock state
    /// due to exhausted retries with auto_lock_timeout configured.
    pub fn is_pin_locked(&self) -> bool {
        let now = self.callbacks.get_timestamp_ms();
        self.pin_state.is_locked(now)
    }

    /// Return the current built-in UV runtime state.
    pub fn built_in_uv_state(&self) -> BuiltInUvState {
        self.built_in_uv_state
    }

    /// Atomically transition the built-in UV runtime state.
    ///
    /// Capability support is immutable after construction: an unsupported
    /// authenticator cannot become supported at runtime, and a supported
    /// authenticator cannot remove that capability. Any real state transition
    /// invalidates active PIN/UV tokens and pending assertion state so policy
    /// changes take effect immediately.
    pub fn set_built_in_uv_state(&mut self, state: BuiltInUvState) -> Result<(), StatusCode> {
        use BuiltInUvState::Unsupported;

        let current = self.built_in_uv_state;
        if current == state {
            return Ok(());
        }

        match (current, state) {
            (Unsupported, _) | (_, Unsupported) => {
                return Err(StatusCode::UnsupportedOption);
            }
            _ => {}
        }

        self.built_in_uv_state = state;
        self.pin_tokens.clear_token();
        self.assertion_state = None;
        Ok(())
    }

    /// Convenience transition between configured and supported-not-configured.
    pub fn set_built_in_uv_configured(&mut self, configured: bool) -> Result<(), StatusCode> {
        let state = if configured {
            BuiltInUvState::Configured
        } else {
            BuiltInUvState::SupportedNotConfigured
        };
        self.set_built_in_uv_state(state)
    }

    /// Check if built-in user verification is enabled.
    ///
    /// Note: Client PIN is not a built-in UV method.
    pub fn has_built_in_uv_enabled(&self) -> bool {
        self.built_in_uv_state.is_configured()
    }

    /// Check if authenticator is protected by any form of user verification
    ///
    /// Returns true if either:
    /// - Client PIN is set, OR
    /// - Built-in UV (biometrics) is enabled
    pub fn is_protected_by_uv(&self) -> bool {
        self.is_pin_set() || self.has_built_in_uv_enabled()
    }

    /// Set PIN
    ///
    /// # Arguments
    ///
    /// * `new_pin` - New PIN (UTF-8 string, 4-63 bytes)
    ///
    /// # Returns
    ///
    /// Success or error status
    pub fn set_pin(&mut self, new_pin: &str) -> Result<(), StatusCode> {
        // Validate PIN length against current minimum
        let pin_bytes = new_pin.as_bytes();
        let min_len = self.pin_state.min_pin_length as usize;
        if pin_bytes.len() < min_len || pin_bytes.len() > 63 {
            return Err(StatusCode::PinPolicyViolation);
        }

        // Hash the PIN (according to CTAP spec, store SHA-256 of raw PIN, not padded)
        let hash: [u8; 32] = Sha256::digest(pin_bytes).into();

        // Reset retry counter and flags
        let mut state = self.pin_state.clone();
        state.pin_hash = Some(SecPinHash::new(hash));
        state.retries = self.config.max_pin_retries;
        state.force_pin_change = false;
        state.locked_until = None;
        self.commit_pin_state(state)?;

        self.pin_consecutive_failures = 0;
        self.pin_tokens.clear_token();
        self.pin_protocol_keypairs.clear();

        Ok(())
    }

    /// Change PIN
    ///
    /// # Arguments
    ///
    /// * `current_pin` - Current PIN
    /// * `new_pin` - New PIN
    ///
    /// # Returns
    ///
    /// Success or error status
    pub fn change_pin(&mut self, current_pin: &str, new_pin: &str) -> Result<(), StatusCode> {
        // Verify current PIN first
        self.verify_pin(current_pin)?;

        // Set new PIN
        self.set_pin(new_pin)
    }

    /// Verify PIN
    ///
    /// # Arguments
    ///
    /// * `pin` - PIN to verify
    ///
    /// # Returns
    ///
    /// Success or error status
    pub fn verify_pin(&mut self, pin: &str) -> Result<(), StatusCode> {
        // Hash the provided PIN (raw PIN, not padded, per CTAP spec)
        let hash: [u8; 32] = Sha256::digest(pin.as_bytes()).into();
        self.attempt_pin(|stored| stored.verify(&hash))
    }

    /// Verify the PIN hash a platform sent (first 16 bytes of SHA-256(PIN), per CTAP spec)
    ///
    /// Same limits and errors as [`Self::verify_pin`].
    pub(crate) fn verify_pin_hash_first_16(
        &mut self,
        decrypted_pin_hash: &[u8],
    ) -> Result<(), StatusCode> {
        self.attempt_pin(|stored| stored.verify_first_16(decrypted_pin_hash))
    }

    /// Refuse a PIN that must not be compared
    ///
    /// Returns `PinBlocked` when no retries are left or the auto-lock is active, and
    /// `PinAuthBlocked` after three consecutive failures.
    pub(crate) fn check_pin_not_blocked(&mut self) -> Result<(), StatusCode> {
        self.release_expired_pin_lock();
        if self.is_pin_locked() || self.is_pin_blocked() {
            return Err(StatusCode::PinBlocked);
        }
        if self.is_pin_auth_blocked() {
            return Err(StatusCode::PinAuthBlocked);
        }
        Ok(())
    }

    /// End an auto-lock whose time has passed: PIN attempts are possible again
    pub(crate) fn release_expired_pin_lock(&mut self) {
        if self.pin_state.locked_until.is_some() && !self.is_pin_locked() {
            self.pin_state.unlock();
            self.pin_state.retries = self.config.max_pin_retries;
            self.pin_consecutive_failures = 0;
        }
    }

    /// Spend one PIN retry on comparing the stored PIN hash with `matches`
    ///
    /// Every PIN check goes through here, in the order of CTAP 2.1, 6.5.5.6 and 6.5.5.7: the retry
    /// is spent and persisted, then the PIN is compared. When the retry cannot be saved, nothing
    /// is compared and nothing is spent.
    fn attempt_pin(&mut self, matches: impl FnOnce(&SecPinHash) -> bool) -> Result<(), StatusCode> {
        if !self.is_pin_set() {
            return Err(StatusCode::PinNotSet);
        }
        self.check_pin_not_blocked()?;

        let mut spent = self.pin_state.clone();
        spent.retries = spent.retries.saturating_sub(1);
        if spent.retries == 0 && self.config.auto_lock_timeout > 0 {
            // Temporary lock. With auto_lock_timeout 0 the block is permanent.
            spent.lock(self.pin_lock_end());
        }
        self.commit_pin_state(spent)?;
        self.pin_consecutive_failures = self.pin_consecutive_failures.saturating_add(1);

        if self.pin_state.pin_hash.as_ref().is_some_and(matches) {
            self.pin_state.retries = self.config.max_pin_retries;
            self.pin_state.unlock();
            self.pin_consecutive_failures = 0;
            return self.save_pin_state();
        }

        // A new key agreement is needed for the next attempt
        self.clear_pin_protocol_keypairs();

        if self.is_pin_blocked() {
            Err(StatusCode::PinBlocked)
        } else if self.is_pin_auth_blocked() {
            Err(StatusCode::PinAuthBlocked)
        } else {
            Err(StatusCode::PinInvalid)
        }
    }

    /// Set PIN hash directly (for testing only)
    pub fn set_pin_hash_for_testing(&mut self, hash: [u8; 32]) {
        self.pin_state.pin_hash = Some(SecPinHash::new(hash));
        self.pin_state.retries = self.config.max_pin_retries;
        self.pin_state.locked_until = None;
    }

    /// Get PIN token with permissions
    ///
    /// # Arguments
    ///
    /// * `pin` - PIN for verification
    /// * `permissions` - Requested permission bitmask
    /// * `rp_id` - RP ID for scoped permissions
    ///
    /// # Returns
    ///
    /// PIN token value (32 bytes) or error
    pub fn get_pin_token(
        &mut self,
        pin: &str,
        permissions: u8,
        rp_id: Option<String>,
    ) -> Result<[u8; 32], StatusCode> {
        // Verify PIN
        self.verify_pin(pin)?;

        self.get_pin_token_after_verification(permissions, rp_id)
    }

    /// Get PIN token with permissions (without PIN verification)
    ///
    /// This should only be called after PIN has already been verified
    /// (e.g., via encrypted PIN hash in CTAP command).
    ///
    /// # Arguments
    ///
    /// * `permissions` - Requested permission bitmask
    /// * `rp_id` - RP ID for scoped permissions
    ///
    /// # Returns
    ///
    /// PIN token value (32 bytes) or error
    pub fn get_pin_token_after_verification(
        &mut self,
        permissions: u8,
        rp_id: Option<String>,
    ) -> Result<[u8; 32], StatusCode> {
        // Generate random token
        let mut token_bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut token_bytes);

        // Create and store token. Without a trustworthy clock, expiring
        // tokens cannot be issued safely.
        let now = self.callbacks.get_timestamp_ms();
        if now == 0 {
            return Err(StatusCode::PinAuthInvalid);
        }
        let token = PinToken::new(token_bytes, permissions, rp_id, now);
        let value = *token.value();
        self.pin_tokens.set_token(token);

        Ok(value)
    }

    /// Verify PIN/UV auth token has required permission
    ///
    /// # Arguments
    ///
    /// * `permission` - Required permission
    /// * `rp_id` - RP ID for the operation
    ///
    /// # Returns
    ///
    /// Success or error status
    pub fn verify_pin_uv_auth_token(
        &mut self,
        permission: Permission,
        rp_id: Option<&str>,
    ) -> Result<(), StatusCode> {
        let now = self.callbacks.get_timestamp_ms();
        self.pin_tokens.verify_permission(permission, rp_id, now)
    }

    /// Verify PIN/UV auth parameter
    ///
    /// # Arguments
    ///
    /// * `pin_uv_auth_protocol` - Protocol version (1 or 2)
    /// * `pin_uv_auth_param` - Authentication parameter (16 bytes)
    /// * `client_data_hash` - Client data hash to verify
    ///
    /// # Returns
    ///
    /// Success or error status
    pub fn verify_pin_uv_auth_param(
        &self,
        pin_uv_auth_protocol: u8,
        pin_uv_auth_param: &[u8],
        client_data_hash: &[u8],
    ) -> Result<(), StatusCode> {
        // Get current PIN token
        let now = self.callbacks.get_timestamp_ms();
        let token = self
            .pin_tokens
            .get_token(now)
            .ok_or(StatusCode::PuatRequired)?;

        // Verify based on protocol version
        // Protocol v1 uses 16-byte HMAC, v2 uses 32-byte HMAC
        let valid = match pin_uv_auth_protocol {
            1 => {
                if pin_uv_auth_param.len() != 16 {
                    return Err(StatusCode::PinAuthInvalid);
                }
                let expected: [u8; 16] = pin_uv_auth_param
                    .try_into()
                    .map_err(|_| StatusCode::PinAuthInvalid)?;
                pin_protocol::v1::verify(token.value(), client_data_hash, &expected)
            }
            2 => {
                if pin_uv_auth_param.len() != 32 {
                    return Err(StatusCode::PinAuthInvalid);
                }
                let expected: [u8; 32] = pin_uv_auth_param
                    .try_into()
                    .map_err(|_| StatusCode::PinAuthInvalid)?;
                pin_protocol::v2::verify(token.value(), client_data_hash, &expected)
            }
            _ => {
                return Err(StatusCode::InvalidParameter);
            }
        };

        if valid {
            Ok(())
        } else {
            Err(StatusCode::PinAuthInvalid)
        }
    }

    /// Get minimum PIN length
    pub fn min_pin_length(&self) -> usize {
        self.pin_state.min_pin_length as usize
    }

    /// Set minimum PIN length (4-63)
    ///
    /// This also persists the change if storage is configured.
    pub fn set_min_pin_length(&mut self, length: usize) -> Result<(), StatusCode> {
        if !(4..=63).contains(&length) {
            return Err(StatusCode::PinPolicyViolation);
        }
        self.pin_state.min_pin_length = length as u8;
        self.save_pin_state()?;
        Ok(())
    }

    /// Clear PIN/UV auth token permissions except large blob write
    ///
    /// Per FIDO2 spec section 6.1.2 step 14.3, after makeCredential or getAssertion
    /// completes, all permissions except lbw should be cleared.
    pub fn clear_pin_uv_auth_token_permissions_except_lbw(&mut self) {
        self.pin_tokens.clear_permissions_except_lbw();
    }

    /// Start RP enumeration and return the first RP
    ///
    /// Returns (rp_id, rp_name, total_rps)
    // TODO: simplify return type
    #[allow(clippy::type_complexity)]
    pub fn start_rp_enumeration(
        &mut self,
    ) -> Result<((String, Option<String>, usize), usize), StatusCode> {
        let rps = self.callbacks.enumerate_rps()?;
        if rps.is_empty() {
            return Err(StatusCode::NoCredentials);
        }

        let total = rps.len();
        let first_rp = rps[0].clone();
        self.rp_enumeration_state = Some(rps);
        self.rp_enumeration_index = 1; // Next index to return

        Ok((first_rp, total))
    }

    /// Get next RP in enumeration
    ///
    /// Returns (rp_id, rp_name, credential_count)
    pub fn get_next_rp(&mut self) -> Result<(String, Option<String>, usize), StatusCode> {
        let rps = self
            .rp_enumeration_state
            .as_ref()
            .ok_or(StatusCode::NotAllowed)?; // No enumeration in progress

        if self.rp_enumeration_index >= rps.len() {
            // Clear state when enumeration is complete
            self.rp_enumeration_state = None;
            self.rp_enumeration_index = 0;
            return Err(StatusCode::NotAllowed);
        }

        let rp = rps[self.rp_enumeration_index].clone();
        self.rp_enumeration_index += 1;

        Ok(rp)
    }

    /// Start credential enumeration for an RP and return the first credential
    ///
    /// Returns (credential, total_credentials)
    pub fn start_credential_enumeration(
        &mut self,
        rp_id: &str,
    ) -> Result<(crate::types::Credential, usize), StatusCode> {
        let credentials = self.callbacks.read_credentials(rp_id, None)?;
        if credentials.is_empty() {
            return Err(StatusCode::NoCredentials);
        }

        let total = credentials.len();
        let first_cred = credentials[0].clone();
        self.credential_enumeration_state = Some(credentials);
        self.credential_enumeration_index = 1; // Next index to return

        Ok((first_cred, total))
    }

    /// Get next credential in enumeration
    pub fn get_next_credential(&mut self) -> Result<crate::types::Credential, StatusCode> {
        let credentials = self
            .credential_enumeration_state
            .as_ref()
            .ok_or(StatusCode::NotAllowed)?; // No enumeration in progress

        if self.credential_enumeration_index >= credentials.len() {
            // Clear state when enumeration is complete
            self.credential_enumeration_state = None;
            self.credential_enumeration_index = 0;
            return Err(StatusCode::NotAllowed);
        }

        let cred = credentials[self.credential_enumeration_index].clone();
        self.credential_enumeration_index += 1;

        Ok(cred)
    }

    /// Store remaining assertion credentials for getNextAssertion.
    pub fn start_assertion(
        &mut self,
        remaining_credentials: Vec<crate::types::Credential>,
        client_data_hash: Vec<u8>,
        rp_id: String,
        up: bool,
        uv: bool,
        extensions: crate::extensions::GetAssertionExtensions,
    ) {
        if remaining_credentials.is_empty() {
            self.assertion_state = None;
            return;
        }

        self.assertion_state = Some(AssertionState {
            remaining_credentials,
            context: AssertionContext {
                client_data_hash,
                rp_id,
                up,
                uv,
                extensions,
            },
            created_at: self.callbacks.get_timestamp_ms(),
        });
    }

    /// Return the next assertion credential and its original assertion context.
    pub fn get_next_assertion(
        &mut self,
    ) -> Result<(crate::types::Credential, AssertionContext, usize), StatusCode> {
        let now = self.callbacks.get_timestamp_ms();
        let state = self
            .assertion_state
            .as_mut()
            .ok_or(StatusCode::NotAllowed)?;

        if now.saturating_sub(state.created_at) > ASSERTION_STATE_TIMEOUT_MS {
            self.assertion_state = None;
            return Err(StatusCode::NotAllowed);
        }

        if state.remaining_credentials.is_empty() {
            self.assertion_state = None;
            return Err(StatusCode::NotAllowed);
        }

        let credential = state.remaining_credentials.remove(0);
        let context = state.context.clone();
        let remaining = state.remaining_credentials.len();

        if remaining == 0 {
            self.assertion_state = None;
        } else {
            state.created_at = now;
        }

        Ok((credential, context, remaining))
    }

    /// Clear pending getNextAssertion state.
    pub fn clear_assertion_state(&mut self) {
        self.assertion_state = None;
    }

    /// Register a custom command handler
    ///
    /// # Arguments
    ///
    /// * `command` - Command code (0x40-0xFF vendor range)
    /// * `handler` - Handler function
    pub fn register_custom_command<F>(&mut self, command: u8, handler: F)
    where
        F: Fn(&[u8]) -> Result<Vec<u8>, StatusCode> + Send + Sync + 'static,
    {
        self.custom_commands.insert(command, Box::new(handler));
    }

    /// Handle custom command
    ///
    /// # Arguments
    ///
    /// * `command` - Command code
    /// * `request` - Request payload
    ///
    /// # Returns
    ///
    /// Response payload or error
    pub fn handle_custom_command(
        &self,
        command: u8,
        request: &[u8],
    ) -> Result<Vec<u8>, StatusCode> {
        match self.custom_commands.get(&command) {
            Some(handler) => handler(request),
            None => Err(StatusCode::InvalidCommand),
        }
    }

    /// Store ephemeral ECDH keypair for PIN protocol
    ///
    /// # Arguments
    ///
    /// * `protocol` - PIN/UV auth protocol version (1 or 2)
    /// * `keypair` - ECDH keypair to store
    pub fn set_pin_protocol_keypair(
        &mut self,
        protocol: u8,
        keypair: soft_fido2_crypto::ecdh::KeyPair,
    ) {
        self.pin_protocol_keypairs.insert(protocol, keypair);
    }

    /// Get stored ECDH keypair for PIN protocol
    ///
    /// # Arguments
    ///
    /// * `protocol` - PIN/UV auth protocol version (1 or 2)
    ///
    /// # Returns
    ///
    /// Reference to stored keypair, or None if not found
    pub fn get_pin_protocol_keypair(
        &self,
        protocol: u8,
    ) -> Option<&soft_fido2_crypto::ecdh::KeyPair> {
        self.pin_protocol_keypairs.get(&protocol)
    }

    /// Clear stored PIN protocol keypairs
    pub fn clear_pin_protocol_keypairs(&mut self) {
        self.pin_protocol_keypairs.clear();
    }

    /// Delete all credentials via callbacks
    ///
    /// This will enumerate all RPs and delete all credentials for each RP.
    pub fn delete_all_credentials(&self) -> Result<(), StatusCode> {
        // Enumerate all RPs to get all credentials
        let rps = self.callbacks.enumerate_rps()?;

        // For each RP, read all credentials and delete them
        for (rp_id, _, _) in rps {
            // Read all credentials for this RP
            let credentials = self.callbacks.read_credentials(&rp_id, None)?;

            // Delete each credential
            for credential in credentials {
                self.callbacks.delete_credential(&credential.id)?;
            }
        }

        Ok(())
    }

    /// Reset authenticator to factory defaults
    ///
    /// This will clear all credentials, reset PIN, and clear tokens.
    pub fn reset(&mut self) -> Result<(), StatusCode> {
        let next_wrapping_generation = self
            .pin_state
            .credential_wrapping_generation
            .checked_add(1)
            .ok_or(StatusCode::Other)?;

        // Reset PIN state while preserving a strictly newer wrapping generation.
        // Persist the new generation before deleting callback-managed
        // credentials. A reported success must survive process restart, and a
        // failed save must not leave the credentials without their PIN.
        let mut state = PinState::new();
        state.credential_wrapping_generation = next_wrapping_generation;
        self.commit_pin_state(state)?;

        self.pin_tokens.clear_token();
        self.pin_protocol_keypairs.clear();
        self.assertion_state = None;
        self.pin_consecutive_failures = 0;

        // Delete all credentials via callbacks
        self.delete_all_credentials()?;

        Ok(())
    }

    /// Get remaining discoverable credentials capacity
    ///
    /// Returns the number of additional discoverable credentials that can be stored,
    /// or None if the authenticator doesn't track this information.
    pub fn remaining_discoverable_credentials(&self) -> Option<usize> {
        Some(self.config.max_credentials)
    }

    /// Derive the active wrapping key from the configured master key and the
    /// persistent reset generation. Generation zero deliberately preserves the
    /// legacy key so existing credentials remain valid until the first reset.
    fn active_credential_wrapping_key(&self) -> [u8; 32] {
        let master: &[u8; 32] = self
            .credential_wrapping_key
            .as_slice()
            .try_into()
            .expect("credential_wrapping_key invariant: always 32 bytes");

        if self.pin_state.credential_wrapping_generation == 0 {
            return *master;
        }

        let mut hasher = Sha256::new();
        hasher.update(b"soft-fido2 credential wrapping key v1");
        hasher.update(master);
        hasher.update(self.pin_state.credential_wrapping_generation.to_be_bytes());
        hasher.finalize().into()
    }

    /// hmac-secret `CredRandom` of a wrapped (non-resident) credential.
    ///
    /// Wrapped credentials keep no state on the authenticator, so the value is
    /// derived instead of stored: HMAC-SHA-256 over the credential ID with a key
    /// derived from the active wrapping key. It is stable for the lifetime of the
    /// credential, different for every credential, and changes with a reset
    /// (together with the wrapping key, which also invalidates the credential).
    pub fn wrapped_cred_random(&self, credential_id: &[u8]) -> SecBytes {
        let wrapping_key = Zeroizing::new(self.active_credential_wrapping_key());
        let mut hasher = Sha256::new();
        hasher.update(b"soft-fido2 hmac-secret credRandom key v1");
        hasher.update(wrapping_key.as_slice());
        let key: Zeroizing<[u8; 32]> = Zeroizing::new(hasher.finalize().into());
        SecBytes::from_array(soft_fido2_crypto::hmac_sha256(
            key.as_slice(),
            credential_id,
        ))
    }

    /// Wrap credential data into a credential ID (for non-resident credentials)
    ///
    /// Encrypts the credential key and metadata into the credential ID itself.
    /// This allows non-resident credentials to work without storing them.
    ///
    /// Format v1 (software, backward compatible):
    ///   version(1) || IV(16) || encrypted(private_key(32) || rp_id_len(1) || rp_id || algorithm(4)) || HMAC(16)
    ///
    /// Format v2 (generic provider):
    ///   version(2) || IV(16) || encrypted(provider_id_len(2) || provider_id || format_version(2) || key_material_len(2) || key_material || rp_id_len(2) || rp_id || algorithm(4)) || HMAC(16)
    ///
    /// Format v3 (every provider; 97 bytes for a software key):
    ///   version(3) || IV(16) || encrypted(provider_id_len(2) || provider_id || format_version(2) || key_material_len(2) || key_material || algorithm(4) || zero padding) || MAC(16)
    ///   with MAC = HMAC-SHA-256(wrapping key, version || IV || ciphertext || SHA-256(rp_id)), first 16 bytes.
    ///
    /// Format v4: replaces the v3 provider length (u16) with two bytes:
    /// credProtect (u8) and provider length (u8), and uses independent keys.
    /// New IDs use v4 (97 bytes for software keys). Formats v1-v3 remain readable.
    /// The RP ID is not stored; it is bound into the MAC.
    pub fn wrap_credential(
        &self,
        key: &CredentialKey,
        rp_id: &str,
        algorithm: i32,
    ) -> Result<Vec<u8>, StatusCode> {
        self.wrap_credential_with_policy(
            key,
            rp_id,
            algorithm,
            CredProtect::UserVerificationOptional,
        )
    }

    /// Wrap a non-discoverable credential with its authenticated protection policy.
    pub(crate) fn wrap_credential_with_policy(
        &self,
        key: &CredentialKey,
        rp_id: &str,
        algorithm: i32,
        policy: CredProtect,
    ) -> Result<Vec<u8>, StatusCode> {
        // v4 is the only writable format; v1-v3 are read-only.
        let provider_bytes = key.provider.as_bytes();
        let key_material = key.material.as_slice();
        if provider_bytes.len() > u8::MAX as usize || key_material.len() > u16::MAX as usize {
            return Err(StatusCode::InvalidLength);
        }

        // Compute the complete encoded length before allocating or encrypting.
        let plaintext_len = 10 + provider_bytes.len() + key_material.len();
        let padded_len = plaintext_len.div_ceil(16) * 16;
        let id_len = 33 + padded_len;
        let max_len = self
            .config
            .max_credential_id_length
            .unwrap_or(crate::commands::make_credential::MAX_CREDENTIAL_ID_LENGTH)
            .min(crate::commands::make_credential::MAX_CREDENTIAL_ID_LENGTH);
        if id_len > max_len {
            return Err(StatusCode::InvalidLength);
        }

        let mut plaintext = Zeroizing::new(Vec::with_capacity(padded_len));
        plaintext.push(policy.to_u8());
        plaintext.push(provider_bytes.len() as u8);
        plaintext.extend_from_slice(provider_bytes);
        plaintext.extend_from_slice(&key.format_version.to_be_bytes());
        plaintext.extend_from_slice(&(key_material.len() as u16).to_be_bytes());
        plaintext.extend_from_slice(key_material);
        plaintext.extend_from_slice(&algorithm.to_be_bytes());
        plaintext.resize(padded_len, 0);

        let wrapping_key = Zeroizing::new(self.active_credential_wrapping_key());
        let (encryption_key, mac_key) = wrapped_v4_keys(&wrapping_key);
        let encrypted = v2::encrypt(&encryption_key, &plaintext).map_err(|_| StatusCode::Other)?;

        let mut credential_id = Vec::with_capacity(id_len);
        credential_id.push(WRAPPED_V4);
        credential_id.extend_from_slice(&encrypted);
        let mac = wrapped_id_mac(&mac_key, &credential_id, rp_id);
        credential_id.extend_from_slice(&mac);

        Ok(credential_id)
    }

    /// Unwrap a credential ID for its expected RP. Accepts formats v1-v4.
    ///
    /// Returns the key and algorithm. The RP ID must match; foreign or tampered
    /// IDs are rejected. CTAP handlers additionally recover the credProtect policy.
    pub fn unwrap_credential_for_rp(
        &self,
        credential_id: &[u8],
        rp_id: &str,
    ) -> Result<(CredentialKey, i32), StatusCode> {
        let (key, algorithm, _) = self.unwrap_credential_with_policy(credential_id, rp_id)?;
        Ok((key, algorithm))
    }

    pub(crate) fn unwrap_credential_with_policy(
        &self,
        credential_id: &[u8],
        rp_id: &str,
    ) -> Result<(CredentialKey, i32, CredProtect), StatusCode> {
        let version = match credential_id.first() {
            Some(&WRAPPED_V3) => WRAPPED_V3,
            Some(&WRAPPED_V4) => WRAPPED_V4,
            _ => {
                let (key, stored_rp_id, algorithm) =
                    self.unwrap_legacy_credential(credential_id)?;
                return if stored_rp_id == rp_id {
                    Ok((key, algorithm, CredProtect::UserVerificationOptional))
                } else {
                    Err(StatusCode::InvalidParameter)
                };
            }
        };

        // version(1) || IV(16) || at least one block(16) || MAC(16)
        if credential_id.len() < 49 || !(credential_id.len() - 33).is_multiple_of(16) {
            return Err(StatusCode::InvalidParameter);
        }
        let mac_start = credential_id.len() - 16;
        let wrapping_key = Zeroizing::new(self.active_credential_wrapping_key());
        let (encryption_key, mac_key) = if version == WRAPPED_V4 {
            wrapped_v4_keys(&wrapping_key)
        } else {
            (Zeroizing::new(*wrapping_key), Zeroizing::new(*wrapping_key))
        };
        let expected = wrapped_id_mac(&mac_key, &credential_id[..mac_start], rp_id);
        if !bool::from(expected.ct_eq(&credential_id[mac_start..])) {
            return Err(StatusCode::InvalidParameter);
        }
        let plaintext = Zeroizing::new(
            v2::decrypt(&encryption_key, &credential_id[1..mac_start])
                .map_err(|_| StatusCode::InvalidParameter)?,
        );

        let read_u16 = |at: usize| -> Result<usize, StatusCode> {
            plaintext
                .get(at..at + 2)
                .map(|b| u16::from_be_bytes([b[0], b[1]]) as usize)
                .ok_or(StatusCode::InvalidParameter)
        };
        let (provider_len, policy) = if version == WRAPPED_V4 {
            let header = plaintext.get(..2).ok_or(StatusCode::InvalidParameter)?;
            let policy = CredProtect::from_u8(header[0]).ok_or(StatusCode::InvalidParameter)?;
            (header[1] as usize, policy)
        } else {
            (read_u16(0)?, CredProtect::UserVerificationOptional)
        };
        let provider = plaintext
            .get(2..2 + provider_len)
            .ok_or(StatusCode::InvalidParameter)?;
        let format_version = read_u16(2 + provider_len)? as u16;
        let material_at = 4 + provider_len;
        let material_len = read_u16(material_at)?;
        let material = plaintext
            .get(material_at + 2..material_at + 2 + material_len)
            .ok_or(StatusCode::InvalidParameter)?;
        let key = CredentialKey::new(
            crate::key_provider::CredentialKeyProviderId::new(provider),
            format_version,
            SecBytes::from_slice(material),
        );
        let alg_at = material_at + 2 + material_len;
        let algorithm = plaintext
            .get(alg_at..alg_at + 4)
            .map(|b| i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or(StatusCode::InvalidParameter)?;
        Ok((key, algorithm, policy))
    }

    /// Format v1 writer; new IDs use v4 (kept for compatibility tests).
    #[cfg(test)]
    fn wrap_credential_v1(
        &self,
        key: &CredentialKey,
        rp_id: &str,
        algorithm: i32,
    ) -> Result<Vec<u8>, StatusCode> {
        let version: u8 = 1;

        if rp_id.len() > u8::MAX as usize {
            return Err(StatusCode::InvalidLength);
        }

        let mut plaintext = Vec::new();
        plaintext.extend_from_slice(key.material.as_slice());
        plaintext.push(rp_id.len() as u8);
        plaintext.extend_from_slice(rp_id.as_bytes());
        plaintext.extend_from_slice(&algorithm.to_be_bytes());

        while plaintext.len() % 16 != 0 {
            plaintext.push(0);
        }

        let wrapping_key = self.active_credential_wrapping_key();

        let encrypted = v2::encrypt(&wrapping_key, &plaintext).map_err(|_| StatusCode::Other)?;

        let mut credential_id = Vec::new();
        credential_id.push(version);
        credential_id.extend_from_slice(&encrypted);

        let hmac = v2::authenticate(&wrapping_key, &credential_id);
        credential_id.extend_from_slice(&hmac[..16]);

        Ok(credential_id)
    }

    /// Format v2 writer; new IDs use v4 (kept for compatibility tests).
    #[cfg(test)]
    fn wrap_credential_v2(
        &self,
        key: &CredentialKey,
        rp_id: &str,
        algorithm: i32,
    ) -> Result<Vec<u8>, StatusCode> {
        let version: u8 = 2;

        let provider_bytes = key.provider.as_bytes();
        if provider_bytes.len() > u16::MAX as usize {
            return Err(StatusCode::InvalidLength);
        }
        let key_material = key.material.as_slice();
        if key_material.len() > u16::MAX as usize {
            return Err(StatusCode::InvalidLength);
        }
        if rp_id.len() > u16::MAX as usize {
            return Err(StatusCode::InvalidLength);
        }

        let mut plaintext = Vec::new();
        plaintext.extend_from_slice(&(provider_bytes.len() as u16).to_be_bytes());
        plaintext.extend_from_slice(provider_bytes);
        plaintext.extend_from_slice(&key.format_version.to_be_bytes());
        plaintext.extend_from_slice(&(key_material.len() as u16).to_be_bytes());
        plaintext.extend_from_slice(key_material);
        plaintext.extend_from_slice(&(rp_id.len() as u16).to_be_bytes());
        plaintext.extend_from_slice(rp_id.as_bytes());
        plaintext.extend_from_slice(&algorithm.to_be_bytes());

        while plaintext.len() % 16 != 0 {
            plaintext.push(0);
        }

        let wrapping_key = self.active_credential_wrapping_key();

        let encrypted = v2::encrypt(&wrapping_key, &plaintext).map_err(|_| StatusCode::Other)?;

        let mut credential_id = Vec::new();
        credential_id.push(version);
        credential_id.extend_from_slice(&encrypted);

        let hmac = v2::authenticate(&wrapping_key, &credential_id);
        credential_id.extend_from_slice(&hmac[..16]);

        if self
            .config
            .max_credential_id_length
            .is_some_and(|max_len| credential_id.len() > max_len)
        {
            return Err(StatusCode::InvalidLength);
        }

        Ok(credential_id)
    }

    /// Unwrap credential data from a credential ID (for non-resident credentials)
    ///
    /// Decrypts and verifies a wrapped credential ID, returning the credential key
    /// and metadata if valid.
    ///
    /// Only formats v1 and v2 store the RP ID; v3/v4 IDs are refused here.
    /// [`Self::unwrap_credential_for_rp`] reads every format.
    ///
    /// Returns: (credential_key, rp_id, algorithm)
    #[deprecated(note = "use unwrap_credential_for_rp with the expected RP ID")]
    pub fn unwrap_credential(
        &self,
        credential_id: &[u8],
    ) -> Result<(CredentialKey, String, i32), StatusCode> {
        self.unwrap_legacy_credential(credential_id)
    }

    fn unwrap_legacy_credential(
        &self,
        credential_id: &[u8],
    ) -> Result<(CredentialKey, String, i32), StatusCode> {
        if credential_id.len() < 49 {
            return Err(StatusCode::InvalidParameter);
        }

        let version = credential_id[0];
        match version {
            1 => self.unwrap_credential_v1(credential_id),
            2 => self.unwrap_credential_v2(credential_id),
            _ => Err(StatusCode::InvalidParameter),
        }
    }

    fn unwrap_credential_v1(
        &self,
        credential_id: &[u8],
    ) -> Result<(CredentialKey, String, i32), StatusCode> {
        let hmac_start = credential_id.len() - 16;
        let data_with_version = &credential_id[..hmac_start];
        let hmac_received = &credential_id[hmac_start..];

        let wrapping_key = self.active_credential_wrapping_key();

        let hmac_computed = v2::authenticate(&wrapping_key, data_with_version);
        let hmac_valid: bool = hmac_computed[..16].ct_eq(hmac_received).into();
        if !hmac_valid {
            return Err(StatusCode::InvalidParameter);
        }

        let encrypted = &credential_id[1..hmac_start];
        let plaintext = Zeroizing::new(
            v2::decrypt(&wrapping_key, encrypted).map_err(|_| StatusCode::InvalidParameter)?,
        );

        if plaintext.len() < 37 {
            return Err(StatusCode::InvalidParameter);
        }

        let private_key = SecBytes::from_slice(&plaintext[0..32]);
        let rp_id_len = plaintext[32] as usize;

        if plaintext.len() < 33 + rp_id_len + 4 {
            return Err(StatusCode::InvalidParameter);
        }

        let rp_id = core::str::from_utf8(&plaintext[33..33 + rp_id_len])
            .map_err(|_| StatusCode::InvalidParameter)?
            .to_string();

        let algorithm = i32::from_be_bytes([
            plaintext[33 + rp_id_len],
            plaintext[34 + rp_id_len],
            plaintext[35 + rp_id_len],
            plaintext[36 + rp_id_len],
        ]);

        let key = CredentialKey::software(private_key);
        Ok((key, rp_id, algorithm))
    }

    fn unwrap_credential_v2(
        &self,
        credential_id: &[u8],
    ) -> Result<(CredentialKey, String, i32), StatusCode> {
        let hmac_start = credential_id.len() - 16;
        let data_with_version = &credential_id[..hmac_start];
        let hmac_received = &credential_id[hmac_start..];

        let wrapping_key = self.active_credential_wrapping_key();

        let hmac_computed = v2::authenticate(&wrapping_key, data_with_version);
        let hmac_valid: bool = hmac_computed[..16].ct_eq(hmac_received).into();
        if !hmac_valid {
            return Err(StatusCode::InvalidParameter);
        }

        let encrypted = &credential_id[1..hmac_start];
        let plaintext = Zeroizing::new(
            v2::decrypt(&wrapping_key, encrypted).map_err(|_| StatusCode::InvalidParameter)?,
        );

        let mut offset = 0;

        if plaintext.len() < offset + 2 {
            return Err(StatusCode::InvalidParameter);
        }
        let provider_id_len =
            u16::from_be_bytes([plaintext[offset], plaintext[offset + 1]]) as usize;
        offset += 2;

        if plaintext.len() < offset + provider_id_len {
            return Err(StatusCode::InvalidParameter);
        }
        let provider_id = crate::key_provider::CredentialKeyProviderId::new(
            &plaintext[offset..offset + provider_id_len],
        );
        offset += provider_id_len;

        if plaintext.len() < offset + 2 {
            return Err(StatusCode::InvalidParameter);
        }
        let format_version = u16::from_be_bytes([plaintext[offset], plaintext[offset + 1]]);
        offset += 2;

        if plaintext.len() < offset + 2 {
            return Err(StatusCode::InvalidParameter);
        }
        let key_material_len =
            u16::from_be_bytes([plaintext[offset], plaintext[offset + 1]]) as usize;
        offset += 2;

        if plaintext.len() < offset + key_material_len {
            return Err(StatusCode::InvalidParameter);
        }
        let key_material = SecBytes::from_slice(&plaintext[offset..offset + key_material_len]);
        offset += key_material_len;

        if plaintext.len() < offset + 2 {
            return Err(StatusCode::InvalidParameter);
        }
        let rp_id_len = u16::from_be_bytes([plaintext[offset], plaintext[offset + 1]]) as usize;
        offset += 2;

        if plaintext.len() < offset + rp_id_len + 4 {
            return Err(StatusCode::InvalidParameter);
        }

        let rp_id = core::str::from_utf8(&plaintext[offset..offset + rp_id_len])
            .map_err(|_| StatusCode::InvalidParameter)?
            .to_string();
        offset += rp_id_len;

        let algorithm = i32::from_be_bytes([
            plaintext[offset],
            plaintext[offset + 1],
            plaintext[offset + 2],
            plaintext[offset + 3],
        ]);

        let key = CredentialKey::new(provider_id, format_version, key_material);
        Ok((key, rp_id, algorithm))
    }

    /// Get the number of UV retries remaining.
    pub fn uv_retries(&self) -> u8 {
        self.uv_retries
    }

    /// Check if UV is blocked (retries exhausted)
    pub fn is_uv_blocked(&self) -> bool {
        self.uv_retries == 0
    }

    /// Decrement UV retry counter on failed verification
    ///
    /// Persists the updated UV retry count to prevent bypass via device restart.
    pub fn decrement_uv_retries(&mut self) {
        self.uv_retries = self.uv_retries.saturating_sub(1);
        // Synchronize and persist to prevent brute-force bypass via restart
        self.pin_state.uv_retries = self.uv_retries;
        let _ = self.save_pin_state();
    }

    /// Reset UV retry counter on successful verification
    ///
    /// Persists the updated UV retry count.
    pub fn reset_uv_retries(&mut self) {
        self.uv_retries = self.config.max_pin_retries;
        // Synchronize and persist
        self.pin_state.uv_retries = self.uv_retries;
        let _ = self.save_pin_state();
    }

    /// The permissions of the current PIN/UV auth token.
    #[cfg(test)]
    pub(crate) fn pin_token_permissions(&self) -> Option<u8> {
        let now = self.callbacks.get_timestamp_ms();
        self.pin_tokens.get_token(now).map(PinToken::permissions)
    }

    /// Check if there is a valid PIN token
    ///
    /// Returns true if a PIN token exists and is within its validity window.
    pub fn has_valid_pin_token(&self) -> bool {
        let now = self.callbacks.get_timestamp_ms();
        self.pin_tokens.has_valid_token(now)
    }

    /// Check if there is a valid PIN token within usage window
    ///
    /// Returns true if a PIN token exists and is within the 19-second usage window.
    pub fn has_valid_pin_token_within_usage_window(&self) -> bool {
        let now = self.callbacks.get_timestamp_ms();
        self.pin_tokens.has_valid_token_within_usage_window(now)
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;

    use crate::{
        UpResult, UvResult,
        callbacks::{CredentialStorageCallbacks, PlatformCallbacks, UserInteractionCallbacks},
        test_utils::MockCallbacks,
        types::{Credential, MAX_PIN_RETRIES},
    };

    fn create_test_authenticator() -> Authenticator<MockCallbacks> {
        let config = AuthenticatorConfig::new();
        Authenticator::new(config, MockCallbacks)
    }

    #[test]
    fn test_authenticator_creation() {
        let auth = create_test_authenticator();
        assert!(!auth.is_pin_set());
        assert_eq!(auth.pin_retries(), MAX_PIN_RETRIES);
        assert!(!auth.is_pin_blocked());
    }

    #[test]
    fn test_set_pin() {
        let mut auth = create_test_authenticator();
        assert!(auth.set_pin("1234").is_ok());
        assert!(auth.is_pin_set());
    }

    #[test]
    fn test_pin_too_short() {
        let mut auth = create_test_authenticator();
        let result = auth.set_pin("123");
        assert_eq!(result, Err(StatusCode::PinPolicyViolation));
    }

    #[test]
    fn test_pin_too_long() {
        let mut auth = create_test_authenticator();
        let long_pin = "a".repeat(64);
        let result = auth.set_pin(&long_pin);
        assert_eq!(result, Err(StatusCode::PinPolicyViolation));
    }

    #[test]
    fn test_verify_pin_success() {
        let mut auth = create_test_authenticator();
        auth.set_pin("1234").unwrap();
        assert!(auth.verify_pin("1234").is_ok());
        assert_eq!(auth.pin_retries(), MAX_PIN_RETRIES);
    }

    #[test]
    fn test_verify_pin_incorrect() {
        let mut auth = create_test_authenticator();
        auth.set_pin("1234").unwrap();
        let result = auth.verify_pin("wrong");
        assert_eq!(result, Err(StatusCode::PinInvalid));
        assert_eq!(auth.pin_retries(), MAX_PIN_RETRIES - 1);
    }

    #[test]
    fn test_pin_auth_blocked_after_three_consecutive_failures() {
        let mut auth = create_test_authenticator();
        auth.set_pin("1234").unwrap();

        assert_eq!(auth.verify_pin("wrong"), Err(StatusCode::PinInvalid));
        assert_eq!(auth.verify_pin("wrong"), Err(StatusCode::PinInvalid));
        assert_eq!(auth.verify_pin("wrong"), Err(StatusCode::PinAuthBlocked));
        assert!(auth.is_pin_auth_blocked());
        assert_eq!(auth.pin_retries(), MAX_PIN_RETRIES - 3);

        assert_eq!(auth.verify_pin("1234"), Err(StatusCode::PinAuthBlocked));
        assert_eq!(auth.pin_retries(), MAX_PIN_RETRIES - 3);
    }

    #[test]
    fn test_pin_retry_exhaustion_across_power_cycles() {
        let mut auth = create_test_authenticator();
        auth.set_pin("1234").unwrap();

        while auth.pin_retries() > 0 {
            let attempts_this_session = core::cmp::min(3, auth.pin_retries());
            for _ in 0..attempts_this_session {
                let _ = auth.verify_pin("wrong");
            }

            if auth.pin_retries() > 0 {
                assert!(auth.is_pin_auth_blocked());
                auth.pin_consecutive_failures = 0;
            }
        }

        assert!(auth.is_pin_blocked());
        assert_eq!(auth.verify_pin("1234"), Err(StatusCode::PinBlocked));
    }

    #[test]
    fn test_change_pin() {
        let mut auth = create_test_authenticator();
        auth.set_pin("1234").unwrap();
        assert!(auth.change_pin("1234", "5678").is_ok());
        assert!(auth.verify_pin("5678").is_ok());
        assert!(auth.verify_pin("1234").is_err());
    }

    #[test]
    fn test_get_pin_token() {
        let mut auth = create_test_authenticator();
        auth.set_pin("1234").unwrap();

        let token = auth
            .get_pin_token("1234", Permission::MakeCredential.to_u8(), None)
            .unwrap();
        assert_eq!(token.len(), 32);
    }

    #[test]
    fn test_verify_pin_uv_auth_token() {
        let mut auth = create_test_authenticator();
        auth.set_pin("1234").unwrap();

        // Get token with MakeCredential permission
        let _ = auth
            .get_pin_token(
                "1234",
                Permission::MakeCredential.to_u8(),
                Some("example.com".to_string()),
            )
            .unwrap();

        // Should succeed with correct permission and RP
        assert!(
            auth.verify_pin_uv_auth_token(Permission::MakeCredential, Some("example.com"))
                .is_ok()
        );

        // Should fail with wrong permission
        assert_eq!(
            auth.verify_pin_uv_auth_token(Permission::CredentialManagement, None),
            Err(StatusCode::UnauthorizedPermission)
        );
    }

    #[test]
    fn test_custom_command() {
        let mut auth = create_test_authenticator();

        // Register custom command
        auth.register_custom_command(0x40, |request| {
            Ok(request.iter().map(|b| b.wrapping_add(1)).collect())
        });

        // Test custom command
        let response = auth.handle_custom_command(0x40, &[1, 2, 3]).unwrap();
        assert_eq!(response, vec![2, 3, 4]);
    }

    #[test]
    fn test_reset() {
        let mut auth = create_test_authenticator();
        auth.set_pin("1234").unwrap();

        let key = CredentialKey::software(SecBytes::from_slice(&[0x42; 32]));
        let wrapped = auth
            .wrap_credential(&key, "example.com", -7)
            .expect("credential should wrap before reset");
        assert!(
            auth.unwrap_credential_for_rp(&wrapped, "example.com")
                .is_ok()
        );

        auth.reset().unwrap();

        assert!(!auth.is_pin_set());
        assert_eq!(auth.pin_retries(), MAX_PIN_RETRIES);
        assert_eq!(auth.pin_state.credential_wrapping_generation, 1);
        assert!(matches!(
            auth.unwrap_credential_for_rp(&wrapped, "example.com"),
            Err(StatusCode::InvalidParameter)
        ));
    }

    #[test]
    fn test_delete_all_credentials() {
        use alloc::collections::BTreeMap;
        use alloc::sync::Arc;
        use core::sync::atomic::{AtomicUsize, Ordering};

        #[cfg(feature = "std")]
        use std::sync::Mutex;

        #[cfg(not(feature = "std"))]
        use spin::Mutex;

        // Mock callbacks that track deletion calls
        struct TrackingCallbacks {
            credentials: Arc<Mutex<BTreeMap<Vec<u8>, Credential>>>,
            delete_count: Arc<AtomicUsize>,
        }

        impl PlatformCallbacks for TrackingCallbacks {
            fn get_timestamp_ms(&self) -> u64 {
                0
            }
        }

        impl UserInteractionCallbacks for TrackingCallbacks {
            fn request_up(
                &self,
                _info: &str,
                _user_name: Option<&str>,
                _rp_id: &str,
            ) -> Result<UpResult, StatusCode> {
                Ok(UpResult::Accepted)
            }

            fn request_uv(
                &self,
                _info: &str,
                _user_name: Option<&str>,
                _rp_id: &str,
            ) -> Result<UvResult, StatusCode> {
                Ok(UvResult::Accepted)
            }

            fn select_credential(
                &self,
                _rp_id: &str,
                _user_names: &[String],
            ) -> Result<usize, StatusCode> {
                Ok(0)
            }
        }

        impl CredentialStorageCallbacks for TrackingCallbacks {
            fn write_credential(&self, credential: &Credential) -> Result<(), StatusCode> {
                #[cfg(feature = "std")]
                let mut creds = self.credentials.lock().unwrap();

                #[cfg(not(feature = "std"))]
                let mut creds = self.credentials.lock();

                creds.insert(credential.id.clone(), credential.clone());
                Ok(())
            }

            fn delete_credential(&self, credential_id: &[u8]) -> Result<(), StatusCode> {
                #[cfg(feature = "std")]
                let mut creds = self.credentials.lock().unwrap();

                #[cfg(not(feature = "std"))]
                let mut creds = self.credentials.lock();

                creds.remove(credential_id);
                self.delete_count.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }

            fn read_credentials(
                &self,
                rp_id: &str,
                _user_id: Option<&[u8]>,
            ) -> Result<Vec<Credential>, StatusCode> {
                #[cfg(feature = "std")]
                let creds = self.credentials.lock().unwrap();

                #[cfg(not(feature = "std"))]
                let creds = self.credentials.lock();

                let filtered: Vec<Credential> = creds
                    .values()
                    .filter(|c| c.rp_id == rp_id)
                    .cloned()
                    .collect();
                Ok(filtered)
            }

            fn credential_exists(&self, credential_id: &[u8]) -> Result<bool, StatusCode> {
                #[cfg(feature = "std")]
                let creds = self.credentials.lock().unwrap();

                #[cfg(not(feature = "std"))]
                let creds = self.credentials.lock();

                Ok(creds.contains_key(credential_id))
            }

            fn get_credential(&self, credential_id: &[u8]) -> Result<Credential, StatusCode> {
                #[cfg(feature = "std")]
                let creds = self.credentials.lock().unwrap();

                #[cfg(not(feature = "std"))]
                let creds = self.credentials.lock();

                creds
                    .get(credential_id)
                    .cloned()
                    .ok_or(StatusCode::NoCredentials)
            }

            fn update_credential(&self, credential: &Credential) -> Result<(), StatusCode> {
                #[cfg(feature = "std")]
                let mut creds = self.credentials.lock().unwrap();

                #[cfg(not(feature = "std"))]
                let mut creds = self.credentials.lock();

                creds.insert(credential.id.clone(), credential.clone());
                Ok(())
            }

            fn enumerate_rps(&self) -> Result<Vec<(String, Option<String>, usize)>, StatusCode> {
                #[cfg(feature = "std")]
                let creds = self.credentials.lock().unwrap();

                #[cfg(not(feature = "std"))]
                let creds = self.credentials.lock();

                let mut rp_map: BTreeMap<String, (Option<String>, usize)> = BTreeMap::new();

                for cred in creds.values() {
                    let entry = rp_map
                        .entry(cred.rp_id.clone())
                        .or_insert((Some(cred.rp_id.clone()), 0));
                    entry.1 += 1;
                }

                let result: Vec<(String, Option<String>, usize)> = rp_map
                    .into_iter()
                    .map(|(rp_id, (rp_name, count))| (rp_id, rp_name, count))
                    .collect();

                Ok(result)
            }

            fn credential_count(&self) -> Result<usize, StatusCode> {
                #[cfg(feature = "std")]
                let creds = self.credentials.lock().unwrap();

                #[cfg(not(feature = "std"))]
                let creds = self.credentials.lock();

                Ok(creds.len())
            }
        }

        // Create test credentials
        let credentials = Arc::new(Mutex::new(BTreeMap::new()));
        let delete_count = Arc::new(AtomicUsize::new(0));

        let callbacks = TrackingCallbacks {
            credentials: credentials.clone(),
            delete_count: delete_count.clone(),
        };

        // Add some test credentials
        let cred1 = Credential {
            id: vec![1, 2, 3],
            rp_id: "example.com".to_string(),
            rp_name: Some("Example".to_string()),
            user_id: vec![1],
            user_name: Some("user1".to_string()),
            user_display_name: None,
            key: crate::key_provider::CredentialKey::software(crate::SecBytes::from_slice(
                &[0u8; 32],
            )),
            algorithm: CoseAlgorithm::ES256.to_i32(),
            sign_count: 0,
            created: 0,
            discoverable: true,
            cred_protect: 0,
            backup_state: crate::types::CredentialBackupState::NotEligible,
            cred_random: None,
        };

        let cred2 = Credential {
            id: vec![4, 5, 6],
            rp_id: "example.org".to_string(),
            rp_name: Some("Example Org".to_string()),
            user_id: vec![2],
            user_name: Some("user2".to_string()),
            user_display_name: None,
            key: crate::key_provider::CredentialKey::software(crate::SecBytes::from_slice(
                &[0u8; 32],
            )),
            algorithm: CoseAlgorithm::ES256.to_i32(),
            sign_count: 0,
            created: 0,
            discoverable: true,
            cred_protect: 0,
            backup_state: crate::types::CredentialBackupState::NotEligible,
            cred_random: None,
        };

        callbacks.write_credential(&cred1).unwrap();
        callbacks.write_credential(&cred2).unwrap();

        // Verify credentials were added
        assert_eq!(callbacks.credential_count().unwrap(), 2);

        // Create authenticator and call delete_all_credentials
        let config = AuthenticatorConfig::new();
        let auth = Authenticator::new(config, callbacks);

        auth.delete_all_credentials().unwrap();

        // Verify all credentials were deleted
        assert_eq!(delete_count.load(Ordering::SeqCst), 2);

        #[cfg(feature = "std")]
        assert_eq!(credentials.lock().unwrap().len(), 0);

        #[cfg(not(feature = "std"))]
        assert_eq!(credentials.lock().len(), 0);
    }

    #[test]
    fn test_reset_deletes_credentials() {
        use alloc::collections::BTreeMap;
        use alloc::sync::Arc;

        #[cfg(feature = "std")]
        use std::sync::Mutex;

        #[cfg(not(feature = "std"))]
        use spin::Mutex;

        // Mock callbacks with credential storage
        struct StorageCallbacks {
            credentials: Arc<Mutex<BTreeMap<Vec<u8>, Credential>>>,
        }

        impl PlatformCallbacks for StorageCallbacks {
            fn get_timestamp_ms(&self) -> u64 {
                0
            }
        }

        impl UserInteractionCallbacks for StorageCallbacks {
            fn request_up(
                &self,
                _info: &str,
                _user_name: Option<&str>,
                _rp_id: &str,
            ) -> Result<UpResult, StatusCode> {
                Ok(UpResult::Accepted)
            }

            fn request_uv(
                &self,
                _info: &str,
                _user_name: Option<&str>,
                _rp_id: &str,
            ) -> Result<UvResult, StatusCode> {
                Ok(UvResult::Accepted)
            }

            fn select_credential(
                &self,
                _rp_id: &str,
                _user_names: &[String],
            ) -> Result<usize, StatusCode> {
                Ok(0)
            }
        }

        impl CredentialStorageCallbacks for StorageCallbacks {
            fn write_credential(&self, credential: &Credential) -> Result<(), StatusCode> {
                #[cfg(feature = "std")]
                let mut creds = self.credentials.lock().unwrap();

                #[cfg(not(feature = "std"))]
                let mut creds = self.credentials.lock();

                creds.insert(credential.id.clone(), credential.clone());
                Ok(())
            }

            fn delete_credential(&self, credential_id: &[u8]) -> Result<(), StatusCode> {
                #[cfg(feature = "std")]
                let mut creds = self.credentials.lock().unwrap();

                #[cfg(not(feature = "std"))]
                let mut creds = self.credentials.lock();

                creds.remove(credential_id);
                Ok(())
            }

            fn read_credentials(
                &self,
                rp_id: &str,
                _user_id: Option<&[u8]>,
            ) -> Result<Vec<Credential>, StatusCode> {
                #[cfg(feature = "std")]
                let creds = self.credentials.lock().unwrap();

                #[cfg(not(feature = "std"))]
                let creds = self.credentials.lock();

                let filtered: Vec<Credential> = creds
                    .values()
                    .filter(|c| c.rp_id == rp_id)
                    .cloned()
                    .collect();
                Ok(filtered)
            }

            fn credential_exists(&self, credential_id: &[u8]) -> Result<bool, StatusCode> {
                #[cfg(feature = "std")]
                let creds = self.credentials.lock().unwrap();

                #[cfg(not(feature = "std"))]
                let creds = self.credentials.lock();

                Ok(creds.contains_key(credential_id))
            }

            fn get_credential(&self, credential_id: &[u8]) -> Result<Credential, StatusCode> {
                #[cfg(feature = "std")]
                let creds = self.credentials.lock().unwrap();

                #[cfg(not(feature = "std"))]
                let creds = self.credentials.lock();

                creds
                    .get(credential_id)
                    .cloned()
                    .ok_or(StatusCode::NoCredentials)
            }

            fn update_credential(&self, credential: &Credential) -> Result<(), StatusCode> {
                #[cfg(feature = "std")]
                let mut creds = self.credentials.lock().unwrap();

                #[cfg(not(feature = "std"))]
                let mut creds = self.credentials.lock();

                creds.insert(credential.id.clone(), credential.clone());
                Ok(())
            }

            fn enumerate_rps(&self) -> Result<Vec<(String, Option<String>, usize)>, StatusCode> {
                #[cfg(feature = "std")]
                let creds = self.credentials.lock().unwrap();

                #[cfg(not(feature = "std"))]
                let creds = self.credentials.lock();

                let mut rp_map: BTreeMap<String, (Option<String>, usize)> = BTreeMap::new();

                for cred in creds.values() {
                    let entry = rp_map
                        .entry(cred.rp_id.clone())
                        .or_insert((Some(cred.rp_id.clone()), 0));
                    entry.1 += 1;
                }

                let result: Vec<(String, Option<String>, usize)> = rp_map
                    .into_iter()
                    .map(|(rp_id, (rp_name, count))| (rp_id, rp_name, count))
                    .collect();

                Ok(result)
            }

            fn credential_count(&self) -> Result<usize, StatusCode> {
                #[cfg(feature = "std")]
                let creds = self.credentials.lock().unwrap();

                #[cfg(not(feature = "std"))]
                let creds = self.credentials.lock();

                Ok(creds.len())
            }
        }

        let credentials = Arc::new(Mutex::new(BTreeMap::new()));
        let callbacks = StorageCallbacks {
            credentials: credentials.clone(),
        };

        // Add test credentials
        let cred = Credential {
            id: vec![1, 2, 3],
            rp_id: "example.com".to_string(),
            rp_name: Some("Example".to_string()),
            user_id: vec![1],
            user_name: Some("user1".to_string()),
            user_display_name: None,
            key: crate::key_provider::CredentialKey::software(crate::SecBytes::from_slice(
                &[0u8; 32],
            )),
            algorithm: CoseAlgorithm::ES256.to_i32(),
            sign_count: 0,
            created: 0,
            discoverable: true,
            cred_protect: 0,
            backup_state: crate::types::CredentialBackupState::NotEligible,
            cred_random: None,
        };

        callbacks.write_credential(&cred).unwrap();
        assert_eq!(callbacks.credential_count().unwrap(), 1);

        // Create authenticator and reset
        let config = AuthenticatorConfig::new();
        let mut auth = Authenticator::new(config, callbacks);
        auth.set_pin("1234").unwrap();
        auth.reset().unwrap();

        // Verify reset cleared PIN and deleted credentials
        assert!(!auth.is_pin_set());
        assert_eq!(auth.pin_retries(), MAX_PIN_RETRIES);

        #[cfg(feature = "std")]
        assert_eq!(credentials.lock().unwrap().len(), 0);

        #[cfg(not(feature = "std"))]
        assert_eq!(credentials.lock().len(), 0);
    }

    #[test]
    fn test_min_pin_length() {
        let mut auth = create_test_authenticator();
        assert_eq!(auth.min_pin_length(), 4);

        auth.set_min_pin_length(8).unwrap();
        assert_eq!(auth.min_pin_length(), 8);

        // PIN too short for new minimum
        let result = auth.set_pin("1234");
        assert_eq!(result, Err(StatusCode::PinPolicyViolation));

        // PIN meets new minimum
        assert!(auth.set_pin("12345678").is_ok());
    }

    #[test]
    fn test_built_in_uv_state_machine_preserves_capability() {
        let config = AuthenticatorConfig::new().with_options(AuthenticatorOptions {
            uv: Some(true),
            ..AuthenticatorOptions::new()
        });
        let mut auth = Authenticator::new(config, MockCallbacks);

        assert_eq!(auth.built_in_uv_state(), BuiltInUvState::Configured);
        auth.set_built_in_uv_state(BuiltInUvState::SupportedNotConfigured)
            .unwrap();
        assert_eq!(
            auth.built_in_uv_state(),
            BuiltInUvState::SupportedNotConfigured
        );
        assert_eq!(auth.config().options.uv, Some(true));
        assert!(!auth.has_built_in_uv_enabled());

        auth.set_built_in_uv_configured(true).unwrap();
        assert_eq!(auth.built_in_uv_state(), BuiltInUvState::Configured);
        assert!(auth.has_built_in_uv_enabled());

        let config = AuthenticatorConfig::new().with_options(AuthenticatorOptions {
            uv: None,
            ..AuthenticatorOptions::new()
        });
        let mut unsupported = Authenticator::new(config, MockCallbacks);

        assert_eq!(unsupported.built_in_uv_state(), BuiltInUvState::Unsupported);
        assert_eq!(
            unsupported.set_built_in_uv_configured(true),
            Err(StatusCode::UnsupportedOption)
        );
        assert_eq!(unsupported.config().options.uv, None);
    }

    #[test]
    fn test_has_built_in_uv_enabled() {
        // Test with UV disabled
        let config = AuthenticatorConfig::new().with_options(AuthenticatorOptions {
            uv: None,
            ..AuthenticatorOptions::new()
        });
        let auth = Authenticator::new(config, MockCallbacks);
        assert!(!auth.has_built_in_uv_enabled());

        // Test with UV enabled
        let config = AuthenticatorConfig::new().with_options(AuthenticatorOptions {
            uv: Some(true),
            ..AuthenticatorOptions::new()
        });
        let auth = Authenticator::new(config, MockCallbacks);
        assert!(auth.has_built_in_uv_enabled());

        // Test with UV explicitly disabled
        let config = AuthenticatorConfig::new().with_options(AuthenticatorOptions {
            uv: Some(false),
            ..AuthenticatorOptions::new()
        });
        let auth = Authenticator::new(config, MockCallbacks);
        assert!(!auth.has_built_in_uv_enabled());
    }

    #[test]
    fn test_is_protected_by_uv() {
        // Test with no UV protection
        let config = AuthenticatorConfig::new().with_options(AuthenticatorOptions {
            uv: None,
            ..AuthenticatorOptions::new()
        });
        let mut auth = Authenticator::new(config, MockCallbacks);
        assert!(!auth.is_protected_by_uv());

        // Test with PIN set
        auth.set_pin("1234").unwrap();
        assert!(auth.is_protected_by_uv());

        // Test with built-in UV enabled (no PIN)
        let config = AuthenticatorConfig::new().with_options(AuthenticatorOptions {
            uv: Some(true),
            ..AuthenticatorOptions::new()
        });
        let auth = Authenticator::new(config, MockCallbacks);
        assert!(auth.is_protected_by_uv());

        // Test with both PIN and built-in UV
        let config = AuthenticatorConfig::new().with_options(AuthenticatorOptions {
            uv: Some(true),
            ..AuthenticatorOptions::new()
        });
        let mut auth = Authenticator::new(config, MockCallbacks);
        auth.set_pin("1234").unwrap();
        assert!(auth.is_protected_by_uv());
    }

    #[test]
    fn test_pin_storage_persistence() {
        use alloc::sync::Arc;
        use core::sync::atomic::{AtomicUsize, Ordering};

        #[cfg(feature = "std")]
        use std::sync::Mutex;

        #[cfg(not(feature = "std"))]
        use spin::Mutex;

        /// Mock PIN storage that tracks save/load calls
        struct MockPinStorage {
            state: Arc<Mutex<Option<PinState>>>,
            save_count: Arc<AtomicUsize>,
            load_count: Arc<AtomicUsize>,
        }

        impl MockPinStorage {
            fn new() -> Self {
                Self {
                    state: Arc::new(Mutex::new(None)),
                    save_count: Arc::new(AtomicUsize::new(0)),
                    load_count: Arc::new(AtomicUsize::new(0)),
                }
            }

            fn with_state(state: PinState) -> Self {
                Self {
                    state: Arc::new(Mutex::new(Some(state))),
                    save_count: Arc::new(AtomicUsize::new(0)),
                    load_count: Arc::new(AtomicUsize::new(0)),
                }
            }
        }

        impl crate::callbacks::PinStorageCallbacks for MockPinStorage {
            fn load_pin_state(&self) -> Result<PinState, StatusCode> {
                self.load_count.fetch_add(1, Ordering::SeqCst);

                #[cfg(feature = "std")]
                let guard = self.state.lock().unwrap();

                #[cfg(not(feature = "std"))]
                let guard = self.state.lock();

                guard.clone().ok_or(StatusCode::Other)
            }

            fn save_pin_state(&self, state: &PinState) -> Result<(), StatusCode> {
                self.save_count.fetch_add(1, Ordering::SeqCst);

                #[cfg(feature = "std")]
                let mut guard = self.state.lock().unwrap();

                #[cfg(not(feature = "std"))]
                let mut guard = self.state.lock();

                *guard = Some(state.clone());
                Ok(())
            }
        }

        // Test 1: Storage is called when setting PIN
        let storage = MockPinStorage::new();
        let save_count = storage.save_count.clone();
        let state = storage.state.clone();

        let config = AuthenticatorConfig::new();
        let mut auth = Authenticator::new(config, MockCallbacks).with_pin_storage(storage);

        assert!(!auth.is_pin_set());
        auth.set_pin("1234").unwrap();
        assert!(auth.is_pin_set());

        // Verify save was called (once for set_pin)
        assert_eq!(save_count.load(Ordering::SeqCst), 1);

        // Verify state was persisted
        #[cfg(feature = "std")]
        let persisted = state.lock().unwrap().clone().unwrap();

        #[cfg(not(feature = "std"))]
        let persisted = state.lock().clone().unwrap();

        assert!(persisted.is_pin_set());
        assert_eq!(persisted.retries, MAX_PIN_RETRIES);
        assert_eq!(persisted.version, 1);

        // Test 2: Storage is loaded on construction
        let mut initial_state = PinState::new();
        initial_state.pin_hash = Some(SecPinHash::new([0x42u8; 32]));
        initial_state.retries = 5;
        initial_state.min_pin_length = 6;
        initial_state.version = 10;

        let storage = MockPinStorage::with_state(initial_state);
        let load_count = storage.load_count.clone();

        let config = AuthenticatorConfig::new();
        let auth = Authenticator::new(config, MockCallbacks).with_pin_storage(storage);

        // Verify load was called
        assert_eq!(load_count.load(Ordering::SeqCst), 1);

        // Verify state was loaded
        assert!(auth.is_pin_set());
        assert_eq!(auth.pin_retries(), 5);
        assert_eq!(auth.min_pin_length(), 6);

        // Test 3: Failed PIN verification decrements retries and persists
        let mut initial_state = PinState::new();
        // Set a known PIN hash (SHA-256 of "1234")
        let hash = sha2::Sha256::digest(b"1234");
        initial_state.pin_hash = Some(SecPinHash::new(hash.into()));
        initial_state.retries = MAX_PIN_RETRIES;

        let storage = MockPinStorage::with_state(initial_state);
        let save_count = storage.save_count.clone();
        let state = storage.state.clone();

        let config = AuthenticatorConfig::new();
        let mut auth = Authenticator::new(config, MockCallbacks).with_pin_storage(storage);

        // Wrong PIN should decrement retries
        let result = auth.verify_pin("wrong");
        assert_eq!(result, Err(StatusCode::PinInvalid));
        assert_eq!(auth.pin_retries(), MAX_PIN_RETRIES - 1);

        // Verify save was called
        assert!(save_count.load(Ordering::SeqCst) >= 1);

        // Verify persisted state has decremented retries
        #[cfg(feature = "std")]
        let persisted = state.lock().unwrap().clone().unwrap();

        #[cfg(not(feature = "std"))]
        let persisted = state.lock().clone().unwrap();

        assert_eq!(persisted.retries, MAX_PIN_RETRIES - 1);

        // Test 4: Successful PIN verification resets retries and persists
        let result = auth.verify_pin("1234");
        assert!(result.is_ok());
        assert_eq!(auth.pin_retries(), MAX_PIN_RETRIES);

        #[cfg(feature = "std")]
        let persisted = state.lock().unwrap().clone().unwrap();

        #[cfg(not(feature = "std"))]
        let persisted = state.lock().clone().unwrap();

        assert_eq!(persisted.retries, MAX_PIN_RETRIES);

        // Test 5: Reset clears PIN state and persists
        let mut initial_state = PinState::new();
        let hash = sha2::Sha256::digest(b"1234");
        initial_state.pin_hash = Some(SecPinHash::new(hash.into()));
        initial_state.retries = 3;
        initial_state.min_pin_length = 8;

        let storage = MockPinStorage::with_state(initial_state);
        let state = storage.state.clone();

        let config = AuthenticatorConfig::new();
        let mut auth = Authenticator::new(config, MockCallbacks).with_pin_storage(storage);

        assert!(auth.is_pin_set());
        auth.reset().unwrap();
        assert!(!auth.is_pin_set());

        #[cfg(feature = "std")]
        let persisted = state.lock().unwrap().clone().unwrap();

        #[cfg(not(feature = "std"))]
        let persisted = state.lock().clone().unwrap();

        assert!(!persisted.is_pin_set());
        assert_eq!(persisted.retries, MAX_PIN_RETRIES);
        assert_eq!(persisted.min_pin_length, 4); // Reset to default
    }

    #[test]
    fn test_configurable_max_pin_retries() {
        // Create authenticator with custom max PIN retries
        let config = AuthenticatorConfig::new().with_max_pin_retries(5);
        let mut auth = Authenticator::new(config, MockCallbacks);

        // Set PIN
        auth.set_pin("1234").unwrap();

        // Verify retries is set to custom value
        assert_eq!(auth.pin_retries(), 5);

        // Exhaust retries across sessions (3 consecutive failures block per session)
        for _ in 0..3 {
            let _ = auth.verify_pin("wrong");
        }
        assert!(auth.is_pin_auth_blocked());
        assert_eq!(auth.pin_retries(), 2);

        // Simulate restart: clear consecutive failures
        auth.pin_consecutive_failures = 0;

        for _ in 0..2 {
            let _ = auth.verify_pin("wrong");
        }

        // Should be blocked
        assert!(auth.is_pin_blocked());
        assert_eq!(auth.verify_pin("1234"), Err(StatusCode::PinBlocked));
    }

    #[test]
    fn test_reset_uv_retries_uses_configured_max() {
        let config = AuthenticatorConfig::new().with_max_pin_retries(8);
        let mut auth = Authenticator::new(config, MockCallbacks);

        assert_eq!(auth.uv_retries(), 8);

        for _ in 0..8 {
            auth.decrement_uv_retries();
        }
        assert_eq!(auth.uv_retries(), 0);

        auth.reset_uv_retries();
        assert_eq!(auth.uv_retries(), 8);
    }

    #[test]
    fn test_max_pin_retries_validation() {
        // Valid values should work
        let config = AuthenticatorConfig::new().with_max_pin_retries(1);
        assert_eq!(config.max_pin_retries, 1);

        let config = AuthenticatorConfig::new().with_max_pin_retries(8);
        assert_eq!(config.max_pin_retries, 8);
    }

    #[test]
    fn test_auto_lock_timeout() {
        // Create authenticator with auto-lock timeout of 60 seconds
        let config = AuthenticatorConfig::new()
            .with_max_pin_retries(3)
            .with_auto_lock_timeout(60);
        let mut auth = Authenticator::new(config, MockCallbacks);

        // Set PIN
        auth.set_pin("1234").unwrap();

        // Exhaust retries
        for _ in 0..3 {
            let _ = auth.verify_pin("wrong");
        }

        // Should be temporarily locked
        assert!(auth.is_pin_locked());
        assert_eq!(auth.verify_pin("1234"), Err(StatusCode::PinBlocked));
    }

    #[test]
    fn test_pin_state_lock_methods() {
        let mut state = PinState::new();

        // Initially not locked
        assert!(!state.is_locked(0));

        // Lock for 60 seconds (60000 ms)
        state.lock(60000);
        assert!(state.is_locked(30000)); // Before lock expires
        assert!(!state.is_locked(70000)); // After lock expires

        // Unlock
        state.unlock();
        assert!(!state.is_locked(0));
        assert!(!state.is_locked(100000));
    }

    #[test]
    fn test_pin_locked_until_persistence() {
        // Test that locked_until is serialized/deserialized correctly
        let mut state = PinState::new();
        state.lock(123456789);

        // Serialize
        let mut buf = Vec::new();
        crate::cbor::into_writer(&state, &mut buf).expect("CBOR serialization failed");

        // Deserialize
        let restored: PinState = crate::cbor::decode(&buf).expect("CBOR deserialization failed");

        assert_eq!(restored.locked_until, Some(123456789));
    }

    #[test]
    fn test_pin_correct_resets_lock() {
        // Create authenticator with auto-lock
        let config = AuthenticatorConfig::new()
            .with_max_pin_retries(2)
            .with_auto_lock_timeout(60);
        let mut auth = Authenticator::new(config, MockCallbacks);

        // Set PIN
        auth.set_pin("1234").unwrap();

        // Wrong attempt
        let _ = auth.verify_pin("wrong");
        assert_eq!(auth.pin_retries(), 1);

        // Correct PIN should reset retries and clear any lock
        auth.verify_pin("1234").unwrap();
        assert_eq!(auth.pin_retries(), 2);
        assert!(!auth.is_pin_locked());
    }

    #[test]
    fn test_wrap_unwrap_credential_v1_software() {
        let auth = create_test_authenticator();
        let key = crate::key_provider::CredentialKey::software(SecBytes::from_slice(&[42u8; 32]));
        let rp_id = "example.com";
        let algorithm = -7i32;

        let wrapped = auth.wrap_credential_v1(&key, rp_id, algorithm).unwrap();
        assert_eq!(wrapped[0], 1);

        let (unwrapped_key, unwrapped_rp_id, unwrapped_alg) =
            auth.unwrap_credential(&wrapped).unwrap();
        assert_eq!(unwrapped_key.material.as_slice(), key.material.as_slice());
        assert!(unwrapped_key.provider.is_software());
        assert_eq!(unwrapped_rp_id, rp_id);
        assert_eq!(unwrapped_alg, algorithm);
    }

    #[test]
    fn test_wrap_unwrap_credential_v2_external() {
        let mut config = AuthenticatorConfig::new();
        config.max_credential_id_length = Some(512);
        let auth = Authenticator::new(config, MockCallbacks);
        let key = crate::key_provider::CredentialKey::new(
            crate::key_provider::CredentialKeyProviderId::new(b"tpm-v1"),
            2,
            SecBytes::from_slice(&[0xABu8; 128]),
        );
        let rp_id = "example.com";
        let algorithm = -7i32;

        let wrapped = auth.wrap_credential_v2(&key, rp_id, algorithm).unwrap();
        assert_eq!(wrapped[0], 2);

        let (unwrapped_key, unwrapped_rp_id, unwrapped_alg) =
            auth.unwrap_credential(&wrapped).unwrap();
        assert_eq!(unwrapped_key.provider.as_bytes(), b"tpm-v1");
        assert_eq!(unwrapped_key.format_version, 2);
        assert_eq!(unwrapped_key.material.as_slice(), key.material.as_slice());
        assert_eq!(unwrapped_rp_id, rp_id);
        assert_eq!(unwrapped_alg, algorithm);
    }

    #[test]
    fn test_wrap_unwrap_credential_v2_long_rp_id() {
        let mut config = AuthenticatorConfig::new();
        config.max_credential_id_length = Some(1024);
        let auth = Authenticator::new(config, MockCallbacks);
        let key = crate::key_provider::CredentialKey::new(
            crate::key_provider::CredentialKeyProviderId::new(b"custom"),
            1,
            SecBytes::from_slice(&[0xCDu8; 64]),
        );
        let rp_id = "a".repeat(256);
        let algorithm = -7i32;

        let wrapped = auth.wrap_credential_v2(&key, &rp_id, algorithm).unwrap();
        let (unwrapped_key, unwrapped_rp_id, unwrapped_alg) =
            auth.unwrap_credential(&wrapped).unwrap();
        assert_eq!(unwrapped_key.material.as_slice(), key.material.as_slice());
        assert_eq!(unwrapped_rp_id, rp_id);
        assert_eq!(unwrapped_alg, algorithm);
    }

    #[test]
    fn test_unwrap_credential_tampered_detected() {
        let mut config = AuthenticatorConfig::new();
        config.max_credential_id_length = Some(512);
        let auth = Authenticator::new(config, MockCallbacks);
        let key = crate::key_provider::CredentialKey::new(
            crate::key_provider::CredentialKeyProviderId::new(b"tpm-v1"),
            1,
            SecBytes::from_slice(&[0xABu8; 64]),
        );

        let mut wrapped = auth.wrap_credential_v2(&key, "example.com", -7).unwrap();
        let last = wrapped.len() - 1;
        wrapped[last] ^= 0xFF;

        let result = auth.unwrap_credential(&wrapped);
        assert!(result.is_err());
    }

    fn software_key() -> CredentialKey {
        CredentialKey::software(SecBytes::from_slice(&[42u8; 32]))
    }

    fn provider_key() -> CredentialKey {
        CredentialKey::new(
            crate::key_provider::CredentialKeyProviderId::new(b"tpm-v1"),
            2,
            SecBytes::from_slice(&[0xABu8; 64]),
        )
    }

    #[test]
    fn test_wrap_unwrap_credential_v4_software() {
        let auth = create_test_authenticator();
        let key = software_key();

        let wrapped = auth.wrap_credential(&key, "example.com", -7).unwrap();
        assert_eq!(wrapped[0], WRAPPED_V4);
        assert_eq!(wrapped.len(), 97);

        let (unwrapped_key, alg) = auth
            .unwrap_credential_for_rp(&wrapped, "example.com")
            .unwrap();
        assert_eq!(unwrapped_key.material.as_slice(), key.material.as_slice());
        assert!(unwrapped_key.provider.is_software());
        assert_eq!(unwrapped_key.format_version, 1);
        assert_eq!(alg, -7);
    }

    #[test]
    fn test_wrap_unwrap_credential_v4_provider() {
        let auth = create_test_authenticator();
        let key = provider_key();

        let wrapped = auth.wrap_credential(&key, "example.com", -8).unwrap();
        assert_eq!(wrapped[0], WRAPPED_V4);

        let (unwrapped_key, alg) = auth
            .unwrap_credential_for_rp(&wrapped, "example.com")
            .unwrap();
        assert_eq!(unwrapped_key.provider.as_bytes(), b"tpm-v1");
        assert_eq!(unwrapped_key.format_version, 2);
        assert_eq!(unwrapped_key.material.as_slice(), key.material.as_slice());
        assert_eq!(alg, -8);
    }

    #[test]
    fn test_wrapped_credential_is_bound_to_its_rp() {
        let auth = create_test_authenticator();
        for key in [software_key(), provider_key()] {
            let wrapped = auth.wrap_credential(&key, "example.com", -7).unwrap();
            for other in ["example.org", "sub.example.com", "", "Example.com"] {
                assert!(matches!(
                    auth.unwrap_credential_for_rp(&wrapped, other),
                    Err(StatusCode::InvalidParameter)
                ));
            }
            // The RP ID is not stored: the RP-less legacy API cannot read the ID.
            assert!(auth.unwrap_credential(&wrapped).is_err());
        }
    }

    #[test]
    fn test_wrapped_credential_length_does_not_depend_on_rp_id() {
        // CTAP: credential IDs must not exceed maxCredentialIdLength (getInfo,
        // 128 by default). Long RP IDs, e.g. a browser extension's origin
        // ("chrome-extension://" + 32 characters) or a 253-character domain,
        // used to produce longer IDs.
        let auth = create_test_authenticator();
        let max = auth.config().max_credential_id_length.unwrap();
        for key in [software_key(), provider_key()] {
            let short = auth.wrap_credential(&key, "a.io", -7).unwrap();
            for rp_id in [
                "chrome-extension://akcobkeppmnfeociijgeoomhlljaapop".to_string(),
                "a".repeat(253),
                "a".repeat(1024),
            ] {
                let wrapped = auth.wrap_credential(&key, &rp_id, -7).unwrap();
                assert_eq!(wrapped.len(), short.len());
                assert!(wrapped.len() <= max);
                assert!(auth.unwrap_credential_for_rp(&wrapped, &rp_id).is_ok());
            }
        }
    }

    #[test]
    fn test_legacy_wrapped_credentials_still_unwrap() {
        let mut config = AuthenticatorConfig::new();
        config.max_credential_id_length = Some(512);
        let auth = Authenticator::new(config, MockCallbacks);

        let v1 = auth
            .wrap_credential_v1(&software_key(), "example.com", -7)
            .unwrap();
        let v2 = auth
            .wrap_credential_v2(&provider_key(), "example.com", -7)
            .unwrap();
        assert_eq!((v1[0], v2[0]), (1, 2));

        for (id, provider) in [(&v1, &b"software"[..]), (&v2, &b"tpm-v1"[..])] {
            let (key, alg) = auth.unwrap_credential_for_rp(id, "example.com").unwrap();
            assert_eq!(alg, -7);
            if provider == b"tpm-v1" {
                assert_eq!(key.provider.as_bytes(), provider);
            } else {
                assert!(key.provider.is_software());
            }
            assert!(matches!(
                auth.unwrap_credential_for_rp(id, "example.org"),
                Err(StatusCode::InvalidParameter)
            ));
            let (_, stored_rp_id, _) = auth.unwrap_credential(id).unwrap();
            assert_eq!(stored_rp_id, "example.com");
        }
    }

    #[test]
    fn test_unwrap_credential_v4_tampered_detected() {
        let auth = create_test_authenticator();
        for key in [software_key(), provider_key()] {
            let wrapped = auth.wrap_credential(&key, "example.com", -7).unwrap();
            for at in [0, 1, 20, wrapped.len() - 1] {
                let mut tampered = wrapped.clone();
                tampered[at] ^= 0x01;
                assert!(
                    auth.unwrap_credential_for_rp(&tampered, "example.com")
                        .is_err()
                );
            }
            assert!(
                auth.unwrap_credential_for_rp(&wrapped[..wrapped.len() - 1], "example.com")
                    .is_err()
            );
        }
    }

    #[test]
    fn test_legacy_fixtures_survive_restart_with_stable_cred_random() {
        let mut config = AuthenticatorConfig::new();
        config.credential_wrapping_key = Some([0x42; 32]);
        let auth = Authenticator::new(config, MockCallbacks);

        // Fixed vectors from the original v1/v2/v3 layouts with key [0x42; 32],
        // IV 00..0f, RP example.com, software private key [42; 32], ES256.
        // Expected CredRandom values independently calculated with SHA-256/HMAC.
        let fixtures = [
            (
                concat!(
                    "01000102030405060708090a0b0c0d0e0fc104fa4c1a3df74994ac6c31987275df",
                    "ed55a4da20fc65e7c870c4b50c7213aae51e60524794bcc6b2b16574b708436f",
                    "278055393d1c83c43746782432cc727c"
                ),
                "69e7679f9199dbb8eb97fa47d72ffdd77f7dba2e1618d0c0abead4ef3c4e19af",
            ),
            (
                concat!(
                    "02000102030405060708090a0b0c0d0e0f4171d36d59e8a5b3755fd77a01bfb69c",
                    "450ea63a0c2274dda1c1abccb8ee08275d286ca4f2d39f15c367ad2916c600e1c",
                    "90c498f73fb2dc91774cc07789fceced9e016f5076e56fdb54301cec9dcdbde3",
                    "f93965eff0aa0f40ae7cc41456b9e68"
                ),
                "3d7b1d864f2d5f3d6bc8708df176c85259c21e3d1d9ef9b80912390bd53e56e1",
            ),
            (
                concat!(
                    "03000102030405060708090a0b0c0d0e0f4171d36d59e8a5b3755fd77a01bfb69c",
                    "450ea63a0c2274dda1c1abccb8ee08275d286ca4f2d39f15c367ad2916c600e1a",
                    "12c192379bfcb730503f6c7b67d01c54e00fa18cd15520f5f62fe8f08606cf8"
                ),
                "60a1be1d0daba1ec7f6b58cd4a8398f34672d235be6842ce2ac14157077a4a53",
            ),
        ];
        for (encoded_id, expected_random) in fixtures {
            let id = hex::decode(encoded_id).unwrap();
            let (key, alg, policy) = auth
                .unwrap_credential_with_policy(&id, "example.com")
                .unwrap();
            assert_eq!(key, software_key());
            assert_eq!(alg, -7);
            assert_eq!(policy, CredProtect::UserVerificationOptional);
            assert_eq!(
                hex::encode(auth.wrapped_cred_random(&id).as_slice()),
                expected_random
            );
            assert!(auth.unwrap_credential_for_rp(&id, "other.example").is_err());
        }
    }

    #[test]
    fn test_wrapped_v4_policy_and_key_separation() {
        let (encryption, mac) = wrapped_v4_keys(&[0x42; 32]);
        assert_ne!(*encryption, *mac);
        assert_ne!(*encryption, [0x42; 32]);
        assert_ne!(*mac, [0x42; 32]);

        let auth = create_test_authenticator();
        for policy in [
            CredProtect::UserVerificationOptional,
            CredProtect::UserVerificationOptionalWithCredentialIdList,
            CredProtect::UserVerificationRequired,
        ] {
            let id = auth
                .wrap_credential_with_policy(&software_key(), "example.com", -7, policy)
                .unwrap();
            assert_eq!(id.len(), 97);
            let (_, _, decoded_policy) = auth
                .unwrap_credential_with_policy(&id, "example.com")
                .unwrap();
            assert_eq!(decoded_policy, policy);
        }
    }

    #[test]
    fn test_wrapped_v4_length_boundaries() {
        for (limit, succeeds) in [(96, false), (97, true), (128, true)] {
            let mut config = AuthenticatorConfig::new();
            config.max_credential_id_length = Some(limit);
            let auth = Authenticator::new(config, MockCallbacks);
            assert_eq!(
                auth.wrap_credential(&software_key(), "example.com", -7)
                    .is_ok(),
                succeeds
            );
        }

        // Provider ID "tpm-v1" is 6 bytes; v4 metadata is 10 bytes.
        // 961 bytes of material yields a 1025-byte ID; 960 yields 1009.
        for limit in [None, Some(2048), Some(1023)] {
            let mut config = AuthenticatorConfig::new();
            config.max_credential_id_length = limit;
            let auth = Authenticator::new(config, MockCallbacks);
            for (material_len, succeeds) in [(960, true), (961, false)] {
                let key = CredentialKey::new(
                    crate::key_provider::CredentialKeyProviderId::new(b"tpm-v1"),
                    2,
                    SecBytes::from_slice(&vec![0xAB; material_len]),
                );
                let result = auth.wrap_credential(&key, "example.com", -7);
                if succeeds {
                    assert_eq!(result.unwrap().len(), 1009);
                } else {
                    assert!(matches!(result, Err(StatusCode::InvalidLength)));
                }
            }
        }
    }

    #[test]
    fn test_unwrap_credential_unknown_version() {
        let auth = create_test_authenticator();
        let mut data = vec![0u8; 64];
        data[0] = 99;
        assert!(auth.unwrap_credential(&data).is_err());
        assert!(auth.unwrap_credential_for_rp(&data, "example.com").is_err());
    }
}
