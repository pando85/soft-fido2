//! CTAP data types
//!
//! Core data structures used in CTAP protocol messages.
//! All types support CBOR serialization as required by the FIDO2 spec.

use crate::key_provider::CredentialKey;
use crate::sec_bytes::{SecBytes, SecPinHash};

use alloc::string::{String, ToString};
use alloc::vec::Vec;

#[cfg(feature = "std")]
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Authenticator data flags (FIDO2 spec section 6.1)
///
/// These flags are used in the authenticator data structure to indicate
/// which optional fields are present and what verification was performed.
pub mod auth_data_flags {
    /// User Present (UP) - bit 0
    pub const UP: u8 = 0x01;
    /// User Verified (UV) - bit 2
    pub const UV: u8 = 0x04;
    /// Backup Eligible (BE) - bit 3
    pub const BE: u8 = 0x08;
    /// Backup State (BS) - bit 4
    pub const BS: u8 = 0x10;
    /// Attested credential data (AT) - bit 6
    pub const AT: u8 = 0x40;
    /// Extension data (ED) - bit 7
    pub const ED: u8 = 0x80;
}

/// Relying Party information
///
/// Represents a web service that uses FIDO2 for authentication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelyingParty {
    /// Relying party identifier (e.g., "example.com")
    pub id: String,

    /// Human-readable name (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl RelyingParty {
    /// Create a new RelyingParty with just an ID
    pub fn new(id: String) -> Self {
        Self { id, name: None }
    }

    /// Create a new RelyingParty with ID and name
    pub fn with_name(id: String, name: String) -> Self {
        Self {
            id,
            name: Some(name),
        }
    }
}

/// User information
///
/// Represents the user account being registered or authenticated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    /// User handle - opaque identifier for the user
    #[serde(with = "serde_bytes")]
    pub id: Vec<u8>,

    /// Human-readable username (optional in some contexts)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,

    /// Human-readable display name (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

impl User {
    /// Create a new User with just an ID
    pub fn new(id: Vec<u8>) -> Self {
        Self {
            id,
            name: None,
            display_name: None,
        }
    }

    /// Create a new User with all fields
    pub fn with_details(id: Vec<u8>, name: String, display_name: String) -> Self {
        Self {
            id,
            name: Some(name),
            display_name: Some(display_name),
        }
    }
}

/// Public key credential descriptor
///
/// Identifies a credential by its type and ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyCredentialDescriptor {
    /// Credential ID
    #[serde(with = "serde_bytes")]
    pub id: Vec<u8>,

    /// Credential type (always "public-key" for FIDO2)
    pub r#type: String,

    /// Supported transports (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transports: Option<Vec<String>>,
}

impl PublicKeyCredentialDescriptor {
    /// Create a new public-key credential descriptor
    pub fn new(id: Vec<u8>) -> Self {
        Self {
            r#type: "public-key".to_string(),
            id,
            transports: None,
        }
    }

    /// Create with specific transports
    pub fn with_transports(id: Vec<u8>, transports: Vec<String>) -> Self {
        Self {
            r#type: "public-key".to_string(),
            id,
            transports: Some(transports),
        }
    }
}

/// Public key credential parameters
///
/// Specifies an acceptable credential type and algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyCredentialParameters {
    /// Credential type
    #[serde(rename = "type")]
    pub cred_type: String,

    /// COSE algorithm identifier
    pub alg: i32,
}

impl PublicKeyCredentialParameters {
    /// ES256 algorithm (P-256 + SHA-256)
    pub fn es256() -> Self {
        Self {
            cred_type: "public-key".to_string(),
            alg: -7,
        }
    }

    /// Create new credential parameters
    pub fn new(cred_type: String, alg: i32) -> Self {
        Self { cred_type, alg }
    }
}

/// COSE algorithm identifiers
///
/// Common COSE algorithm identifiers used in FIDO2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[repr(i32)]
pub enum CoseAlgorithm {
    /// ES256 (ECDSA with P-256 and SHA-256)
    ES256 = -7,
    /// EdDSA
    EdDSA = -8,
    /// ES384 (ECDSA with P-384 and SHA-384)
    ES384 = -35,
    /// Fully specified ECDSA P-384 with SHA-384 (RFC 9864)
    ESP384 = -51,
    /// ES512 (ECDSA with P-521 and SHA-512)
    ES512 = -36,
    /// RS256 (RSASSA-PKCS1-v1_5 with SHA-256)
    RS256 = -257,
}

impl CoseAlgorithm {
    /// Convert to i32 value
    pub fn to_i32(self) -> i32 {
        self as i32
    }

    /// Create from i32 value
    pub fn from_i32(value: i32) -> Option<Self> {
        match value {
            -7 => Some(Self::ES256),
            -8 => Some(Self::EdDSA),
            -35 => Some(Self::ES384),
            -51 => Some(Self::ESP384),
            -36 => Some(Self::ES512),
            -257 => Some(Self::RS256),
            _ => None,
        }
    }
}

/// Authenticator options
///
/// Boolean options that control authenticator behavior.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatorOptions {
    /// Resident key (discoverable credential)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rk: Option<bool>,

    /// User presence
    #[serde(skip_serializing_if = "Option::is_none")]
    pub up: Option<bool>,

    /// User verification
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uv: Option<bool>,
}

impl AuthenticatorOptions {
    /// Create new empty options
    pub fn new() -> Self {
        Self::default()
    }

    /// Set resident key option
    pub fn with_rk(mut self, rk: bool) -> Self {
        self.rk = Some(rk);
        self
    }

    /// Set user presence option
    pub fn with_up(mut self, up: bool) -> Self {
        self.up = Some(up);
        self
    }

    /// Set user verification option
    pub fn with_uv(mut self, uv: bool) -> Self {
        self.uv = Some(uv);
        self
    }
}

/// Backup eligibility and state for a credential.
///
/// Models the three valid WebAuthn combinations, making `BE=0, BS=1`
/// unrepresentable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CredentialBackupState {
    /// Single-device credential (`BE=0, BS=0`).
    #[default]
    NotEligible,
    /// Multi-device credential that is not currently backed up (`BE=1, BS=0`).
    Eligible,
    /// Multi-device credential that is currently backed up (`BE=1, BS=1`).
    BackedUp,
}

impl CredentialBackupState {
    /// Authenticator-data flag bits for this state.
    pub const fn flags(self) -> u8 {
        match self {
            Self::NotEligible => 0,
            Self::Eligible => auth_data_flags::BE,
            Self::BackedUp => auth_data_flags::BE | auth_data_flags::BS,
        }
    }

    pub const fn is_eligible(self) -> bool {
        !matches!(self, Self::NotEligible)
    }

    pub const fn is_backed_up(self) -> bool {
        matches!(self, Self::BackedUp)
    }
}

/// Credential protection policy
///
/// Defines the level of protection for a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[repr(u8)]
pub enum CredProtect {
    /// User verification optional
    UserVerificationOptional = 0x01,
    /// User verification optional with credential ID list
    UserVerificationOptionalWithCredentialIdList = 0x02,
    /// User verification required
    UserVerificationRequired = 0x03,
}

impl CredProtect {
    /// Convert to u8 value
    pub fn to_u8(self) -> u8 {
        self as u8
    }

    /// Create from u8 value
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::UserVerificationOptional),
            0x02 => Some(Self::UserVerificationOptionalWithCredentialIdList),
            0x03 => Some(Self::UserVerificationRequired),
            _ => None,
        }
    }
}

/// Credential data stored by authenticator
///
/// Internal representation of a credential with all metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    /// Credential ID
    pub id: Vec<u8>,

    /// Relying party identifier
    pub rp_id: String,

    /// Creation timestamp (Unix timestamp)
    pub created: i64,

    /// Relying party name
    pub rp_name: Option<String>,

    /// User handle
    pub user_id: Vec<u8>,

    /// COSE algorithm identifier
    pub algorithm: i32,

    /// User name
    pub user_name: Option<String>,

    /// Signature counter
    pub sign_count: u32,

    /// Opaque credential key owned by the key provider
    pub key: CredentialKey,

    /// Credential protection level
    pub cred_protect: u8,

    /// Whether this is a discoverable credential
    pub discoverable: bool,

    /// Backup eligibility and current backup state.
    pub backup_state: CredentialBackupState,

    /// User display name
    pub user_display_name: Option<String>,

    /// HMAC-secret credential random (32 bytes)
    ///
    /// This is used by the hmac-secret extension to derive HMAC outputs.
    /// Generated during credential creation when hmac-secret is enabled.
    /// If None, hmac-secret extension is not supported for this credential.
    pub cred_random: Option<SecBytes>,
}

impl Serialize for Credential {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("id", &serde_bytes::Bytes::new(&self.id))?;
        map.serialize_entry("rp_id", &self.rp_id)?;
        map.serialize_entry("created", &self.created)?;
        map.serialize_entry("rp_name", &self.rp_name)?;
        map.serialize_entry("user_id", &serde_bytes::Bytes::new(&self.user_id))?;
        map.serialize_entry("algorithm", &self.algorithm)?;
        map.serialize_entry("user_name", &self.user_name)?;
        map.serialize_entry("sign_count", &self.sign_count)?;
        map.serialize_entry("key", &self.key)?;
        map.serialize_entry("cred_protect", &self.cred_protect)?;
        map.serialize_entry("discoverable", &self.discoverable)?;
        map.serialize_entry("backup_state", &self.backup_state)?;
        map.serialize_entry("user_display_name", &self.user_display_name)?;
        if let Some(ref cr) = self.cred_random {
            map.serialize_entry("cred_random", cr)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Credential {
    fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = crate::cbor::Value::deserialize(deserializer)?;
        let map = match value {
            crate::cbor::Value::Map(m) => m,
            _ => return Err(serde::de::Error::custom("expected map")),
        };

        let mut id: Option<Vec<u8>> = None;
        let mut rp_id: Option<String> = None;
        let mut created: Option<i64> = None;
        let mut rp_name: Option<Option<String>> = None;
        let mut user_id: Option<Vec<u8>> = None;
        let mut algorithm: Option<i32> = None;
        let mut user_name: Option<Option<String>> = None;
        let mut sign_count: Option<u32> = None;
        let mut key: Option<CredentialKey> = None;
        let mut cred_protect: Option<u8> = None;
        let mut discoverable: Option<bool> = None;
        let mut backup_state: Option<CredentialBackupState> = None;
        let mut user_display_name: Option<Option<String>> = None;
        let mut cred_random: Option<Option<SecBytes>> = None;
        let mut legacy_private_key: Option<SecBytes> = None;

        for (k, v) in map {
            let key_str = match k {
                crate::cbor::Value::Text(s) => s,
                _ => continue,
            };
            match key_str.as_str() {
                "id" => {
                    if let crate::cbor::Value::Bytes(b) = v {
                        id = Some(b);
                    }
                }
                "rp_id" => {
                    if let crate::cbor::Value::Text(s) = v {
                        rp_id = Some(s);
                    }
                }
                "created" => {
                    if let crate::cbor::Value::Integer(i) = v {
                        created = Some(i as i64);
                    }
                }
                "rp_name" => match v {
                    crate::cbor::Value::Null => rp_name = Some(None),
                    crate::cbor::Value::Text(s) => rp_name = Some(Some(s)),
                    _ => {}
                },
                "user_id" => {
                    if let crate::cbor::Value::Bytes(b) = v {
                        user_id = Some(b);
                    }
                }
                "algorithm" => {
                    if let crate::cbor::Value::Integer(i) = v {
                        algorithm = Some(i as i32);
                    }
                }
                "user_name" => match v {
                    crate::cbor::Value::Null => user_name = Some(None),
                    crate::cbor::Value::Text(s) => user_name = Some(Some(s)),
                    _ => {}
                },
                "sign_count" => {
                    if let crate::cbor::Value::Integer(i) = v {
                        sign_count = Some(i as u32);
                    }
                }
                "key" => {
                    let k: CredentialKey =
                        crate::cbor::from_value(&v).map_err(serde::de::Error::custom)?;
                    key = Some(k);
                }
                "private_key" => {
                    if let crate::cbor::Value::Bytes(b) = v {
                        legacy_private_key = Some(SecBytes::from_slice(&b));
                    }
                }
                "cred_protect" => {
                    if let crate::cbor::Value::Integer(i) = v {
                        cred_protect = Some(i as u8);
                    }
                }
                "discoverable" => {
                    if let crate::cbor::Value::Bool(b) = v {
                        discoverable = Some(b);
                    }
                }
                "backup_state" => {
                    backup_state =
                        Some(crate::cbor::from_value(&v).map_err(serde::de::Error::custom)?);
                }
                "user_display_name" => match v {
                    crate::cbor::Value::Null => user_display_name = Some(None),
                    crate::cbor::Value::Text(s) => user_display_name = Some(Some(s)),
                    _ => {}
                },
                "cred_random" => match v {
                    crate::cbor::Value::Null => cred_random = Some(None),
                    crate::cbor::Value::Bytes(b) => {
                        cred_random = Some(Some(SecBytes::from_slice(&b)))
                    }
                    _ => {}
                },
                _ => {}
            }
        }

        let final_key = match key {
            Some(k) => k,
            None => {
                let pk = legacy_private_key
                    .ok_or_else(|| serde::de::Error::missing_field("key or private_key"))?;
                CredentialKey::software(pk)
            }
        };

        Ok(Credential {
            id: id.ok_or_else(|| serde::de::Error::missing_field("id"))?,
            rp_id: rp_id.ok_or_else(|| serde::de::Error::missing_field("rp_id"))?,
            created: created.ok_or_else(|| serde::de::Error::missing_field("created"))?,
            rp_name: rp_name.unwrap_or(None),
            user_id: user_id.ok_or_else(|| serde::de::Error::missing_field("user_id"))?,
            algorithm: algorithm.ok_or_else(|| serde::de::Error::missing_field("algorithm"))?,
            user_name: user_name.unwrap_or(None),
            sign_count: sign_count.ok_or_else(|| serde::de::Error::missing_field("sign_count"))?,
            key: final_key,
            cred_protect: cred_protect.unwrap_or(1),
            discoverable: discoverable
                .ok_or_else(|| serde::de::Error::missing_field("discoverable"))?,
            backup_state: backup_state.unwrap_or_default(),
            user_display_name: user_display_name.unwrap_or(None),
            cred_random: cred_random.unwrap_or(None),
        })
    }
}

impl Credential {
    /// Create a new credential with a credential key
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: Vec<u8>,
        rp_id: String,
        rp_name: Option<String>,
        user_id: Vec<u8>,
        user_name: Option<String>,
        user_display_name: Option<String>,
        algorithm: i32,
        key: CredentialKey,
        discoverable: bool,
    ) -> Self {
        Self::with_cred_random(
            id,
            rp_id,
            rp_name,
            user_id,
            user_name,
            user_display_name,
            algorithm,
            key,
            discoverable,
            None,
        )
    }

    /// Create a new credential with hmac-secret support
    #[allow(clippy::too_many_arguments)]
    pub fn with_cred_random(
        id: Vec<u8>,
        rp_id: String,
        rp_name: Option<String>,
        user_id: Vec<u8>,
        user_name: Option<String>,
        user_display_name: Option<String>,
        algorithm: i32,
        key: CredentialKey,
        discoverable: bool,
        cred_random: Option<SecBytes>,
    ) -> Self {
        Self {
            id,
            rp_id,
            created: current_timestamp(),
            rp_name,
            user_id,
            algorithm,
            user_name,
            sign_count: 0,
            key,
            cred_protect: CredProtect::UserVerificationOptional.to_u8(),
            discoverable,
            backup_state: CredentialBackupState::NotEligible,
            user_display_name,
            cred_random,
        }
    }
}

/// Get current Unix timestamp in seconds
#[cfg(feature = "std")]
fn current_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Get current Unix timestamp in seconds (no_std fallback)
#[cfg(not(feature = "std"))]
fn current_timestamp() -> i64 {
    // In no_std, return 0. Applications can override this by providing
    // their own time source.
    0
}

/// Authenticator transport types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthenticatorTransport {
    /// USB
    Usb,
    /// NFC
    Nfc,
    /// Bluetooth Low Energy
    Ble,
    /// Internal (platform authenticator)
    Internal,
}

impl AuthenticatorTransport {
    /// Convert to string
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Usb => "usb",
            Self::Nfc => "nfc",
            Self::Ble => "ble",
            Self::Internal => "internal",
        }
    }

    /// Parse from string
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "usb" => Some(Self::Usb),
            "nfc" => Some(Self::Nfc),
            "ble" => Some(Self::Ble),
            "internal" => Some(Self::Internal),
            _ => None,
        }
    }
}

/// Maximum PIN retry attempts before blocking
pub const MAX_PIN_RETRIES: u8 = 8;

/// Maximum UV retry attempts before blocking
pub const MAX_UV_RETRIES: u8 = 3;

/// Default minimum PIN length (Unicode code points)
pub const DEFAULT_MIN_PIN_LENGTH: u8 = 4;

/// Persistent PIN state for secure storage
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinState {
    /// SHA-256 hash of the PIN (None if no PIN set)
    pub pin_hash: Option<SecPinHash>,

    /// Remaining PIN retry attempts (0-8)
    pub retries: u8,

    /// Remaining UV retry attempts (0-3)
    ///
    /// This is persisted to prevent brute-force bypass via device restart.
    /// Uses serde default for backwards compatibility with existing stored state.
    #[serde(default = "default_uv_retries")]
    pub uv_retries: u8,

    /// Minimum PIN length in Unicode code points (4-63)
    pub min_pin_length: u8,

    /// State version for rollback detection
    pub version: u64,

    /// Force PIN change flag
    pub force_pin_change: bool,

    /// Timestamp when PIN is locked until (milliseconds since UNIX epoch)
    ///
    /// When set and the current time is before this timestamp, PIN authentication
    /// is blocked. If `None`, PIN is not locked.
    ///
    /// Used for auto-lock feature where PIN is temporarily blocked after
    /// max failed attempts for a configurable timeout period.
    #[serde(default)]
    pub locked_until: Option<u64>,

    /// Generation used to derive the active credential-wrapping key.
    /// Generation zero preserves credentials created before this field existed.
    #[serde(default)]
    pub credential_wrapping_generation: u64,
}

/// Default value for UV retries for serde deserialization
fn default_uv_retries() -> u8 {
    MAX_UV_RETRIES
}

impl Default for PinState {
    fn default() -> Self {
        Self::new()
    }
}

impl PinState {
    /// Create a new PIN state with no PIN set
    pub fn new() -> Self {
        Self {
            pin_hash: None,
            retries: MAX_PIN_RETRIES,
            uv_retries: MAX_UV_RETRIES,
            min_pin_length: DEFAULT_MIN_PIN_LENGTH,
            version: 0,
            force_pin_change: false,
            locked_until: None,
            credential_wrapping_generation: 0,
        }
    }

    /// Check if a PIN has been set
    pub fn is_pin_set(&self) -> bool {
        self.pin_hash.is_some()
    }

    /// Check if PIN is blocked (no retries remaining)
    pub fn is_blocked(&self) -> bool {
        self.retries == 0
    }

    /// Check if PIN is temporarily locked
    ///
    /// Returns `true` if `locked_until` is set and current time is before that timestamp.
    /// Returns `false` if not locked or lock has expired.
    pub fn is_locked(&self, current_time_ms: u64) -> bool {
        match self.locked_until {
            Some(locked_until) => current_time_ms < locked_until,
            None => false,
        }
    }

    /// Check if UV is blocked (no UV retries remaining)
    pub fn is_uv_blocked(&self) -> bool {
        self.uv_retries == 0
    }

    /// Increment version for state change
    pub fn increment_version(&mut self) {
        self.version = self.version.saturating_add(1);
    }

    /// Lock PIN until the specified timestamp
    ///
    /// # Arguments
    ///
    /// * `locked_until` - Unix timestamp in milliseconds when PIN will be unlocked
    pub fn lock(&mut self, locked_until: u64) {
        self.locked_until = Some(locked_until);
    }

    /// Unlock PIN (clear the lock)
    pub fn unlock(&mut self) {
        self.locked_until = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_relying_party() {
        let rp = RelyingParty::new("example.com".to_string());
        assert_eq!(rp.id, "example.com");
        assert_eq!(rp.name, None);

        let rp = RelyingParty::with_name("example.com".to_string(), "Example".to_string());
        assert_eq!(rp.name, Some("Example".to_string()));
    }

    #[test]
    fn test_user() {
        let user = User::new(vec![1, 2, 3, 4]);
        assert_eq!(user.id, vec![1, 2, 3, 4]);
        assert_eq!(user.name, None);

        let user = User::with_details(
            vec![1, 2, 3, 4],
            "john@example.com".to_string(),
            "John Doe".to_string(),
        );
        assert_eq!(user.name, Some("john@example.com".to_string()));
        assert_eq!(user.display_name, Some("John Doe".to_string()));
    }

    #[test]
    fn test_credential_descriptor() {
        let desc = PublicKeyCredentialDescriptor::new(vec![1, 2, 3]);
        assert_eq!(desc.r#type, "public-key");
        assert_eq!(desc.id, vec![1, 2, 3]);
        assert_eq!(desc.transports, None);

        let desc =
            PublicKeyCredentialDescriptor::with_transports(vec![1, 2, 3], vec!["usb".to_string()]);
        assert_eq!(desc.transports, Some(vec!["usb".to_string()]));
    }

    #[test]
    fn test_credential_backup_state_flags() {
        assert_eq!(CredentialBackupState::NotEligible.flags(), 0);
        assert_eq!(CredentialBackupState::Eligible.flags(), auth_data_flags::BE);
        assert_eq!(
            CredentialBackupState::BackedUp.flags(),
            auth_data_flags::BE | auth_data_flags::BS
        );
    }

    #[test]
    fn test_cose_algorithm() {
        assert_eq!(CoseAlgorithm::ES256.to_i32(), -7);
        assert_eq!(CoseAlgorithm::from_i32(-7), Some(CoseAlgorithm::ES256));
        assert_eq!(CoseAlgorithm::from_i32(999), None);
    }

    #[test]
    fn test_cred_protect() {
        assert_eq!(CredProtect::UserVerificationRequired.to_u8(), 0x03);
        assert_eq!(
            CredProtect::from_u8(0x03),
            Some(CredProtect::UserVerificationRequired)
        );
        assert_eq!(CredProtect::from_u8(0xFF), None);
    }

    #[test]
    fn test_authenticator_options() {
        let opts = AuthenticatorOptions::new().with_rk(true).with_uv(true);
        assert_eq!(opts.rk, Some(true));
        assert_eq!(opts.uv, Some(true));
        assert_eq!(opts.up, None);
    }

    #[test]
    fn test_credential_creation() {
        let cred = Credential::new(
            vec![1, 2, 3],
            "example.com".to_string(),
            Some("Example".to_string()),
            vec![4, 5, 6],
            Some("user@example.com".to_string()),
            Some("User Name".to_string()),
            -7,
            CredentialKey::software(SecBytes::new(vec![0u8; 32])),
            true,
        );

        assert_eq!(cred.id, vec![1, 2, 3]);
        assert_eq!(cred.rp_id, "example.com");
        assert_eq!(cred.sign_count, 0);
        assert!(cred.discoverable);
    }

    #[test]
    fn test_authenticator_transport() {
        assert_eq!(AuthenticatorTransport::Usb.as_str(), "usb");
        assert_eq!(
            AuthenticatorTransport::parse("usb"),
            Some(AuthenticatorTransport::Usb)
        );
        assert_eq!(AuthenticatorTransport::parse("invalid"), None);
    }

    #[test]
    fn test_cbor_serialization() {
        let rp = RelyingParty::with_name("example.com".to_string(), "Example".to_string());
        let mut buf = Vec::new();
        let result = crate::cbor::into_writer(&rp, &mut buf);
        assert!(result.is_ok());
    }

    #[test]
    fn test_pin_state_uv_retries() {
        // Default state should have MAX_UV_RETRIES
        let state = PinState::new();
        assert_eq!(state.uv_retries, MAX_UV_RETRIES);
        assert!(!state.is_uv_blocked());

        // Test UV blocking
        let mut state = PinState::new();
        state.uv_retries = 0;
        assert!(state.is_uv_blocked());
    }

    #[test]
    fn test_pin_state_cbor_round_trip() {
        // Create state with specific UV retries
        let mut state = PinState::new();
        state.uv_retries = 1; // Only 1 retry left
        state.retries = 5;
        state.version = 42;
        state.credential_wrapping_generation = 7;

        // Serialize to CBOR
        let mut buf = Vec::new();
        crate::cbor::into_writer(&state, &mut buf).expect("CBOR serialization failed");

        // Deserialize back
        let restored: PinState = crate::cbor::decode(&buf).expect("CBOR deserialization failed");

        assert_eq!(restored.uv_retries, 1, "UV retries should be preserved");
        assert_eq!(restored.retries, 5);
        assert_eq!(restored.version, 42);
        assert_eq!(restored.credential_wrapping_generation, 7);
    }
}
