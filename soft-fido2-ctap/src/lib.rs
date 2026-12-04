//! Pure Rust CTAP (Client to Authenticator Protocol) implementation
//!
//! This crate provides the CTAP 2.0/2.1 protocol logic for FIDO2 authenticators.
//!
//! Implements the FIDO2 specification:
//! <https://fidoalliance.org/specs/fido-v2.2-rd-20230321/fido-client-to-authenticator-protocol-v2.2-rd-20230321.html>

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod algorithms;
pub mod authenticator;
#[cfg(feature = "transport")]
pub mod bridge;
pub mod callbacks;
pub mod cbor;
mod cbor_validate;
pub mod commands;
pub mod dispatcher;
pub mod extensions;
pub mod key_provider;
pub mod pin_token;
pub mod sec_bytes;
pub mod status;
#[cfg(test)]
pub mod test_utils;
pub mod types;

// Re-export commonly used types
pub use authenticator::{Authenticator, AuthenticatorConfig, BuiltInUvState};
#[cfg(feature = "transport")]
pub use bridge::TransportBridge;
pub use callbacks::{
    AuthenticatorCallbacks, CredentialStorageCallbacks, PinStorageCallbacks, UpResult,
    UserInteractionCallbacks, UvResult,
};
pub use dispatcher::CommandDispatcher;
pub use key_provider::{
    CredentialKey, CredentialKeyError, CredentialKeyProvider, CredentialKeyProviderId,
    GeneratedCredentialKey, SoftwareCredentialKeyProvider,
};
pub use pin_token::{Permission, PinToken, PinTokenManager};
pub use sec_bytes::{SecBytes, SecPinHash};
pub use status::{Result, StatusCode};
pub use types::{
    CoseAlgorithm, CredProtect, Credential, CredentialBackupState, PinState,
    PublicKeyCredentialDescriptor, PublicKeyCredentialParameters, RelyingParty, User,
};
