# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v0.22.3](https://github.com/pando85/soft-fido2/tree/v0.22.3) - 2026-12-25

### Fixed

- ctap: Name what a token request allows when asking the user (#208) ([556f6fe](https://github.com/pando85/soft-fido2/commit/556f6fed72dd878fdd55bd46e3c34fa3d2048ab4))

## [v0.22.2](https://github.com/pando85/soft-fido2/tree/v0.22.2) - 2026-12-24

### Fixed

- ctap: Apply the PIN retry rules in the same order on every path (#204) ([ba4bbd6](https://github.com/pando85/soft-fido2/commit/ba4bbd685da67a85ed87054b24487804b5dd2add))

## [v0.22.1](https://github.com/pando85/soft-fido2/tree/v0.22.1) - 2026-12-23

### Fixed

- Skip CTAPHID keepalives when the client reads a response (#202) ([fbd6e74](https://github.com/pando85/soft-fido2/commit/fbd6e74d9ab5b3052f0ab5df2a735092eebb74d7))

### Build

- deps: Update dependency ubuntu to v26 (#198) ([6678ac5](https://github.com/pando85/soft-fido2/commit/6678ac5cdafc26fdd63cde66fc670394ebefe57a))

## [v0.22.0](https://github.com/pando85/soft-fido2/tree/v0.22.0) - 2026-12-18

### Added

- transport: Send CTAPHID keepalive while processing requests (#200) ([0d4bccf](https://github.com/pando85/soft-fido2/commit/0d4bccf865809fca9b858c79db9e4c30550a2b1d))

### Build

- deps: Update Rust crate ml-dsa to v0.1.3 (#197) ([521fddf](https://github.com/pando85/soft-fido2/commit/521fddf99621b327315902873ceac22aef875cb1))
- deps: Update clechasseur/rs-clippy-check action to v6.1.3 (#199) ([8389366](https://github.com/pando85/soft-fido2/commit/8389366217eebc3364446d76b388d913a10b1dc1))

## [Unreleased]

## [v0.21.0](https://github.com/pando85/soft-fido2/tree/v0.21.0) - 2026-12-06

### Added

- Shared COSE algorithm policy and public-key encoding, with provider capability filtering.
- Optional ES384 and ESP384 software credentials (P-384/SHA-384), including
  resident and wrapped credentials. Existing default algorithms are unchanged.
- Experimental ML-DSA-44 and ML-DSA-65 software credentials, gated by the
  `experimental-ml-dsa` Cargo feature and explicit registration configuration.
  ML-DSA-87 is not supported.
- Independent OpenSSL verification of P-384 and ML-DSA attestation/assertion
  signatures, including fragmented ML-DSA CTAPHID exchanges in memory.
- Preserve distinct provider key formats: v1 for legacy software keys, v2 for
  P-384 scalars, v3/v4 for ML-DSA-44/65 seeds.

### Security

- Honor explicit algorithm allowlists and reject unsupported algorithm/key-format
  combinations. Ed25519 identifier aliases require an enabled Ed25519 algorithm.
- ML-DSA is experimental, not a production security or certification claim.
  Actual UHID/browser/RP interoperability, official known-answer vectors and
  independent implementation review remain outstanding. PIN/UV key agreement is
  unchanged and is not post-quantum.
- New software key formats are not readable by older providers. Update all
  consumers before opting in; disabling new registration does not migrate or
  revoke an existing credential.

### Fixed

- Keep non-discoverable credential IDs independent of RP ID length (#190), and enforce both
  the configured limit and the 1023-byte protocol maximum before encryption.
- Separate wrapping encryption and MAC keys using HKDF-SHA-256 and authenticate the
  credential protection policy in new v4 IDs. Software IDs remain 97 bytes.
- Read v1, v2 and v3 IDs with their original derivations and optional protection
  policy. Existing IDs and hmac-secret outputs are unchanged; no storage migration
  is needed. Older versions cannot read new v4 IDs, and previously oversized IDs
  may still be filtered by the client.

### Deprecated

- `Authenticator::unwrap_credential` only reads v1/v2. Use
  `unwrap_credential_for_rp` with the expected RP ID for all formats.

## [v0.20.0](https://github.com/pando85/soft-fido2/tree/v0.20.0) - 2026-11-26

### Added

- Advertise hmac-secret in getInfo (#185) (#187) ([6b01ef0](https://github.com/pando85/soft-fido2/commit/6b01ef0adb5d8e9b4a5990b5c6f9a51b92222822))

### Fixed

- ctap: Require user presence for hmac-secret assertions (#186) ([77c37e6](https://github.com/pando85/soft-fido2/commit/77c37e6a06a34773048348f18da79b89062c8eaf))
- Use separate hmac-secret CredRandom values with and without user verification (#184) ([248890f](https://github.com/pando85/soft-fido2/commit/248890f0c2a4173db6cb4d9a9a2d224c2de43a9a))
- Answer hmac-secret for wrapped (non-discoverable) credentials (#183) ([c72fe6e](https://github.com/pando85/soft-fido2/commit/c72fe6e806c82961f02728f1c06f7b277c6ae109))

### Build

- deps: Update Rust crate nix to 0.32 (#181) ([acf607e](https://github.com/pando85/soft-fido2/commit/acf607ef9ed15c2d00c0a4de9678309734761810))
- deps: Update clechasseur/rs-clippy-check action to v6.1.2 (#182) ([bc6b4b4](https://github.com/pando85/soft-fido2/commit/bc6b4b40301fc28bbb7d2e10fef5744383a6162a))

## [v0.19.0](https://github.com/pando85/soft-fido2/tree/v0.19.0) - 2026-11-13

### Added

- Let callbacks refuse built-in uv without spending a retry (#179) ([e428516](https://github.com/pando85/soft-fido2/commit/e4285166a75c89f28535b71bcb0ab182df072fe0))

## [v0.18.0](https://github.com/pando85/soft-fido2/tree/v0.18.0) - 2026-11-12

### Fixed

- Default credprotect to level 2 when user verification was performed (#176) ([f632a56](https://github.com/pando85/soft-fido2/commit/f632a569e1321eeedf128d33be1cf75f7158eb57))

### Build

- deps: Update actions/checkout action to v7 (#166) ([dd59af6](https://github.com/pando85/soft-fido2/commit/dd59af6df9e0840c5fef0901bcd9b5d8176ae708))
- deps: Update clechasseur/rs-clippy-check action to v6.0.7 (#169) ([c5380ae](https://github.com/pando85/soft-fido2/commit/c5380aef3e478b8343548a255ecf5c8ff84d5ca0))
- deps: Update dependency rust to 1.98 (#170) ([7249dcb](https://github.com/pando85/soft-fido2/commit/7249dcb5bd7cee0b4f6bf61ff5e7c23bb43fc665))
- deps: Update clechasseur/rs-clippy-check action to v6.1.0 (#171) ([e352b88](https://github.com/pando85/soft-fido2/commit/e352b8829f8140a62d1e2c57c4c59535fa215031))
- deps: Update pre-commit hook alessandrojcm/commitlint-pre-commit-hook to v9.27.0 (#172) ([ef579a7](https://github.com/pando85/soft-fido2/commit/ef579a74aef7630005bc774d08a4b7f9ca095b91))
- deps: Update Rust crate serial_test to v4 (#168) ([a547de3](https://github.com/pando85/soft-fido2/commit/a547de3e37225b391ed140860310d05c0498ca51))
- deps: Update clechasseur/rs-clippy-check action to v6.1.1 (#174) ([d292a03](https://github.com/pando85/soft-fido2/commit/d292a0359e93129b6b88e80ed562c518ce96fcdb))
- deps: Update dependency rust to 1.99 (#173) ([4768ca0](https://github.com/pando85/soft-fido2/commit/4768ca081cf70f78550fdc57b9f009c07b19bac5))
- deps: Update Rust crate webauthn-rs to 0.6.0 (#175) ([7918b62](https://github.com/pando85/soft-fido2/commit/7918b62434e8dd939de0a5fd402dce6a39ac4b0d))

## [v0.17.0](https://github.com/pando85/soft-fido2/tree/v0.17.0) - 2026-08-05

### Added

- Add CTAP 2.3 negotiation and authorization regression matrix (#161) ([a86cda7](https://github.com/pando85/soft-fido2/commit/a86cda7))
- Gate advertised FIDO versions on mandatory feature completeness (#160) ([dc4737f](https://github.com/pando85/soft-fido2/commit/dc4737f))
- Detect wrapped credentials in makeCredential excludeList (#159) ([d665126](https://github.com/pando85/soft-fido2/commit/d665126))

### Fixed

- Align CTAP status-code values with FIDO_2_3 (#158) ([f2a72aa](https://github.com/pando85/soft-fido2/commit/f2a72aa))
- Restrict legacy getPinToken tokens to mc|ga permissions (#157) ([5653de5](https://github.com/pando85/soft-fido2/commit/5653de5))

### Build

- deps: Update dependency rust to 1.97 (#165) ([8b7e0ab](https://github.com/pando85/soft-fido2/commit/8b7e0ab92356c526ff193f3f6bf316df361958ab))

## [v0.16.2](https://github.com/pando85/soft-fido2/tree/v0.16.2) - 2026-08-05

### Fixed

- Model dynamic built-in UV state (#163) ([29012d7](https://github.com/pando85/soft-fido2/commit/29012d7a96869b923829345376c93d497d84522d))

## [v0.16.1](https://github.com/pando85/soft-fido2/tree/v0.16.1) - 2026-08-01

### Fixed

- Encode CTAP status in CTAPHID_CBOR responses (#143) ([095bbb1](https://github.com/pando85/soft-fido2/commit/095bbb177ef939cc7af49d062e68ede57dd1d864))
- Enforce RP scope for credential management tokens (#142) ([2fda897](https://github.com/pando85/soft-fido2/commit/2fda8975870296cc07a6b30bc3709ef238319ddb))
- Correct assertion continuation and counter semantics (#144) ([d5689f0](https://github.com/pando85/soft-fido2/commit/d5689f057db70bab54a1974190775f68864d7247))
- Report only implemented authenticator capabilities (#145) ([545cd3c](https://github.com/pando85/soft-fido2/commit/545cd3c3c6eb3f201b9d2ce72c8b654c983c431a))

### Build

- deps: Update Rust crate rand to 0.10 (#115) ([4109ab1](https://github.com/pando85/soft-fido2/commit/4109ab1884b447fbbbb37bdf26a16ae5eb95d420))

### Security

- Invalidate wrapped credentials on reset (#148) ([87bc639](https://github.com/pando85/soft-fido2/commit/87bc6396ad3d49f2c433f18aedbb9b14ff9680dd))
- Reject ambiguous CTAP CBOR encodings (#146) ([645b7ff](https://github.com/pando85/soft-fido2/commit/645b7ff11220e38c6f7254e275928d88cda35da9))
- Enforce PIN retry and token lifecycle semantics (#147) ([f8f43a1](https://github.com/pando85/soft-fido2/commit/f8f43a1a5f50321f5e07e17e3e8bc0c036456a7e))

## [v0.16.0](https://github.com/pando85/soft-fido2/tree/v0.16.0) - 2026-08-01

### Added

- Add credential backup eligibility and state support (#132) ([56a88ed](https://github.com/pando85/soft-fido2/commit/56a88ed8843eb8ecf6ed183f142744de51dd30e5))

## [v0.15.0](https://github.com/pando85/soft-fido2/tree/v0.15.0) - 2026-07-22

### Added

- Expose credential key provider in high-level authenticator (#126) ([1d8e244](https://github.com/pando85/soft-fido2/commit/1d8e2445cda291fd21732b680486a7b77301b0db))

## [v0.14.0](https://github.com/pando85/soft-fido2/tree/v0.14.0) - 2026-07-21

### Added

- Support opaque credential keys and external signing providers (#124) ([b0adc6e](https://github.com/pando85/soft-fido2/commit/b0adc6e415e55a053a1c98b768425a8c802eb922))

### Fixed

- Validate `CredentialKeyProviderId` length during deserialization to prevent exceeding `MAX_PROVIDER_ID_LENGTH`
- Reject unsupported algorithms in `SoftwareCredentialKeyProvider::generate` instead of silently falling through to ECDSA
- Validate `CredentialKey` `format_version` is within `u16` range during deserialization

## [v0.13.1](https://github.com/pando85/soft-fido2/tree/v0.13.1) - 2026-07-06

### Added

- Expose uv retry reset api (#114) ([b3e6ca5](https://github.com/pando85/soft-fido2/commit/b3e6ca5))

### Build

- deps: Update Rust crate spin to 0.12 (#106) ([473af76](https://github.com/pando85/soft-fido2/commit/473af76))
- deps: Update actions/checkout action to v7 (#109) ([bf9e086](https://github.com/pando85/soft-fido2/commit/bf9e086))
- deps: Update actions/cache action to v6 (#110) ([b6ac1fc](https://github.com/pando85/soft-fido2/commit/b6ac1fc))
- deps: Update clechasseur/rs-clippy-check action to v6.0.5 (#111) ([25b4d60](https://github.com/pando85/soft-fido2/commit/25b4d60))
- deps: Update pre-commit hook alessandrojcm/commitlint-pre-commit-hook to v9.26.0 (#112) ([761cd85](https://github.com/pando85/soft-fido2/commit/761cd85))
- deps: Update Rust crate p256 to 0.14 (#113) ([5777d36](https://github.com/pando85/soft-fido2/commit/5777d36))

## [v0.13.0](https://github.com/pando85/soft-fido2/tree/v0.13.0) - 2026-05-24

### Fixed

- Update sha2 and hmac to compatible versions for hkdf 0.13 ([4dc6d39](https://github.com/pando85/soft-fido2/commit/4dc6d39976c10ce9837252b403ad845666420767))
- Add KeyInit trait import for hmac 0.13 compatibility ([9a121b7](https://github.com/pando85/soft-fido2/commit/9a121b7ccd2fe3c079e3c89be8ada6dd7e5f0c12))
- Remove yanked core2 dependency, use cbor4ii Write trait (#99) ([dbde8e6](https://github.com/pando85/soft-fido2/commit/dbde8e6dfa2d16bf58f07d612650202606f929d5))
- Support getNextAssertion for resident credentials (#107) ([e599b62](https://github.com/pando85/soft-fido2/commit/e599b6223d4d795d49aa60b2c43afe312982ae3c))

### Build

- deps: Update Rust crate hkdf to 0.13 ([9676c13](https://github.com/pando85/soft-fido2/commit/9676c139d14cf56d057eca958e004f253af3cd4f))
- deps: Configure Renovate to group sha2, hmac, hkdf crates ([99f7c97](https://github.com/pando85/soft-fido2/commit/99f7c974cf4d5407c2a6920f10e0db23920d28c3))
- deps: Update Rust crate cbc to 0.2 (#95) ([6b3410c](https://github.com/pando85/soft-fido2/commit/6b3410c1bb417cb32b14ebe39f256571aa085a6b))
- deps: Update softprops/action-gh-release action to v3 (#96) ([6dd4dca](https://github.com/pando85/soft-fido2/commit/6dd4dca6df2d24658ee9a91ee932ab3b383e4a75))
- deps: Update clechasseur/rs-clippy-check action to v6 (#97) ([cae5a43](https://github.com/pando85/soft-fido2/commit/cae5a4349824e40c28dfb0a57c70f21a43dcfc0e))
- deps: Update clechasseur/rs-clippy-check action to v6.0.3 (#100) ([a9109d1](https://github.com/pando85/soft-fido2/commit/a9109d14094fcc3d836249e76bd945b15d74eb53))
- deps: Update pre-commit hook alessandrojcm/commitlint-pre-commit-hook to v9.25.0 (#101) ([6fb3015](https://github.com/pando85/soft-fido2/commit/6fb30156b09bcd50bbebc9720d470439337143eb))
- deps: Update clechasseur/rs-clippy-check action to v6.0.4 (#102) ([95e0aec](https://github.com/pando85/soft-fido2/commit/95e0aecd750226004bd5cc6a565fc2fa9ff31e41))
- deps: Update Rust crate spin to 0.11 (#103) ([0118539](https://github.com/pando85/soft-fido2/commit/0118539f3aad22460c3180ca3ce696a06b46ccd2))
- deps: Update mindsers/changelog-reader-action action to v2.3.0 (#104) ([c06f70f](https://github.com/pando85/soft-fido2/commit/c06f70f806a1e1ef827ee5490b0e791397d7b8ec))
- deps: Update mindsers/changelog-reader-action action to v2.4.0 (#105) ([c64bb97](https://github.com/pando85/soft-fido2/commit/c64bb97a52c8c7af14089779f6d6ee592eb94471))

## [v0.12.2](https://github.com/pando85/soft-fido2/tree/v0.12.2) - 2026-03-13

### Fixed

- Set up flag when user presence confirmed during pin token acquisition ([5488214](https://github.com/pando85/soft-fido2/commit/5488214b9d767d22780ccc794a7b4b76b58598fb))

## [v0.12.1](https://github.com/pando85/soft-fido2/tree/v0.12.1) - 2026-03-12

### Fix

- Return PuatRequired when PIN is set and UV fails ([2a7ae19](https://github.com/pando85/soft-fido2/commit/2a7ae19baa2c677edf316a72348d1ecdd0af5c83))

## [v0.12.0](https://github.com/pando85/soft-fido2/tree/v0.12.0) - 2026-03-12

### Added

- Add configurable PIN retry and auto-lock options ([d0034e1](https://github.com/pando85/soft-fido2/commit/d0034e1334fc7aa9ceafee7429503e2a145010a4))

## [v0.11.2](https://github.com/pando85/soft-fido2/tree/v0.11.2) - 2026-03-11

### Fixed

- Accept ssh eddsa enrollments ([a91f9b7](https://github.com/pando85/soft-fido2/commit/a91f9b7c26cd736c5708ec9380a93efbb1934a71))
- Accept hidden ed25519 ssh algorithms ([1e9d9ab](https://github.com/pando85/soft-fido2/commit/1e9d9ab88d1a5cc4bd2d5dd78d2c165e948ed30d))

### Testing

- Pin mozilla e2e to browser-safe algorithm advertisement ([4bf176b](https://github.com/pando85/soft-fido2/commit/4bf176b2588655f8cab9573937370291fc2a2b34))

## [v0.11.1](https://github.com/pando85/soft-fido2/tree/v0.11.1) - 2026-03-11

### Fixed

- Remove deprecated eddsa (-8) algorithm identifier ([ce6b686](https://github.com/pando85/soft-fido2/commit/ce6b686bd0fceaf5c61c68c83dc44b90707b71d8))

## [v0.11.0](https://github.com/pando85/soft-fido2/tree/v0.11.0) - 2026-03-10

### Added

- Add #[non_exhaustive] to public enums ([2c25131](https://github.com/pando85/soft-fido2/commit/2c251319f525d463465d618f4aae64b66ee45da6))
- Add Hash and FromStr traits to StatusCode ([8c01e8e](https://github.com/pando85/soft-fido2/commit/8c01e8e4cf7746cb598ae615b3bd48af563dffb6))
- Add eddsa (ed25519) support and fix built-in uv flow ([0335b68](https://github.com/pando85/soft-fido2/commit/0335b680509b69fb50ecaf4a371d1a1cc80baffe))
- Add support for ed25519 algorithm identifier (-19) ([83d6f7d](https://github.com/pando85/soft-fido2/commit/83d6f7da4e59b2e107266e3aed42434b113ca2ae))

### Fixed

- hmac-secret: Use stored PIN protocol keypair for shared secret ([9b93ad2](https://github.com/pando85/soft-fido2/commit/9b93ad2a22f1b7bdb459f642937c0aee788b22ad))
- Security audit findings and hardening (Issue #67) ([223c17b](https://github.com/pando85/soft-fido2/commit/223c17baaa69b169f121911a0b42011ae733f790))
- Collapse nested if statements for clippy ([9a5ae31](https://github.com/pando85/soft-fido2/commit/9a5ae31078ae2fbd6819a3aa680e83e8210cd1d3))
- Apply rustfmt formatting to fix CI ([218d187](https://github.com/pando85/soft-fido2/commit/218d187aae3256e67dc0dab56c4fdb1c03780076))

### Documentation

- Add SAFETY comments to ecdh.rs expect() calls ([bdf8487](https://github.com/pando85/soft-fido2/commit/bdf848715edadbba2ef16b5c27b13ef93efb122a))

### Build

- ci: Automerge patch and minor requests ([cb9f30b](https://github.com/pando85/soft-fido2/commit/cb9f30b4a1e7402e83b5c88112a631e1e47cfff3))
- deps: Update Rust crate nix to 0.31 ([0a610c8](https://github.com/pando85/soft-fido2/commit/0a610c823c774dbd90b096bf6cfdadb1723afc99))

### Fix

- Cargo fmt and clippy warnings ([48bac4c](https://github.com/pando85/soft-fido2/commit/48bac4c8303e84684ae6788225a4d5f6e450aef8))

### Refactor

- Consolidate MockCallbacks into shared test utility module ([6f4c7f7](https://github.com/pando85/soft-fido2/commit/6f4c7f7dd8899e01238b6c726b106e36f5ae5b36))
- Remove duplicate MAX_PIN_RETRIES constant ([5b4db97](https://github.com/pando85/soft-fido2/commit/5b4db9791d6797c44a7a65151d6a99e1805ba1fa))
- Add constants for authenticator data flags ([f1b0fb4](https://github.com/pando85/soft-fido2/commit/f1b0fb406fec91d05eee9bee7c41c6981355143f))
- Add #[non_exhaustive] to public enums ([6b2b9e1](https://github.com/pando85/soft-fido2/commit/6b2b9e1cd1f2d52ea6396cc684fa2e4ab52d6b92))
- Add SAFETY comments to expect() calls in production code ([fa68320](https://github.com/pando85/soft-fido2/commit/fa68320a5872fd98a011d470cfdffcf2e3d8b4ee))
- Replace magic timeout values with DEFAULT_TIMEOUT_MS constant ([981dd11](https://github.com/pando85/soft-fido2/commit/981dd11824259380c25234fe5b537b22cfabfcdb))

### Testing

- Add integration tests for eddsa and built-in uv flow ([911a7b0](https://github.com/pando85/soft-fido2/commit/911a7b0c44ab58db1afa8e0649b91b9148747b9d))

## [v0.10.1](https://github.com/pando85/soft-fido2/tree/v0.10.1) - 2026-01-18

### Build

- ci: Add renovate ([e818960](https://github.com/pando85/soft-fido2/commit/e818960144b3faf69025a27c383f715e56c53ca2))
- deps: Update pre-commit hook adrienverge/yamllint to v1.38.0 ([260048b](https://github.com/pando85/soft-fido2/commit/260048b08caa279fdb5cf2f9c55718f09410aed2))
- deps: Update pre-commit hook alessandrojcm/commitlint-pre-commit-hook to v9.24.0 ([bb9483e](https://github.com/pando85/soft-fido2/commit/bb9483e686434a184301196cb09f35c7bb381a83))
- deps: Update Rust crate spin to 0.10 ([7ce2987](https://github.com/pando85/soft-fido2/commit/7ce29875628961c4149f6b502404d6dbbbfab299))
- deps: Update Rust crate hex-literal to v1 ([d82b80f](https://github.com/pando85/soft-fido2/commit/d82b80fc8e38cca1ad79a731e5171d3f635b1087))
- deps: Update Rust crate thiserror to v2 ([777b874](https://github.com/pando85/soft-fido2/commit/777b8747767573803f6bfc2cb61fd7057a05e64d))
- deps: Update actions/cache action to v5 ([4f6caca](https://github.com/pando85/soft-fido2/commit/4f6caca8cc0ce062826628d392089ae455de07d2))
- deps: Update actions/checkout action to v6 ([ca60422](https://github.com/pando85/soft-fido2/commit/ca604220d731c2795deb209bda225382806e1063))
- deps: Update Rust crate nix to 0.30 ([f86d0cc](https://github.com/pando85/soft-fido2/commit/f86d0cc7c8c41e26ab1f50481bac636bb3646530))
- deps: Update nix to 0.30 ([d646557](https://github.com/pando85/soft-fido2/commit/d646557a2152429a5c5036d6fb4d701cea642288))

## [v0.10.0](https://github.com/pando85/soft-fido2/tree/v0.10.0) - 2025-12-17

### Fixed

- Security hardening on PIN protocol v2 implementation ([2ed87b6](https://github.com/pando85/soft-fido2/commit/2ed87b66588572fa46b5d6ba044a62301f06426e), [097bf3e](https://github.com/pando85/soft-fido2/commit/097bf3eb7a3ca2995bcb57646b20603b7938d839) and [3dad6df](https://github.com/pando85/soft-fido2/commit/3dad6dffdde61e0b213c306acc4e9bf342e67fae))

## [v0.9.0](https://github.com/pando85/soft-fido2/tree/v0.9.0) - 2025-12-10

### Added

- Add full pin support ([39078ff](https://github.com/pando85/soft-fido2/commit/39078fff3291f54efa3f2a3dd2813d35b3f20d62))

### Fixed

- Add zeroized to short live secrets ([7d65c22](https://github.com/pando85/soft-fido2/commit/7d65c22b9a6bdd7eb1b78080ee863e12b5e07e21))

### Refactor

- Add descriptive names to commands and keys in cred mgmt ([8092786](https://github.com/pando85/soft-fido2/commit/809278640adea55b89dc9966dd38b1300e632144))

### Testing

- Add nostd suite ([593b1b2](https://github.com/pando85/soft-fido2/commit/593b1b29cd1563bf6f199bf58bd00010835a9e3a))

## [v0.8.0](https://github.com/pando85/soft-fido2/tree/v0.8.0) - 2025-12-10

### Fixed

- Clean callbacks interface ([a184b8f](https://github.com/pando85/soft-fido2/commit/a184b8f701a9553c6bc3ec0fb6c5a89423c1ccec))
  - **BREAKING**: `write_credential` and `read_credential` fingerprints have being updated.

## [v0.7.0](https://github.com/pando85/soft-fido2/tree/v0.7.0) - 2025-12-08

### Added

- Make HID device configurable ([812e1a0](https://github.com/pando85/soft-fido2/commit/812e1a056553a9c4e06554db2e9d962b9a71cd3e))

### Documentation

- Add client capability info to README ([5f491a1](https://github.com/pando85/soft-fido2/commit/5f491a12459f5e745672c81f209b97d997610203))
- Add projects section ([22fcbce](https://github.com/pando85/soft-fido2/commit/22fcbce46e28ab02ac1afeaec39c16d28608d311))

### Refactor

- Remove AI slop ([3523468](https://github.com/pando85/soft-fido2/commit/3523468c046a97ad111a7ef9bc7e3d9f9cf58e5f))
- Clean unnecessary usb feature gates ([d00f774](https://github.com/pando85/soft-fido2/commit/d00f774db9176c3e9f2aa99ea0338153eac2cbad))

## [v0.6.1](https://github.com/pando85/soft-fido2/tree/v0.6.1) - 2025-12-05

### Fixed

- Check UV capability correctly in makeCredential ([d89c3f0](https://github.com/pando85/soft-fido2/commit/d89c3f0aba648fc74d494cf44301b9791d36f365))

## [v0.6.0](https://github.com/pando85/soft-fido2/tree/v0.6.0) - 2025-12-05

### Refactor

- Unify types between soft-fido2 and CTAP module ([41db80a](https://github.com/pando85/soft-fido2/commit/41db80ab0b7ae19996db7a4d3e6018e946a38c91))

### Testing

- Add update user information e2e tests ([e93bb52](https://github.com/pando85/soft-fido2/commit/e93bb529ad6db93fd8939be266822a0e5a95fc43))

## [v0.5.0](https://github.com/pando85/soft-fido2/tree/v0.5.0) - 2025-12-02

### Added

- Add client manage credential commands and fix manage cred perm ([27cf48a](https://github.com/pando85/soft-fido2/commit/27cf48a07ea87d334bf5f25552875d68569fab7b))

### Fixed

- Strictly implement FIDO 2.2 make_credentials ([f5d7fa3](https://github.com/pando85/soft-fido2/commit/f5d7fa3ca067187c25b96b2766dbb71d5bf2128e))
- Strictly implement FIDO 2.2 get_assertion ([a73a5d9](https://github.com/pando85/soft-fido2/commit/a73a5d9d33bdfde9ee16438cca787cfc5f86bd37))

### Documentation

- Simplify README ([6197659](https://github.com/pando85/soft-fido2/commit/61976595b9433806312f9d111c1e60e5194833da))
- Add version 2.2 support to readme ([52d4106](https://github.com/pando85/soft-fido2/commit/52d4106d65a12db31fd4a2474e3a2b0b0afdb048))
- Add FIDO version 2.2 commented ([8cabe71](https://github.com/pando85/soft-fido2/commit/8cabe712ac2cbbee2dc58d8680410c9d776344ab))

## [v0.4.4](https://github.com/pando85/soft-fido2/tree/v0.4.4) - 2025-12-01

### Revert

- Remove serde bytes from User.id and use ctap types on client ([f397be1](https://github.com/pando85/soft-fido2/commit/f397be1111d4f5e1ad69562ac8a4a40e49e8ecb2))

## [v0.4.3](https://github.com/pando85/soft-fido2/tree/v0.4.3) - 2025-11-30

### Refactor

- Reorder make_credential user verification logic ([b8f952c](https://github.com/pando85/soft-fido2/commit/b8f952c17c83c1f71b1c82938ff45725ba53d200))

## [v0.4.2](https://github.com/pando85/soft-fido2/tree/v0.4.2) - 2025-11-30

### Fixed

- Ensure CHANGELOG commit IDs are correct on release process ([5630cf3](https://github.com/pando85/soft-fido2/commit/5630cf36ccb841b9e90d43c1dfae3b78329dc829))
- Remove dbg statement ([665f9bf](https://github.com/pando85/soft-fido2/commit/665f9bf5de6eeb2504628e1d6620fc96b4528787))

## [v0.4.1](https://github.com/pando85/soft-fido2/tree/v0.4.1) - 2025-11-30

### Added

- Implement getUvRetries subcommand ([24da133](https://github.com/pando85/soft-fido2/commit/24da133a4cbac71c467bb20bb05222fad93db361))

### Fixed

- Remove FIDO_2_2 version ([302c087](https://github.com/pando85/soft-fido2/commit/302c087f5746b0b13dbfe0c92c5de7821644b05b))
- Use canonical CBOR field order in PublicKeyCredentialDescriptor ([7a72c11](https://github.com/pando85/soft-fido2/commit/7a72c11a1d409244b338bdddba214e7b030392e9))
- Use canonical CBOR field order in Credential ([f81cdcc](https://github.com/pando85/soft-fido2/commit/f81cdcc8918a810b79b6d5cfaefd8dfffa719983))

## [v0.4.0](https://github.com/pando85/soft-fido2/tree/v0.4.0) - 2025-11-29

### Added

- Add getPinUvAuthTokenUsingUvWithPermissions and enhance PIN protocol v2 support ([dcd529c](https://github.com/pando85/soft-fido2/commit/dcd529cbb30312bc59744943117a54092336ab18))
- Reimplement getAssertion command for FIDO 2.2 spec compliance ([304c2af](https://github.com/pando85/soft-fido2/commit/304c2affa7d1a6104f1b63c1f30d0ef4ebdaa411))
- Add FIDO 2.2 to get_info supported versions ([f4452a8](https://github.com/pando85/soft-fido2/commit/f4452a896f3117b84c36ede384f7f80dd7fdcdfb))
- Handle config CTAP commands as UnsupportedOption ([476d85f](https://github.com/pando85/soft-fido2/commit/476d85fce01073650da0c0e3d1eb8a4a9a0d9811))
- Implement delete credentials in reset command ([dd01329](https://github.com/pando85/soft-fido2/commit/dd013297374297f4c7e8f8e8569dd9dfc4eae57d))

### Refactor

- Reorganize .gitignore into standard sections ([a8f28c5](https://github.com/pando85/soft-fido2/commit/a8f28c54a6c956ed58780e00eb55ae6be3b3bc03))

### Testing

- Add Mozilla authenticator crate compatibility tests ([ffc5329](https://github.com/pando85/soft-fido2/commit/ffc5329dccea6ed71da933ca72cf24711dbf11c2))

## [v0.3.2](https://github.com/pando85/soft-fido2/tree/v0.3.2) - 2025-11-27

### Added

- Implement support for `maxMsgSize` option ([b1ed04c](https://github.com/pando85/soft-fido2/commit/b1ed04c4b46b531bed84425f9034a3e3a040720c))

### Fixed

- Return none if client_pin option is not configured ([f48a161](https://github.com/pando85/soft-fido2/commit/f48a1610bb8f8a49ce49d31938af6af7fa9d0fc2))
- CBOR serialization at get_info CTAP command ([7c73038](https://github.com/pando85/soft-fido2/commit/7c73038197676d43e7c4a91d8bcd82e0298bbc51))

## [v0.3.1](https://github.com/pando85/soft-fido2/tree/v0.3.1) - 2025-11-24

### Fixed

- SecBytes deserialization to properly handle CBOR byte instead of expecting arrays ([510d761](https://github.com/pando85/soft-fido2/commit/510d7616c2a2a4eff7a813a39783b2ddf25835bf))

## [v0.3.0](https://github.com/pando85/soft-fido2/tree/v0.3.0) - 2025-11-23

### Added

- Secure private key with secstr lib ([9fcb6cc](https://github.com/pando85/soft-fido2/commit/9fcb6cccc366afe9fc627be8316a383175ee78aa))
  - **BREAKING**: This commit introduces the use of the `secstr` library
to securely handle private keys in memory. This change Credential API
now uses `SecStr` for storing private keys, enhancing security by
minimizing the risk of sensitive data exposure.

### Refactor

- Reorder imports following style guide ([811bd22](https://github.com/pando85/soft-fido2/commit/811bd2228ed0e0f76177c63e15479c01fb00f28d))

## [v0.2.1](https://github.com/pando85/soft-fido2/tree/v0.2.1) - 2025-11-23

### Fixed

- Use timeout_ms from requests in transport layer ([e65b981](https://github.com/pando85/soft-fido2/commit/e65b9815fb44e5c14a54bd904e1cd592e577b53f))

## [v0.2.0](https://github.com/pando85/soft-fido2/tree/v0.2.0) - 2025-11-21

### Added

- Add `constant_sign_count` config param to Authenticator ([40fe112](https://github.com/pando85/soft-fido2/commit/40fe112ddeee250af65a2164746e4a87fdad3c3e))

### Documentation

- Fix readme header and badges ([3c3c680](https://github.com/pando85/soft-fido2/commit/3c3c6802a8cc71bea3de73bab55f5e5e453805b2))

## [v0.1.0](https://github.com/pando85/soft-fido2/tree/v0.1.0) - 2025-11-20

### Added

- Expose enumarate_rps and credential_count callbacks ([9d59f4a](https://github.com/pando85/soft-fido2/commit/9d59f4ad7203afe8ce6ef73ce6db6491a6eaf4e3))
- Expose custom CTAP command handler API ([d151290](https://github.com/pando85/soft-fido2/commit/d151290ab2148637be5b50979edee72eba3b8c85))
- Implement embedded system optimizations (Phases 1-4) ([de2983f](https://github.com/pando85/soft-fido2/commit/de2983ff61f3d6e7068276cc90a4b5a167bdd9bd))
- Add embedded example and documentation (Phase 5) ([91c064d](https://github.com/pando85/soft-fido2/commit/91c064d0978743e75db0214eed7214a1736bd9a4))
- Complete full no_std support for soft-fido2-ctap ([ea35a86](https://github.com/pando85/soft-fido2/commit/ea35a865db94dd8688b8a4b04fab19e965226b31))

### Fixed

- Make clippy happy ([bfdb000](https://github.com/pando85/soft-fido2/commit/bfdb000d70db60fb575a65f47669ad98be8deb57))

### Refactor

- Clean repo, docs and reorder imports ([d09e57b](https://github.com/pando85/soft-fido2/commit/d09e57ba56f0a7839b5c8870930d8524497221eb))
- Remove debug traces in examples ([16f3631](https://github.com/pando85/soft-fido2/commit/16f36316e75ebbda833f859e86a014b14afe6c14))

### Testing

- Refactor e2e clean spaghetti code and remove repeated tests ([e248141](https://github.com/pando85/soft-fido2/commit/e248141a0d287b5171165ba6853fec6381cd3612))

## [v0.0.0](https://github.com/pando85/soft-fido2/tree/v0.0.0) - 2025-11-19

Initial release
