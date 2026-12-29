//! SamRev vault core: a local-only, encrypted password vault.
//!
//! Security model:
//! - The master password is stretched with Argon2id (random salt, parameters
//!   stored in the file header) into a key-encryption key.
//! - A random 256-bit vault key is wrapped (encrypted) with that key.
//! - The vault payload is encrypted with XChaCha20-Poly1305 AEAD, a fresh
//!   random nonce on every save, and the whole header as associated data, so
//!   tampering with the header or the ciphertext is detected on unlock.
//! - Format v2 adds an optional recovery slot: the same vault key wrapped
//!   under a key derived (Argon2id, own salt/parameters) from a generated
//!   160-bit recovery code. Only the wrapped slot is stored, never the code.
//!   v1 vaults still open and upgrade to v2 on the next save.
//! - Encrypted backups are a separate versioned format (own magic):
//!   Argon2id plus XChaCha20-Poly1305 under a backup password, and there
//!   is no plaintext export anywhere in this crate.
//! - Items carry password history (capped) and a trash timestamp; deleting
//!   soft-deletes until the item is permanently deleted or trash is emptied.
//! - Phase 5 item types: login (with optional TOTP, RFC 6238 via RustCrypto
//!   HMAC + SHA1/SHA-256/SHA-512), secure note, payment card, and identity.
//!   All new payload fields are `#[serde(default)]` and a missing item type
//!   means login, so pre-Phase-5 vaults and backups load unchanged. TOTP
//!   secrets, card numbers/CVVs, and note bodies exist only inside the
//!   encrypted payload.
//! - Authenticator tab: standalone TOTP accounts are a dedicated model
//!   beside items (`authenticator_accounts`, serde-defaulted so v0.6.1
//!   payloads load empty and upgrading preserves vault/master/recovery).
//!   Full backups include them; an authenticator-only encrypted export
//!   (same format, marked by kind) merges back in and is refused by
//!   full-vault restore. Custom logos are stored as capped base64 PNG
//!   inside the encrypted payload.
//! - No custom cryptography: Argon2id and XChaCha20-Poly1305 come from the
//!   RustCrypto crates, randomness from the OS CSPRNG via `getrandom`.
//! - Secrets are zeroized in memory where practical and never logged.
//!
//! This crate has not been independently audited. Do not store real
//! passwords in it until the Phase 6 hardening review is done.

mod error;
mod generator;
mod model;
mod totp;
mod vault;

pub use error::{Result, VaultError};
pub use generator::{
    estimate_strength, generate_passphrase, generate_password, generate_username,
    passphrase_entropy_bits, validate_generator_config, GeneratedPassphrase, GeneratorConfig,
    PassphraseConfig, Strength, UsernameConfig, UsernameMode, WORDLIST_SIZE,
};
pub use model::{
    detect_card_brand, validate_custom_logo_png_base64, AuthenticatorAccount, AuthenticatorPatch,
    BackupKind, Item, ItemPatch, ItemType, NewAuthenticatorAccount, NewItem, PasswordHistoryEntry,
    MAX_CUSTOM_LOGO_BASE64_LEN, MAX_PASSWORD_HISTORY,
};
pub use totp::{
    normalize_base32_secret, parse_totp_input, totp_code_at, totp_code_now, TotpAlgorithm,
    TotpCode, TotpConfig,
};
pub use vault::{generate_recovery_code, normalize_recovery_code, KdfParams, Vault};
