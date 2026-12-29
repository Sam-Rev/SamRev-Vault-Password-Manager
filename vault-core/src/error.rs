use std::io;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    /// The vault is locked; item access is refused until unlock.
    #[error("vault is locked")]
    Locked,
    /// Wrong master password OR a tampered/corrupt vault. Deliberately not
    /// distinguished: AEAD failure looks the same either way, and telling an
    /// attacker which one it was would only help them.
    #[error("wrong master password or vault file is corrupt/tampered")]
    UnlockFailed,
    /// Same deliberate ambiguity as `UnlockFailed`, for backup files and
    /// recovery codes (a wrong recovery code fails exactly like a wrong
    /// master password).
    #[error("wrong backup password or backup file is corrupt/tampered")]
    BackupUnlockFailed,
    #[error("not a SamRev vault or backup file (bad magic or unsupported version)")]
    InvalidFormat,
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("item not found")]
    ItemNotFound,
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("serialization error")]
    Serialization,
}

pub type Result<T> = std::result::Result<T, VaultError>;
