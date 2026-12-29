use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};
use serde::Serialize;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, VaultError};
use crate::model::{
    validate_custom_logo_png_base64, AuthenticatorAccount, AuthenticatorPatch, BackupData,
    BackupKind, Item, ItemPatch, ItemType, NewAuthenticatorAccount, NewItem, PasswordHistoryEntry,
    VaultData, MAX_PASSWORD_HISTORY,
};

const MAGIC: &[u8; 8] = b"SAMREVPM";
/// Distinct magic for backup files, so a backup can never be mistaken for
/// a vault (or vice versa) by either parser.
const BACKUP_MAGIC: &[u8; 8] = b"SAMREVBK";
const FORMAT_VERSION_V1: u32 = 1;
const FORMAT_VERSION: u32 = 2;
const BACKUP_FORMAT_VERSION: u32 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24; // XChaCha20-Poly1305
const KEY_LEN: usize = 32;
const WRAPPED_KEY_LEN: usize = KEY_LEN + 16; // ciphertext + Poly1305 tag
const TAG_LEN: usize = 16;

/// Argon2id parameters. Stored in the vault header so they can be raised
/// later without breaking old vaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_cost_kib: u32,
    /// Time cost (iterations).
    pub t_cost: u32,
    /// Parallelism lanes.
    pub p_cost: u32,
}

impl Default for KdfParams {
    /// Stronger than the OWASP baseline (19 MiB, t=2, p=1): 64 MiB, t=3.
    /// Unlock takes well under a second on a normal desktop and makes
    /// offline guessing of the master password expensive.
    fn default() -> Self {
        Self {
            m_cost_kib: 64 * 1024,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl KdfParams {
    fn validate(&self) -> Result<()> {
        // Sanity bounds: reject absurd header values before allocating, so a
        // crafted file cannot force a huge allocation (DoS) on unlock.
        if !(8 * 1024..=1024 * 1024).contains(&self.m_cost_kib)
            || !(1..=10).contains(&self.t_cost)
            || !(1..=8).contains(&self.p_cost)
        {
            return Err(VaultError::InvalidFormat);
        }
        Ok(())
    }

    fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.m_cost_kib.to_le_bytes());
        out.extend_from_slice(&self.t_cost.to_le_bytes());
        out.extend_from_slice(&self.p_cost.to_le_bytes());
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|_| VaultError::InvalidInput("OS RNG unavailable".into()))?;
    Ok(buf)
}

/// Derive a key-encryption key from a secret (master password, recovery
/// code, or backup password) with Argon2id.
fn derive_kek(
    secret: &str,
    salt: &[u8; SALT_LEN],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    params.validate()?;
    let argon_params = Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(KEY_LEN),
    )
    .map_err(|_| VaultError::InvalidFormat)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(secret.as_bytes(), salt, &mut *kek)
        .map_err(|_| VaultError::UnlockFailed)?;
    Ok(kek)
}

fn aead_encrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::Serialization)
}

/// Decrypt, mapping AEAD failure to `on_failure` (wrong secret and
/// tampering deliberately look identical to the caller).
fn aead_decrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    on_failure: fn() -> VaultError,
) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| on_failure())
}

fn unlock_failed() -> VaultError {
    VaultError::UnlockFailed
}

fn backup_failed() -> VaultError {
    VaultError::BackupUnlockFailed
}

/// Constant-time equality for key comparison (master-password change).
fn keys_equal(a: &[u8; KEY_LEN], b: &[u8; KEY_LEN]) -> bool {
    let mut diff = 0u8;
    for i in 0..KEY_LEN {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Recovery codes
// ---------------------------------------------------------------------------

/// Crockford base32 alphabet: digits + letters without I, L, O, U, so a
/// handwritten code cannot be misread. Normalization maps O->0 and I/L->1.
const RECOVERY_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// 32 characters x 5 bits = 160 bits of entropy from the OS CSPRNG.
const RECOVERY_CODE_CHARS: usize = 32;

/// Generate a fresh recovery code: 8 groups of 4 characters
/// (`XXXX-XXXX-...`), 160 bits of entropy. The code itself is never
/// stored anywhere; only a wrapped vault-key slot derived from it is
/// written to the vault header once the user confirms the code.
pub fn generate_recovery_code() -> Result<String> {
    let bytes: [u8; 20] = random_bytes()?; // 20 bytes = 160 bits
    let mut chars = Vec::with_capacity(RECOVERY_CODE_CHARS);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for byte in bytes {
        acc = (acc << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            chars.push(RECOVERY_ALPHABET[((acc >> bits) & 0x1f) as usize] as char);
        }
    }
    debug_assert_eq!(chars.len(), RECOVERY_CODE_CHARS);
    let mut out = String::with_capacity(RECOVERY_CODE_CHARS + 7);
    for (i, c) in chars.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(*c);
    }
    Ok(out)
}

/// Normalize a user-typed recovery code for comparison/derivation:
/// uppercase, drop dashes/spaces/anything non-alphanumeric, and map the
/// look-alike letters O->0, I->1, L->1 (they are not in the alphabet).
pub fn normalize_recovery_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        })
        .collect()
}

fn validate_recovery_code(normalized: &str) -> Result<()> {
    if normalized.len() != RECOVERY_CODE_CHARS
        || !normalized.bytes().all(|b| RECOVERY_ALPHABET.contains(&b))
    {
        return Err(VaultError::InvalidInput(
            "recovery code must be 8 groups of 4 characters".into(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Vault file format
// ---------------------------------------------------------------------------

/// The recovery slot as stored in a v2 header: everything needed to derive
/// the recovery key-encryption key and unwrap the vault key, and nothing
/// that reveals the code. Carried byte-for-byte across saves (the code is
/// not available at save time), which is why its AEAD associated data is
/// slot-local (see `recovery_aad`).
#[derive(Debug, Clone)]
struct RecoverySlot {
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    wrap_nonce: [u8; NONCE_LEN],
    wrapped_key: Vec<u8>,
}

impl RecoverySlot {
    fn write_to(&self, out: &mut Vec<u8>) {
        self.kdf.write_to(out);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.wrap_nonce);
        out.extend_from_slice(&self.wrapped_key);
    }
}

/// Associated data for the master wrapped key: magic | version | kdf |
/// salt | wrap_nonce. Same shape in v1 and v2 (only the version differs).
fn master_wrap_aad(
    version: u32,
    kdf: &KdfParams,
    salt: &[u8; SALT_LEN],
    wrap_nonce: &[u8; NONCE_LEN],
) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(MAGIC);
    aad.extend_from_slice(&version.to_le_bytes());
    kdf.write_to(&mut aad);
    aad.extend_from_slice(salt);
    aad.extend_from_slice(wrap_nonce);
    aad
}

/// Associated data for the recovery wrapped key. Deliberately slot-local
/// (domain string + the slot's own parameters/salt/nonce, NOT the master
/// slot bytes): changing the master password re-wraps the master slot, and
/// every save re-wraps it with a fresh nonce, so binding the recovery slot
/// to master-slot bytes would break recovery on the first save. The two
/// slots are still bound together by the payload AEAD, whose associated
/// data is the entire header including both slots — tampering with either
/// slot breaks payload decryption on either unlock path, and transplanting
/// a slot from another vault yields the wrong vault key.
fn recovery_aad(kdf: &KdfParams, salt: &[u8; SALT_LEN], wrap_nonce: &[u8; NONCE_LEN]) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(MAGIC);
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(b"recovery-slot");
    kdf.write_to(&mut aad);
    aad.extend_from_slice(salt);
    aad.extend_from_slice(wrap_nonce);
    aad
}

/// Build a v2 header. Layout (all integers little-endian):
/// magic(8) | version u32 = 2 | master kdf (3 x u32) | salt(16) |
/// wrap_nonce(24) | wrapped_key(48) | recovery flag u8 (0/1) |
/// [recovery kdf (3 x u32) | recovery salt(16) | recovery wrap_nonce(24) |
///  recovery wrapped_key(48)] | payload_nonce(24) | payload_len u64
/// The payload ciphertext follows; the whole header is its AEAD
/// associated data.
fn build_header_v2(
    kdf: &KdfParams,
    salt: &[u8; SALT_LEN],
    wrap_nonce: &[u8; NONCE_LEN],
    wrapped_key: &[u8],
    recovery: Option<&RecoverySlot>,
    payload_nonce: &[u8; NONCE_LEN],
    payload_len: u64,
) -> Vec<u8> {
    let mut header = master_wrap_aad(FORMAT_VERSION, kdf, salt, wrap_nonce);
    header.extend_from_slice(wrapped_key);
    match recovery {
        Some(slot) => {
            header.push(1);
            slot.write_to(&mut header);
        }
        None => header.push(0),
    }
    header.extend_from_slice(payload_nonce);
    header.extend_from_slice(&payload_len.to_le_bytes());
    header
}

/// Parsed vault file (v1 or v2).
struct VaultFile {
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    wrap_nonce: [u8; NONCE_LEN],
    wrapped_key: Vec<u8>,
    recovery: Option<RecoverySlot>,
    payload_nonce: [u8; NONCE_LEN],
    payload: Vec<u8>,
    /// Everything before the payload ciphertext; AEAD associated data for
    /// the payload, so any header tampering breaks decryption.
    header: Vec<u8>,
    /// Header prefix bound into the master wrapped-key AEAD.
    wrap_aad: Vec<u8>,
}

/// Bounds-checked cursor over the file bytes.
struct Reader<'a> {
    bytes: &'a [u8],
    off: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.off.checked_add(n).ok_or(VaultError::InvalidFormat)?;
        let slice = self
            .bytes
            .get(self.off..end)
            .ok_or(VaultError::InvalidFormat)?;
        self.off = end;
        Ok(slice)
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }

    fn kdf(&mut self) -> Result<KdfParams> {
        let kdf = KdfParams {
            m_cost_kib: self.u32()?,
            t_cost: self.u32()?,
            p_cost: self.u32()?,
        };
        kdf.validate()?;
        Ok(kdf)
    }
}

fn parse_file(bytes: &[u8]) -> Result<VaultFile> {
    let mut r = Reader { bytes, off: 0 };
    if r.take(8)? != MAGIC {
        return Err(VaultError::InvalidFormat);
    }
    let version = r.u32()?;
    if version != FORMAT_VERSION_V1 && version != FORMAT_VERSION {
        return Err(VaultError::InvalidFormat);
    }
    let kdf = r.kdf()?;
    let salt = r.array()?;
    let wrap_nonce = r.array()?;
    let wrap_aad = master_wrap_aad(version, &kdf, &salt, &wrap_nonce);
    debug_assert_eq!(wrap_aad.as_slice(), &bytes[..r.off]);
    let wrapped_key = r.take(WRAPPED_KEY_LEN)?.to_vec();

    // v1 has no recovery slot; v2 carries a flag byte plus the optional
    // slot. Everything else about the layout is identical, and the master
    // slot prefix sits at the same offsets in both versions.
    let recovery = if version == FORMAT_VERSION {
        match r.take(1)?[0] {
            0 => None,
            1 => Some(RecoverySlot {
                kdf: r.kdf()?,
                salt: r.array()?,
                wrap_nonce: r.array()?,
                wrapped_key: r.take(WRAPPED_KEY_LEN)?.to_vec(),
            }),
            _ => return Err(VaultError::InvalidFormat),
        }
    } else {
        None
    };

    let payload_nonce = r.array()?;
    let payload_len = r.u64()?;
    let header = bytes[..r.off].to_vec();
    let payload = &bytes[r.off..];
    if payload.len() as u64 != payload_len {
        return Err(VaultError::InvalidFormat);
    }
    Ok(VaultFile {
        kdf,
        salt,
        wrap_nonce,
        wrapped_key,
        recovery,
        payload_nonce,
        payload: payload.to_vec(),
        header,
        wrap_aad,
    })
}

/// Decrypt the payload with an unwrapped vault key.
fn decrypt_payload(file: &VaultFile, vault_key: &[u8; KEY_LEN]) -> Result<VaultData> {
    let plaintext = aead_decrypt(
        vault_key,
        &file.payload_nonce,
        &file.header,
        &file.payload,
        unlock_failed,
    )?;
    serde_json::from_slice(&plaintext).map_err(|_| VaultError::UnlockFailed)
}

fn unwrap_vault_key(
    kek: &[u8; KEY_LEN],
    wrap_nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    wrapped_key: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let bytes = aead_decrypt(kek, wrap_nonce, aad, wrapped_key, unlock_failed)?;
    if bytes.len() != KEY_LEN {
        return Err(VaultError::UnlockFailed);
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// An encrypted vault. Either locked (no key, no data in memory) or unlocked.
pub struct Vault {
    path: Option<PathBuf>,
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    vault_key: Option<Zeroizing<[u8; KEY_LEN]>>,
    /// Key-encryption key derived at unlock, held only while unlocked so
    /// saving does not need the master password again. Zeroized on lock.
    kek: Option<Zeroizing<[u8; KEY_LEN]>>,
    /// Recovery slot from the file header (wrapped key only, no secret
    /// plaintext), kept while locked so status can report whether
    /// recovery is enabled and saves can carry it over verbatim.
    recovery: Option<RecoverySlot>,
    data: Option<VaultData>,
}

impl Vault {
    /// Create a new vault at `path` with default (strong) KDF parameters
    /// and save it. Fails if the file already exists.
    pub fn create(path: impl AsRef<Path>, master_password: &str) -> Result<Self> {
        Self::create_with_params(path, master_password, KdfParams::default())
    }

    /// Create with explicit KDF parameters. Intended for tests and future
    /// parameter migration; production code should use [`Vault::create`].
    pub fn create_with_params(
        path: impl AsRef<Path>,
        master_password: &str,
        kdf: KdfParams,
    ) -> Result<Self> {
        if master_password.is_empty() {
            return Err(VaultError::InvalidInput(
                "master password must not be empty".into(),
            ));
        }
        kdf.validate()?;
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            return Err(VaultError::InvalidInput("vault file already exists".into()));
        }
        let salt = random_bytes()?;
        let kek = derive_kek(master_password, &salt, &kdf)?;
        let mut vault = Self {
            path: Some(path),
            kdf,
            salt,
            vault_key: Some(Zeroizing::new(random_bytes()?)),
            kek: Some(kek),
            recovery: None,
            data: Some(VaultData::default()),
        };
        vault.save()?;
        Ok(vault)
    }

    /// Open an existing vault file in the locked state. Only the header is
    /// parsed; no secret material is derived until [`Vault::unlock`].
    /// Accepts format v1 and v2.
    pub fn open_locked(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let bytes = fs::read(&path)?;
        let file = parse_file(&bytes)?;
        Ok(Self {
            path: Some(path),
            kdf: file.kdf,
            salt: file.salt,
            vault_key: None,
            kek: None,
            recovery: file.recovery,
            data: None,
        })
    }

    /// Open and unlock in one step.
    pub fn open(path: impl AsRef<Path>, master_password: &str) -> Result<Self> {
        let mut vault = Self::open_locked(path)?;
        vault.unlock(master_password)?;
        Ok(vault)
    }

    pub fn is_locked(&self) -> bool {
        self.vault_key.is_none()
    }

    /// Whether a recovery code is active for this vault (a recovery slot
    /// exists in the header). Known while locked; the slot holds only a
    /// wrapped key, never the code.
    pub fn recovery_enabled(&self) -> bool {
        self.recovery.is_some()
    }

    /// Header-only check used for status before the vault is opened.
    pub fn recovery_enabled_at(path: impl AsRef<Path>) -> Result<bool> {
        let bytes = fs::read(path.as_ref())?;
        Ok(parse_file(&bytes)?.recovery.is_some())
    }

    fn read_file(&self) -> Result<VaultFile> {
        let path = self
            .path
            .as_ref()
            .ok_or_else(|| VaultError::InvalidInput("vault has no file path".into()))?;
        let bytes = fs::read(path)?;
        parse_file(&bytes)
    }

    /// Unlock with the master password. Wrong password and tampered file
    /// both fail with [`VaultError::UnlockFailed`].
    pub fn unlock(&mut self, master_password: &str) -> Result<()> {
        let file = self.read_file()?;
        // Header in the file wins over anything cached at open_locked time.
        self.kdf = file.kdf;
        self.salt = file.salt;
        self.recovery = file.recovery.clone();

        let kek = derive_kek(master_password, &file.salt, &file.kdf)?;
        let vault_key =
            unwrap_vault_key(&kek, &file.wrap_nonce, &file.wrap_aad, &file.wrapped_key)?;
        let data = decrypt_payload(&file, &vault_key)?;

        self.vault_key = Some(vault_key);
        self.kek = Some(kek);
        self.data = Some(data);
        Ok(())
    }

    /// Unlock with a recovery code and set a new master password.
    ///
    /// From the locked state only. The code is normalized (case, dashes,
    /// spaces, look-alike letters) before derivation. A wrong code fails
    /// with [`VaultError::UnlockFailed`], exactly like a wrong master
    /// password. On success the vault is unlocked, the master slot is
    /// re-wrapped under the new password (fresh salt), and the recovery
    /// slot is kept, so the same code keeps working until a new one is
    /// generated and confirmed.
    pub fn unlock_with_recovery(&mut self, code: &str, new_master_password: &str) -> Result<()> {
        if !self.is_locked() {
            return Err(VaultError::InvalidInput("vault is already unlocked".into()));
        }
        if new_master_password.is_empty() {
            return Err(VaultError::InvalidInput(
                "master password must not be empty".into(),
            ));
        }
        let file = self.read_file()?;
        let slot = file.recovery.clone().ok_or(VaultError::UnlockFailed)?;
        let normalized = Zeroizing::new(normalize_recovery_code(code));
        let recovery_kek = derive_kek(&normalized, &slot.salt, &slot.kdf)?;
        let aad = recovery_aad(&slot.kdf, &slot.salt, &slot.wrap_nonce);
        let vault_key = unwrap_vault_key(&recovery_kek, &slot.wrap_nonce, &aad, &slot.wrapped_key)?;
        let data = decrypt_payload(&file, &vault_key)?;

        // Re-wrap the master slot under the new password before saving.
        let salt = random_bytes()?;
        let kek = derive_kek(new_master_password, &salt, &file.kdf)?;
        self.kdf = file.kdf;
        self.salt = salt;
        self.recovery = file.recovery;
        self.vault_key = Some(vault_key);
        self.kek = Some(kek);
        self.data = Some(data);
        if let Err(e) = self.save() {
            // The new password was not persisted; do not stay unlocked
            // under a password that does not open the file on disk.
            self.lock();
            return Err(e);
        }
        Ok(())
    }

    /// Activate a recovery code: wrap the vault key under a key derived
    /// from it (Argon2id with the vault's own parameters, fresh salt) and
    /// save. Any previously active code stops working. Requires unlocked.
    /// The plaintext code is never stored.
    pub fn set_recovery_code(&mut self, code: &str) -> Result<()> {
        let normalized = Zeroizing::new(normalize_recovery_code(code));
        validate_recovery_code(&normalized)?;
        let vault_key = self.vault_key.as_ref().ok_or(VaultError::Locked)?;
        let salt = random_bytes()?;
        let wrap_nonce = random_bytes()?;
        let recovery_kek = derive_kek(&normalized, &salt, &self.kdf)?;
        let aad = recovery_aad(&self.kdf, &salt, &wrap_nonce);
        let wrapped_key = aead_encrypt(&recovery_kek, &wrap_nonce, &aad, &**vault_key)?;
        let previous = self.recovery.replace(RecoverySlot {
            kdf: self.kdf,
            salt,
            wrap_nonce,
            wrapped_key,
        });
        if let Err(e) = self.save() {
            self.recovery = previous;
            return Err(e);
        }
        Ok(())
    }

    /// Change the master password: verify the current one, then re-wrap
    /// the vault key under a key derived from the new password with a
    /// fresh salt. The old password stops working; an active recovery
    /// slot is preserved byte-for-byte and keeps working. Requires
    /// unlocked. A wrong current password fails with
    /// [`VaultError::UnlockFailed`].
    pub fn change_master_password(
        &mut self,
        current_password: &str,
        new_password: &str,
    ) -> Result<()> {
        if new_password.is_empty() {
            return Err(VaultError::InvalidInput(
                "master password must not be empty".into(),
            ));
        }
        let held_kek = self.kek.as_ref().ok_or(VaultError::Locked)?;
        let candidate = derive_kek(current_password, &self.salt, &self.kdf)?;
        if !keys_equal(&candidate, held_kek) {
            return Err(VaultError::UnlockFailed);
        }
        let old_salt = self.salt;
        let new_salt = random_bytes()?;
        let new_kek = derive_kek(new_password, &new_salt, &self.kdf)?;
        let old_kek = self.kek.replace(new_kek);
        self.salt = new_salt;
        if let Err(e) = self.save() {
            self.salt = old_salt;
            self.kek = old_kek;
            return Err(e);
        }
        Ok(())
    }

    /// Lock: zeroize the keys and wipe decrypted data from memory.
    /// The master password is needed again to unlock. Unsaved changes are
    /// lost, so call [`Vault::save`] first.
    pub fn lock(&mut self) {
        if let Some(mut key) = self.vault_key.take() {
            key.zeroize();
        }
        if let Some(mut kek) = self.kek.take() {
            kek.zeroize();
        }
        if let Some(mut data) = self.data.take() {
            data.wipe();
        }
    }

    /// Re-encrypt and atomically save in format v2 (a v1 vault upgrades on
    /// its first save), with fresh AEAD nonces on every save. The master
    /// slot is re-wrapped each time; the recovery slot, if any, is carried
    /// over verbatim. The master password itself is never retained; only
    /// the derived key-encryption key is held, and only while unlocked.
    pub fn save(&mut self) -> Result<()> {
        let vault_key = self.vault_key.as_ref().ok_or(VaultError::Locked)?;
        let kek = self.kek.as_ref().ok_or(VaultError::Locked)?;
        let data = self.data.as_ref().ok_or(VaultError::Locked)?;
        let path = self
            .path
            .clone()
            .ok_or_else(|| VaultError::InvalidInput("vault has no file path".into()))?;

        let wrap_nonce: [u8; NONCE_LEN] = random_bytes()?;
        let payload_nonce: [u8; NONCE_LEN] = random_bytes()?;

        let wrap_aad = master_wrap_aad(FORMAT_VERSION, &self.kdf, &self.salt, &wrap_nonce);
        let wrapped_key = aead_encrypt(kek, &wrap_nonce, &wrap_aad, &**vault_key)?;

        let plaintext =
            Zeroizing::new(serde_json::to_vec(data).map_err(|_| VaultError::Serialization)?);
        // Payload length is known only after encryption (plaintext + tag),
        // and the header (with payload_len) is the payload AAD. The tag is a
        // fixed 16 bytes, so compute the length up front.
        let payload_len = (plaintext.len() + TAG_LEN) as u64;
        let header = build_header_v2(
            &self.kdf,
            &self.salt,
            &wrap_nonce,
            &wrapped_key,
            self.recovery.as_ref(),
            &payload_nonce,
            payload_len,
        );
        let payload = aead_encrypt(vault_key, &payload_nonce, &header, &plaintext)?;
        debug_assert_eq!(payload.len() as u64, payload_len);

        let mut out = header;
        out.extend_from_slice(&payload);
        atomic_write(&path, &out)
    }

    fn data(&self) -> Result<&VaultData> {
        self.data.as_ref().ok_or(VaultError::Locked)
    }

    fn data_mut(&mut self) -> Result<&mut VaultData> {
        self.data.as_mut().ok_or(VaultError::Locked)
    }

    /// Active items only (trash excluded).
    pub fn items(&self) -> Result<Vec<&Item>> {
        Ok(self
            .data()?
            .items
            .iter()
            .filter(|i| !i.is_trashed())
            .collect())
    }

    /// Every item, including trash. Used for backup accounting and tests.
    pub fn all_items(&self) -> Result<&[Item]> {
        Ok(&self.data()?.items)
    }

    /// Trashed items only.
    pub fn trashed_items(&self) -> Result<Vec<&Item>> {
        Ok(self
            .data()?
            .items
            .iter()
            .filter(|i| i.is_trashed())
            .collect())
    }

    /// Look up an active item. Trashed items are not found here; they must
    /// be restored first (reveal/edit/history refuse trashed items).
    pub fn get_item(&self, id: Uuid) -> Result<&Item> {
        self.data()?
            .items
            .iter()
            .find(|i| i.id == id && !i.is_trashed())
            .ok_or(VaultError::ItemNotFound)
    }

    fn active_item_mut(&mut self, id: Uuid) -> Result<&mut Item> {
        self.data_mut()?
            .items
            .iter_mut()
            .find(|i| i.id == id && !i.is_trashed())
            .ok_or(VaultError::ItemNotFound)
    }

    /// Add an item. Does not save by itself: call [`Vault::save`] after
    /// mutations (the desktop app will do this after each change).
    pub fn add_item(&mut self, new: NewItem) -> Result<Uuid> {
        if new.title.trim().is_empty() {
            return Err(VaultError::InvalidInput("title must not be empty".into()));
        }
        if let Some(totp) = &new.totp {
            if new.item_type != ItemType::Login {
                return Err(VaultError::InvalidInput(
                    "TOTP codes can only be added to login items".into(),
                ));
            }
            totp.validate()?;
        }
        let now = now_unix();
        let item = Item {
            id: Uuid::new_v4(),
            item_type: new.item_type,
            title: new.title,
            username: new.username,
            password: new.password,
            url: new.url,
            notes: new.notes,
            category: new.category,
            tags: new.tags,
            favorite: new.favorite,
            created_at: now,
            updated_at: now,
            password_history: Vec::new(),
            deleted_at: None,
            password_changed_at: now,
            totp: new.totp,
            note_body: new.note_body,
            cardholder: new.cardholder,
            card_number: new.card_number,
            expiry: new.expiry,
            cvv: new.cvv,
            full_name: new.full_name,
            email: new.email,
            phone: new.phone,
            address: new.address,
            city: new.city,
            postal_code: new.postal_code,
            country: new.country,
        };
        let id = item.id;
        let category = item.category.clone();
        let data = self.data_mut()?;
        if !category.is_empty() && !data.categories.contains(&category) {
            data.categories.push(category);
            data.categories.sort();
        }
        data.items.push(item);
        Ok(id)
    }

    pub fn update_item(&mut self, id: Uuid, patch: ItemPatch) -> Result<()> {
        if let Some(title) = &patch.title {
            if title.trim().is_empty() {
                return Err(VaultError::InvalidInput("title must not be empty".into()));
            }
        }
        if let Some(totp) = &patch.totp {
            totp.validate()?;
        }
        let now = now_unix();
        let item = self.active_item_mut(id)?;
        if let Some(v) = patch.item_type {
            item.item_type = v;
        }
        // TOTP belongs to logins: refuse to attach one to another type
        // (checked after a possible type change in the same patch).
        if patch.totp.is_some() && item.item_type != ItemType::Login {
            return Err(VaultError::InvalidInput(
                "TOTP codes can only be added to login items".into(),
            ));
        }
        if let Some(v) = patch.title {
            item.title = v;
        }
        if let Some(v) = patch.username {
            item.username = v;
        }
        if let Some(v) = patch.password {
            // Password history is a login concept: a password patch on
            // another type is ignored, never archived or stored over.
            if item.is_login() && v != item.password {
                // Archive the previous password before replacing it.
                archive_current_password(item);
                item.password = v;
                item.password_changed_at = now;
            }
        }
        if let Some(v) = patch.url {
            item.url = v;
        }
        if let Some(v) = patch.notes {
            item.notes = v;
        }
        if let Some(v) = patch.category {
            item.category = v;
        }
        if let Some(v) = patch.tags {
            item.tags = v;
        }
        if let Some(v) = patch.favorite {
            item.favorite = v;
        }
        if let Some(v) = patch.totp {
            if let Some(old) = &mut item.totp {
                old.wipe();
            }
            item.totp = Some(v);
        } else if patch.clear_totp {
            if let Some(old) = &mut item.totp {
                old.wipe();
            }
            item.totp = None;
        }
        if let Some(v) = patch.note_body {
            item.note_body = v;
        }
        if let Some(v) = patch.cardholder {
            item.cardholder = v;
        }
        if let Some(v) = patch.card_number {
            item.card_number = v;
        }
        if let Some(v) = patch.expiry {
            item.expiry = v;
        }
        if let Some(v) = patch.cvv {
            item.cvv = v;
        }
        if let Some(v) = patch.full_name {
            item.full_name = v;
        }
        if let Some(v) = patch.email {
            item.email = v;
        }
        if let Some(v) = patch.phone {
            item.phone = v;
        }
        if let Some(v) = patch.address {
            item.address = v;
        }
        if let Some(v) = patch.city {
            item.city = v;
        }
        if let Some(v) = patch.postal_code {
            item.postal_code = v;
        }
        if let Some(v) = patch.country {
            item.country = v;
        }
        item.updated_at = now;
        let category = item.category.clone();
        let data = self.data_mut()?;
        if !category.is_empty() && !data.categories.contains(&category) {
            data.categories.push(category);
            data.categories.sort();
        }
        Ok(())
    }

    /// Soft-delete: move an active item to trash. It stays in the vault
    /// (and in backups) until permanently deleted or trash is emptied.
    pub fn delete_item(&mut self, id: Uuid) -> Result<()> {
        let item = self.active_item_mut(id)?;
        item.deleted_at = Some(now_unix());
        Ok(())
    }

    /// Move a trashed item back to the active vault.
    pub fn restore_item(&mut self, id: Uuid) -> Result<()> {
        let item = self
            .data_mut()?
            .items
            .iter_mut()
            .find(|i| i.id == id && i.is_trashed())
            .ok_or(VaultError::ItemNotFound)?;
        item.deleted_at = None;
        Ok(())
    }

    /// Permanently delete a trashed item, wiping its secrets (including
    /// password history). Active items must go through trash first.
    pub fn permanently_delete_item(&mut self, id: Uuid) -> Result<()> {
        let data = self.data_mut()?;
        let pos = data
            .items
            .iter()
            .position(|i| i.id == id && i.is_trashed())
            .ok_or(VaultError::ItemNotFound)?;
        let mut removed = data.items.remove(pos);
        removed.wipe();
        Ok(())
    }

    /// Permanently delete everything in trash (items and standalone
    /// Authenticator accounts); returns how many were removed.
    pub fn empty_trash(&mut self) -> Result<usize> {
        let data = self.data_mut()?;
        let mut removed = 0usize;
        let mut kept = Vec::with_capacity(data.items.len());
        for mut item in data.items.drain(..) {
            if item.is_trashed() {
                item.wipe();
                removed += 1;
            } else {
                kept.push(item);
            }
        }
        data.items = kept;
        let mut kept_accounts = Vec::with_capacity(data.authenticator_accounts.len());
        for mut account in data.authenticator_accounts.drain(..) {
            if account.is_trashed() {
                account.wipe();
                removed += 1;
            } else {
                kept_accounts.push(account);
            }
        }
        data.authenticator_accounts = kept_accounts;
        Ok(removed)
    }

    /// Previous passwords of an active login, oldest first (storage
    /// order). Callers presenting newest-first must map indices
    /// accordingly. Non-login items have no password history: this
    /// returns an empty slice for them (reveal/restore refuse).
    pub fn item_history(&self, id: Uuid) -> Result<&[PasswordHistoryEntry]> {
        let item = self.get_item(id)?;
        if !item.is_login() {
            return Ok(&[]);
        }
        Ok(&item.password_history)
    }

    /// One previous password by storage index (0 = oldest).
    pub fn history_password(&self, id: Uuid, index: usize) -> Result<String> {
        self.item_history(id)?
            .get(index)
            .map(|e| e.password.clone())
            .ok_or_else(|| VaultError::InvalidInput("history entry not found".into()))
    }

    /// Make a previous password (storage index, 0 = oldest) current again.
    /// The replaced current password is archived into history; the chosen
    /// entry stays in history, so the change can itself be undone.
    pub fn restore_history_password(&mut self, id: Uuid, index: usize) -> Result<()> {
        let now = now_unix();
        let item = self.active_item_mut(id)?;
        if !item.is_login() {
            return Err(VaultError::InvalidInput(
                "password history is only available for login items".into(),
            ));
        }
        let chosen = item
            .password_history
            .get(index)
            .map(|e| e.password.clone())
            .ok_or_else(|| VaultError::InvalidInput("history entry not found".into()))?;
        if chosen != item.password {
            archive_current_password(item);
            item.password = chosen;
            item.password_changed_at = now;
            item.updated_at = now;
        }
        Ok(())
    }

    /// All known categories (explicitly added or used by items), sorted.
    pub fn categories(&self) -> Result<&[String]> {
        Ok(&self.data()?.categories)
    }

    pub fn add_category(&mut self, name: &str) -> Result<()> {
        let name = name.trim();
        if name.is_empty() {
            return Err(VaultError::InvalidInput(
                "category must not be empty".into(),
            ));
        }
        let data = self.data_mut()?;
        if !data.categories.iter().any(|c| c == name) {
            data.categories.push(name.to_string());
            data.categories.sort();
        }
        Ok(())
    }

    /// Delete a category. Items in it (including trashed items) become
    /// uncategorized — items are never deleted with their category.
    /// Returns how many items were uncategorized.
    pub fn delete_category(&mut self, name: &str) -> Result<usize> {
        let name = name.trim();
        let data = self.data_mut()?;
        let known = data.categories.iter().any(|c| c == name)
            || data.items.iter().any(|i| i.category == name);
        if name.is_empty() || !known {
            return Err(VaultError::InvalidInput("category not found".into()));
        }
        data.categories.retain(|c| c != name);
        let mut changed = 0;
        for item in &mut data.items {
            if item.category == name {
                item.category.clear();
                changed += 1;
            }
        }
        Ok(changed)
    }

    /// Rename a category, updating every item that uses it. Renaming
    /// onto an existing category merges the two. Returns how many
    /// items were updated.
    pub fn rename_category(&mut self, old: &str, new: &str) -> Result<usize> {
        let old = old.trim();
        let new = new.trim();
        if new.is_empty() {
            return Err(VaultError::InvalidInput(
                "category must not be empty".into(),
            ));
        }
        let data = self.data_mut()?;
        let known = data.categories.iter().any(|c| c == old)
            || data.items.iter().any(|i| i.category == old);
        if old.is_empty() || !known {
            return Err(VaultError::InvalidInput("category not found".into()));
        }
        if old == new {
            return Ok(0);
        }
        data.categories.retain(|c| c != old);
        if !data.categories.iter().any(|c| c == new) {
            data.categories.push(new.to_string());
            data.categories.sort();
        }
        let mut changed = 0;
        for item in &mut data.items {
            if item.category == old {
                item.category = new.to_string();
                changed += 1;
            }
        }
        Ok(changed)
    }

    /// Case-insensitive substring search across item types: title,
    /// category, tags, and the type name for every item, plus
    /// type-specific NON-SECRET fields (login username/url; card
    /// cardholder/brand/last-4/expiry; identity name/email/phone/
    /// address/city/postal code/country). Secrets are never searched:
    /// passwords, TOTP secrets, note bodies, notes, full card numbers,
    /// and CVVs cannot be found this way. Active items only; empty
    /// query returns all active items.
    pub fn search(&self, query: &str) -> Result<Vec<&Item>> {
        let q = query.trim().to_lowercase();
        let items = self.items()?;
        if q.is_empty() {
            return Ok(items);
        }
        let contains = |field: &str| field.to_lowercase().contains(&q);
        Ok(items
            .into_iter()
            .filter(|i| {
                if contains(&i.title)
                    || contains(&i.category)
                    || contains(i.item_type.as_str())
                    || i.tags.iter().any(|t| contains(t))
                {
                    return true;
                }
                match i.item_type {
                    ItemType::Login => contains(&i.username) || contains(&i.url),
                    ItemType::Note => false,
                    ItemType::Card => {
                        contains(&i.cardholder)
                            || contains(&i.expiry)
                            || i.card_brand().map(contains).unwrap_or(false)
                            || i.card_last4().map(|l| contains(&l)).unwrap_or(false)
                    }
                    ItemType::Identity => {
                        contains(&i.full_name)
                            || contains(&i.email)
                            || contains(&i.phone)
                            || contains(&i.address)
                            || contains(&i.city)
                            || contains(&i.postal_code)
                            || contains(&i.country)
                    }
                }
            })
            .collect())
    }

    // -----------------------------------------------------------------
    // Standalone Authenticator accounts
    //
    // A dedicated model beside `items`, not a new item type: accounts
    // stay out of vault search, stats/health, categories, and the
    // browser extension by construction, and pre-Authenticator
    // payloads default to an empty list. Trash, backup, and restore
    // carry them explicitly (see the backup section below).
    // -----------------------------------------------------------------

    /// Active Authenticator accounts only (trash excluded), in storage
    /// order. Callers sort for display.
    pub fn authenticator_accounts(&self) -> Result<Vec<&AuthenticatorAccount>> {
        Ok(self
            .data()?
            .authenticator_accounts
            .iter()
            .filter(|a| !a.is_trashed())
            .collect())
    }

    /// Every Authenticator account, including trash.
    pub fn all_authenticator_accounts(&self) -> Result<&[AuthenticatorAccount]> {
        Ok(&self.data()?.authenticator_accounts)
    }

    /// Trashed Authenticator accounts only.
    pub fn trashed_authenticator_accounts(&self) -> Result<Vec<&AuthenticatorAccount>> {
        Ok(self
            .data()?
            .authenticator_accounts
            .iter()
            .filter(|a| a.is_trashed())
            .collect())
    }

    /// Look up an active Authenticator account. Trashed accounts are
    /// not found here; they must be restored first (codes and edits
    /// refuse trashed accounts).
    pub fn get_authenticator_account(&self, id: Uuid) -> Result<&AuthenticatorAccount> {
        self.data()?
            .authenticator_accounts
            .iter()
            .find(|a| a.id == id && !a.is_trashed())
            .ok_or(VaultError::ItemNotFound)
    }

    fn active_authenticator_mut(&mut self, id: Uuid) -> Result<&mut AuthenticatorAccount> {
        self.data_mut()?
            .authenticator_accounts
            .iter_mut()
            .find(|a| a.id == id && !a.is_trashed())
            .ok_or(VaultError::ItemNotFound)
    }

    /// Add a standalone Authenticator account. The issuer is required
    /// (it is the card title and the logo-match key); the account name
    /// may be empty. The TOTP config is validated and its embedded
    /// issuer/account are cleared — the top-level fields are the
    /// authoritative copy. Does not save by itself.
    pub fn add_authenticator_account(&mut self, new: NewAuthenticatorAccount) -> Result<Uuid> {
        let issuer = new.issuer.trim().to_string();
        if issuer.is_empty() {
            return Err(VaultError::InvalidInput("issuer must not be empty".into()));
        }
        new.totp.validate()?;
        if let Some(logo) = &new.custom_logo_png_base64 {
            validate_custom_logo_png_base64(logo).map_err(VaultError::InvalidInput)?;
        }
        let mut totp = new.totp;
        totp.issuer = None;
        totp.account = None;
        let now = now_unix();
        let account = AuthenticatorAccount {
            id: Uuid::new_v4(),
            issuer,
            account: new.account.trim().to_string(),
            totp,
            custom_logo_png_base64: new.custom_logo_png_base64,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        let id = account.id;
        self.data_mut()?.authenticator_accounts.push(account);
        Ok(id)
    }

    pub fn update_authenticator_account(
        &mut self,
        id: Uuid,
        patch: AuthenticatorPatch,
    ) -> Result<()> {
        if let Some(issuer) = &patch.issuer {
            if issuer.trim().is_empty() {
                return Err(VaultError::InvalidInput("issuer must not be empty".into()));
            }
        }
        if let Some(totp) = &patch.totp {
            totp.validate()?;
        }
        if let Some(Some(logo)) = &patch.custom_logo_png_base64 {
            validate_custom_logo_png_base64(logo).map_err(VaultError::InvalidInput)?;
        }
        let now = now_unix();
        let account = self.active_authenticator_mut(id)?;
        if let Some(v) = patch.issuer {
            account.issuer = v.trim().to_string();
        }
        if let Some(v) = patch.account {
            account.account = v.trim().to_string();
        }
        if let Some(mut v) = patch.totp {
            v.issuer = None;
            v.account = None;
            account.totp.wipe();
            account.totp = v;
        }
        if let Some(logo) = patch.custom_logo_png_base64 {
            if let Some(old) = &mut account.custom_logo_png_base64 {
                old.zeroize();
            }
            account.custom_logo_png_base64 = logo;
        }
        account.updated_at = now;
        Ok(())
    }

    /// Soft-delete: move an active Authenticator account to trash. It
    /// stays in the vault (and in backups) until permanently deleted
    /// or trash is emptied.
    pub fn delete_authenticator_account(&mut self, id: Uuid) -> Result<()> {
        let account = self.active_authenticator_mut(id)?;
        account.deleted_at = Some(now_unix());
        Ok(())
    }

    /// Move a trashed Authenticator account back to active.
    pub fn restore_authenticator_account(&mut self, id: Uuid) -> Result<()> {
        let account = self
            .data_mut()?
            .authenticator_accounts
            .iter_mut()
            .find(|a| a.id == id && a.is_trashed())
            .ok_or(VaultError::ItemNotFound)?;
        account.deleted_at = None;
        Ok(())
    }

    /// Permanently delete a trashed Authenticator account, wiping its
    /// secret. Active accounts must go through trash first.
    pub fn permanently_delete_authenticator_account(&mut self, id: Uuid) -> Result<()> {
        let data = self.data_mut()?;
        let pos = data
            .authenticator_accounts
            .iter()
            .position(|a| a.id == id && a.is_trashed())
            .ok_or(VaultError::ItemNotFound)?;
        let mut removed = data.authenticator_accounts.remove(pos);
        removed.wipe();
        Ok(())
    }

    /// Case-insensitive substring search over active Authenticator
    /// accounts: issuer and account name only. The secret is never
    /// searched. Empty query returns all active accounts.
    pub fn search_authenticator_accounts(&self, query: &str) -> Result<Vec<&AuthenticatorAccount>> {
        let q = query.trim().to_lowercase();
        let accounts = self.authenticator_accounts()?;
        if q.is_empty() {
            return Ok(accounts);
        }
        Ok(accounts
            .into_iter()
            .filter(|a| {
                a.issuer.to_lowercase().contains(&q) || a.account.to_lowercase().contains(&q)
            })
            .collect())
    }
}

/// Move the item's current password into its history (oldest first),
/// capping at [`MAX_PASSWORD_HISTORY`] by dropping and wiping the oldest.
/// An empty current password is not archived. Leaves `item.password`
/// empty for the caller to fill.
fn archive_current_password(item: &mut Item) {
    if item.password.is_empty() {
        return;
    }
    let changed_at = if item.password_changed_at > 0 {
        item.password_changed_at
    } else {
        // Payload predates Phase 3: creation time is the best known bound.
        item.created_at
    };
    let old = std::mem::take(&mut item.password);
    item.password_history.push(PasswordHistoryEntry {
        password: old,
        changed_at,
    });
    while item.password_history.len() > MAX_PASSWORD_HISTORY {
        let mut dropped = item.password_history.remove(0);
        dropped.wipe();
    }
}

// ---------------------------------------------------------------------------
// Encrypted backups
// ---------------------------------------------------------------------------

/// Backup file layout (all integers little-endian):
/// magic "SAMREVBK"(8) | version u32 = 1 | Argon2id m/t/p (3 x u32) |
/// salt(16) | nonce(24) | payload_len u64 | payload ciphertext.
/// The whole header is the AEAD associated data. The payload is the JSON
/// `BackupData` (all items including trash/history, plus categories),
/// encrypted directly under a key derived from the backup password with
/// the default (production) Argon2id parameters. There is no plaintext
/// export format.
fn build_backup_header(
    kdf: &KdfParams,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
    payload_len: u64,
) -> Vec<u8> {
    let mut header = Vec::new();
    header.extend_from_slice(BACKUP_MAGIC);
    header.extend_from_slice(&BACKUP_FORMAT_VERSION.to_le_bytes());
    kdf.write_to(&mut header);
    header.extend_from_slice(salt);
    header.extend_from_slice(nonce);
    header.extend_from_slice(&payload_len.to_le_bytes());
    header
}

struct BackupFile {
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    payload: Vec<u8>,
    header: Vec<u8>,
}

fn parse_backup(bytes: &[u8]) -> Result<BackupFile> {
    let mut r = Reader { bytes, off: 0 };
    if r.take(8)? != BACKUP_MAGIC {
        return Err(VaultError::InvalidFormat);
    }
    if r.u32()? != BACKUP_FORMAT_VERSION {
        return Err(VaultError::InvalidFormat);
    }
    let kdf = r.kdf()?;
    let salt = r.array()?;
    let nonce = r.array()?;
    let payload_len = r.u64()?;
    let header = bytes[..r.off].to_vec();
    let payload = &bytes[r.off..];
    if payload.len() as u64 != payload_len {
        return Err(VaultError::InvalidFormat);
    }
    Ok(BackupFile {
        kdf,
        salt,
        nonce,
        payload: payload.to_vec(),
        header,
    })
}

/// Borrowed view serialized on export, so secrets are not cloned.
#[derive(Serialize)]
struct BackupDataRef<'a> {
    exported_at: i64,
    kind: BackupKind,
    items: &'a [Item],
    categories: &'a [String],
    authenticator_accounts: &'a [AuthenticatorAccount],
}

/// Validate every Authenticator account in a decrypted backup before
/// it is restored or merged, so a crafted (but correctly encrypted)
/// backup cannot plant a broken TOTP config or an oversized logo.
/// Error messages never echo secrets.
fn validate_backup_accounts(accounts: &[AuthenticatorAccount]) -> Result<()> {
    for account in accounts {
        if account.issuer.trim().is_empty() {
            return Err(VaultError::InvalidInput(
                "backup contains an authenticator account without an issuer".into(),
            ));
        }
        account.totp.validate()?;
        if let Some(logo) = &account.custom_logo_png_base64 {
            validate_custom_logo_png_base64(logo).map_err(VaultError::InvalidInput)?;
        }
    }
    Ok(())
}

/// Decrypt and parse a backup file. Shared by full restore and
/// Authenticator merge-import; validates account shapes before
/// returning, and writes nothing.
fn read_backup(backup_path: &Path, backup_password: &str) -> Result<BackupData> {
    let bytes = fs::read(backup_path)?;
    let file = parse_backup(&bytes)?;
    let key = derive_kek(backup_password, &file.salt, &file.kdf)?;
    let plaintext = aead_decrypt(
        &key,
        &file.nonce,
        &file.header,
        &file.payload,
        backup_failed,
    )?;
    let backup: BackupData =
        serde_json::from_slice(&plaintext).map_err(|_| VaultError::BackupUnlockFailed)?;
    validate_backup_accounts(&backup.authenticator_accounts)?;
    Ok(backup)
}

/// Encrypt and atomically write one backup file (0600 on Unix). The
/// single writer behind full and authenticator-only exports, so both
/// share the format, KDF, and AEAD exactly.
fn write_backup_file(
    path: &Path,
    backup_password: &str,
    kdf: KdfParams,
    payload_data: BackupDataRef<'_>,
) -> Result<()> {
    if backup_password.is_empty() {
        return Err(VaultError::InvalidInput(
            "backup password must not be empty".into(),
        ));
    }
    kdf.validate()?;
    let salt = random_bytes()?;
    let nonce = random_bytes()?;
    let key = derive_kek(backup_password, &salt, &kdf)?;
    let plaintext =
        Zeroizing::new(serde_json::to_vec(&payload_data).map_err(|_| VaultError::Serialization)?);
    let payload_len = (plaintext.len() + TAG_LEN) as u64;
    let header = build_backup_header(&kdf, &salt, &nonce, payload_len);
    let payload = aead_encrypt(&key, &nonce, &header, &plaintext)?;
    debug_assert_eq!(payload.len() as u64, payload_len);
    let mut out = header;
    out.extend_from_slice(&payload);
    atomic_write(path, &out)
}

impl Vault {
    /// Export an encrypted backup to `path` (overwriting any file there,
    /// atomically, 0600 on Unix). Requires unlocked. Returns the number
    /// of active items backed up; trashed items and password history are
    /// included in the file as well.
    pub fn export_backup(&self, path: impl AsRef<Path>, backup_password: &str) -> Result<usize> {
        self.export_backup_with_params(path, backup_password, KdfParams::default())
    }

    /// Export with explicit backup KDF parameters. Intended for tests;
    /// production code should use [`Vault::export_backup`], which uses
    /// the default (production) parameters.
    #[doc(hidden)]
    pub fn export_backup_with_params(
        &self,
        path: impl AsRef<Path>,
        backup_password: &str,
        kdf: KdfParams,
    ) -> Result<usize> {
        let data = self.data()?;
        let active_count = data.items.iter().filter(|i| !i.is_trashed()).count();
        write_backup_file(
            path.as_ref(),
            backup_password,
            kdf,
            BackupDataRef {
                exported_at: now_unix(),
                kind: BackupKind::Full,
                items: &data.items,
                categories: &data.categories,
                authenticator_accounts: &data.authenticator_accounts,
            },
        )?;
        Ok(active_count)
    }

    /// Export an encrypted backup containing ONLY the standalone
    /// Authenticator accounts (including trashed ones), in the same
    /// backup format as [`Vault::export_backup`] but marked
    /// `"kind": "authenticator"` with no items or categories. Returns
    /// the number of active accounts exported. There is no plaintext
    /// export. Bring it back with
    /// [`Vault::import_authenticator_backup`], which merges accounts
    /// into an existing vault; a full-vault restore refuses this file
    /// so it can never replace a real vault with an empty one.
    pub fn export_authenticator_backup(
        &self,
        path: impl AsRef<Path>,
        backup_password: &str,
    ) -> Result<usize> {
        self.export_authenticator_backup_with_params(path, backup_password, KdfParams::default())
    }

    /// Authenticator export with explicit KDF parameters (tests).
    #[doc(hidden)]
    pub fn export_authenticator_backup_with_params(
        &self,
        path: impl AsRef<Path>,
        backup_password: &str,
        kdf: KdfParams,
    ) -> Result<usize> {
        let data = self.data()?;
        let active_count = data
            .authenticator_accounts
            .iter()
            .filter(|a| !a.is_trashed())
            .count();
        write_backup_file(
            path.as_ref(),
            backup_password,
            kdf,
            BackupDataRef {
                exported_at: now_unix(),
                kind: BackupKind::Authenticator,
                items: &[],
                categories: &[],
                authenticator_accounts: &data.authenticator_accounts,
            },
        )?;
        Ok(active_count)
    }

    /// Merge Authenticator accounts from an encrypted backup into this
    /// (unlocked) vault. Accepts an authenticator-only backup or a
    /// full vault backup (only its accounts are taken; items and
    /// categories are ignored, so this can never overwrite the vault).
    /// Accounts already present — same issuer + account + secret,
    /// compared case-insensitively on issuer/account, including
    /// trashed ones — are skipped; the rest are added with fresh ids,
    /// preserving their trash state and custom logos. Returns
    /// `(added, skipped)`. Does not save by itself. A wrong backup
    /// password or tampered backup changes nothing.
    pub fn import_authenticator_backup(
        &mut self,
        backup_path: impl AsRef<Path>,
        backup_password: &str,
    ) -> Result<(usize, usize)> {
        // Refuse while locked before touching the backup file.
        self.data()?;
        let mut backup = read_backup(backup_path.as_ref(), backup_password)?;
        let data = self.data_mut()?;
        let mut added = 0usize;
        let mut skipped = 0usize;
        for mut account in backup.authenticator_accounts.drain(..) {
            let duplicate = data.authenticator_accounts.iter().any(|existing| {
                existing.issuer.eq_ignore_ascii_case(&account.issuer)
                    && existing.account.eq_ignore_ascii_case(&account.account)
                    && existing.totp.secret == account.totp.secret
            });
            if duplicate {
                account.wipe();
                skipped += 1;
                continue;
            }
            account.id = Uuid::new_v4();
            account.totp.issuer = None;
            account.totp.account = None;
            data.authenticator_accounts.push(account);
            added += 1;
        }
        // Items/categories from a full backup are dropped unwritten;
        // wipe their secrets rather than just dropping them.
        for item in &mut backup.items {
            item.wipe();
        }
        Ok((added, skipped))
    }

    /// Restore an encrypted backup into a vault at `vault_path`, unlocked
    /// with `new_master_password`.
    ///
    /// The backup is fully validated (magic, Argon2id derivation, AEAD
    /// decryption, payload parse) before anything is written, so a wrong
    /// backup password or a tampered backup leaves any existing vault
    /// untouched. If `vault_path` already exists and `replace_existing`
    /// is false, this refuses before even reading the backup. The
    /// restored vault gets a fresh vault key and salt, production KDF
    /// parameters, and no recovery slot (generate a new code after
    /// restore). The final write is atomic (temp file + rename), so even
    /// a crash during replace leaves the old or the new vault, not half
    /// of each.
    pub fn restore_backup(
        backup_path: impl AsRef<Path>,
        backup_password: &str,
        vault_path: impl AsRef<Path>,
        new_master_password: &str,
        replace_existing: bool,
    ) -> Result<Self> {
        Self::restore_backup_with_params(
            backup_path,
            backup_password,
            vault_path,
            new_master_password,
            replace_existing,
            KdfParams::default(),
        )
    }

    /// Restore with explicit KDF parameters for the new vault. Intended
    /// for tests; production code should use [`Vault::restore_backup`].
    /// (The backup's own parameters always come from its header.)
    #[doc(hidden)]
    pub fn restore_backup_with_params(
        backup_path: impl AsRef<Path>,
        backup_password: &str,
        vault_path: impl AsRef<Path>,
        new_master_password: &str,
        replace_existing: bool,
        kdf: KdfParams,
    ) -> Result<Self> {
        if new_master_password.is_empty() {
            return Err(VaultError::InvalidInput(
                "master password must not be empty".into(),
            ));
        }
        let vault_path = vault_path.as_ref().to_path_buf();
        if vault_path.exists() && !replace_existing {
            return Err(VaultError::InvalidInput(
                "a vault already exists; confirm that restoring replaces it".into(),
            ));
        }

        let backup = read_backup(backup_path.as_ref(), backup_password)?;
        if backup.kind == BackupKind::Authenticator {
            // An authenticator-only export has no items: restoring it
            // as a full vault would replace the real vault with an
            // empty one. Refuse before writing anything; the merge
            // path is import_authenticator_backup.
            return Err(VaultError::InvalidInput(
                "this is an authenticator-only backup; import it from the Authenticator tab instead of restoring it as a full vault".into(),
            ));
        }

        kdf.validate()?;
        let salt = random_bytes()?;
        let kek = derive_kek(new_master_password, &salt, &kdf)?;
        let mut vault = Self {
            path: Some(vault_path),
            kdf,
            salt,
            vault_key: Some(Zeroizing::new(random_bytes()?)),
            kek: Some(kek),
            recovery: None,
            data: Some(VaultData {
                items: backup.items,
                categories: backup.categories,
                authenticator_accounts: backup.authenticator_accounts,
            }),
        };
        vault.save()?;
        Ok(vault)
    }
}

/// Redacted on purpose: never print keys or decrypted data.
impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("path", &self.path)
            .field("locked", &self.is_locked())
            .field("recovery_enabled", &self.recovery_enabled())
            .finish()
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.lock();
    }
}

/// Write via a temp file in the same directory + rename, so a crash mid-save
/// leaves either the old or the new file, never a half-written one.
/// The temp file is created with 0600 permissions on Unix.
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault".into());
    let suffix: [u8; 6] = random_bytes()?;
    let tmp = dir.join(format!(
        ".{file_name}.tmp-{}-{}",
        std::process::id(),
        suffix
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ));

    let result = (|| -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        #[cfg(unix)]
        {
            // Persist the rename itself.
            if let Ok(dir_file) = fs::File::open(dir) {
                let _ = dir_file.sync_all();
            }
        }
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}
