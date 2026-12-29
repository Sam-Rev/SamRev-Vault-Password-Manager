use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::totp::TotpConfig;

/// Maximum previous passwords kept per item. Older entries are dropped
/// (and wiped) when a new one is archived.
pub const MAX_PASSWORD_HISTORY: usize = 20;

/// The kind of a vault item (Phase 5). Serialized in the encrypted
/// payload as `"type": "login" | "note" | "card" | "identity"`;
/// payloads written before Phase 5 have no `type` field and default
/// to [`ItemType::Login`], which is what every pre-Phase-5 item was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ItemType {
    #[default]
    Login,
    Note,
    Card,
    Identity,
}

impl ItemType {
    /// Wire value used in DTOs and the payload (`"login"`, `"note"`,
    /// `"card"`, `"identity"`).
    pub fn as_str(&self) -> &'static str {
        match self {
            ItemType::Login => "login",
            ItemType::Note => "note",
            ItemType::Card => "card",
            ItemType::Identity => "identity",
        }
    }

    /// Parse a wire value; `None` for anything else.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "login" => Some(ItemType::Login),
            "note" => Some(ItemType::Note),
            "card" => Some(ItemType::Card),
            "identity" => Some(ItemType::Identity),
            _ => None,
        }
    }
}

/// Detect a card brand from the number's prefix (digits only; spaces
/// and hyphens are ignored). Returns `"visa"`, `"mastercard"`,
/// `"amex"`, or `"other"` for a non-empty digit string that matches
/// none of those, and `None` when there is no usable number. The
/// brand is always derived, never stored, so it cannot disagree
/// with the number.
pub fn detect_card_brand(card_number: &str) -> Option<&'static str> {
    let digits: String = card_number.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    if digits.starts_with('4') {
        return Some("visa");
    }
    if digits.starts_with("34") || digits.starts_with("37") {
        return Some("amex");
    }
    // Mastercard: 51-55 and the 2221-2720 range.
    let prefix2: u32 = digits.get(..2).and_then(|s| s.parse().ok()).unwrap_or(0);
    let prefix4: u32 = digits.get(..4).and_then(|s| s.parse().ok()).unwrap_or(0);
    if (51..=55).contains(&prefix2) || (2221..=2720).contains(&prefix4) {
        return Some("mastercard");
    }
    Some("other")
}

/// One previous password of an item, archived when the password changed.
/// `changed_at` is when this password was *set* (unix seconds), so the UI
/// can show how old the password itself is.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordHistoryEntry {
    pub password: String,
    /// Unix seconds.
    pub changed_at: i64,
}

impl PasswordHistoryEntry {
    pub(crate) fn wipe(&mut self) {
        self.password.zeroize();
    }
}

/// One vault entry: a login, secure note, payment card, or identity.
///
/// Fields for other types stay empty (a login has no `card_number`, a
/// card has no `password` in practice). Keeping one flat struct is
/// what makes migration trivial: every Phase 5 field carries
/// `#[serde(default)]`, so payloads written by earlier phases load
/// unchanged as logins with empty type-specific fields and no TOTP.
///
/// Secret-bearing fields (`password`, `totp`, `note_body`,
/// `card_number`, `cvv`, identity details) exist only inside the
/// encrypted payload; the command layer's DTOs expose at most
/// `has_totp`, `card_brand`, and `card_last4` for them.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Item {
    pub id: Uuid,
    /// `"type"` on the wire; defaults to login for old payloads.
    #[serde(default, rename = "type")]
    pub item_type: ItemType,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub category: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds.
    pub updated_at: i64,
    /// Previous passwords, oldest first. Capped at
    /// [`MAX_PASSWORD_HISTORY`]. Logins only.
    #[serde(default)]
    pub password_history: Vec<PasswordHistoryEntry>,
    /// Unix seconds when the item was moved to trash; `None` = active.
    #[serde(default)]
    pub deleted_at: Option<i64>,
    /// Unix seconds when the current password was set; 0 = unknown
    /// (payload predates Phase 3). Internal bookkeeping for history
    /// timestamps; not part of any DTO.
    #[serde(default)]
    pub password_changed_at: i64,
    /// TOTP configuration (logins only). The secret inside is part of
    /// the encrypted payload and never leaves in a DTO.
    #[serde(default)]
    pub totp: Option<TotpConfig>,
    /// Secure-note body (notes only). Secret: never in list DTOs,
    /// never searched.
    #[serde(default)]
    pub note_body: String,
    // Payment card fields (cards only). `card_number` and `cvv` are
    // secrets, revealed only through an explicit reveal; brand and
    // last-4 are derived for display.
    #[serde(default)]
    pub cardholder: String,
    #[serde(default)]
    pub card_number: String,
    /// As entered, e.g. `12/2028`.
    #[serde(default)]
    pub expiry: String,
    #[serde(default)]
    pub cvv: String,
    // Identity fields (identities only).
    #[serde(default)]
    pub full_name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub phone: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub postal_code: String,
    #[serde(default)]
    pub country: String,
}

impl Item {
    pub fn is_trashed(&self) -> bool {
        self.deleted_at.is_some()
    }

    pub fn is_login(&self) -> bool {
        self.item_type == ItemType::Login
    }

    /// True only for a login that actually has a TOTP config.
    pub fn has_totp(&self) -> bool {
        self.is_login() && self.totp.is_some()
    }

    /// Derived card brand for display (`"visa"` etc.); `None` for
    /// non-cards and cards without a number.
    pub fn card_brand(&self) -> Option<&'static str> {
        if self.item_type != ItemType::Card {
            return None;
        }
        detect_card_brand(&self.card_number)
    }

    /// Last four digits for display; `None` for non-cards and numbers
    /// shorter than four digits.
    pub fn card_last4(&self) -> Option<String> {
        if self.item_type != ItemType::Card {
            return None;
        }
        let digits: Vec<char> = self
            .card_number
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect();
        if digits.len() < 4 {
            return None;
        }
        Some(digits[digits.len() - 4..].iter().collect())
    }

    /// Best-effort wipe of secret-bearing fields before dropping.
    pub(crate) fn wipe(&mut self) {
        self.password.zeroize();
        self.username.zeroize();
        self.notes.zeroize();
        self.note_body.zeroize();
        self.cardholder.zeroize();
        self.card_number.zeroize();
        self.expiry.zeroize();
        self.cvv.zeroize();
        self.full_name.zeroize();
        self.email.zeroize();
        self.phone.zeroize();
        self.address.zeroize();
        self.city.zeroize();
        self.postal_code.zeroize();
        self.country.zeroize();
        if let Some(totp) = &mut self.totp {
            totp.wipe();
        }
        self.totp = None;
        for entry in &mut self.password_history {
            entry.wipe();
        }
        self.password_history.clear();
    }
}

/// Fields needed to create an item; id and timestamps are assigned by the vault.
#[derive(Debug, Clone, Default)]
pub struct NewItem {
    pub item_type: ItemType,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub category: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub totp: Option<TotpConfig>,
    pub note_body: String,
    pub cardholder: String,
    pub card_number: String,
    pub expiry: String,
    pub cvv: String,
    pub full_name: String,
    pub email: String,
    pub phone: String,
    pub address: String,
    pub city: String,
    pub postal_code: String,
    pub country: String,
}

/// Partial update: `None` leaves the field unchanged. `totp: Some(..)`
/// replaces the TOTP config; `clear_totp: true` removes it (the two
/// together are rejected by the command layer; in the core, setting
/// wins over clearing so a new secret is never silently dropped).
#[derive(Debug, Clone, Default)]
pub struct ItemPatch {
    pub item_type: Option<ItemType>,
    pub title: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub category: Option<String>,
    pub tags: Option<Vec<String>>,
    pub favorite: Option<bool>,
    pub totp: Option<TotpConfig>,
    pub clear_totp: bool,
    pub note_body: Option<String>,
    pub cardholder: Option<String>,
    pub card_number: Option<String>,
    pub expiry: Option<String>,
    pub cvv: Option<String>,
    pub full_name: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub address: Option<String>,
    pub city: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
}

/// Maximum stored size of a custom authenticator logo, as base64 text
/// (~128 KiB of PNG). The command layer decodes any uploaded raster
/// image, re-encodes it as PNG, and enforces this cap before storage;
/// the core re-checks the shape so a crafted payload cannot smuggle an
/// unbounded blob into the vault.
pub const MAX_CUSTOM_LOGO_BASE64_LEN: usize = 175_000;

/// A standalone Authenticator (TOTP) account: a 2FA enrollment that is
/// not tied to a login item. Stored beside `items` in the encrypted
/// payload (`authenticator_accounts`, `#[serde(default)]`, so v0.6.1
/// and older payloads load with an empty list and upgrading preserves
/// the vault, master password, and recovery slot untouched).
///
/// `issuer`/`account` here are authoritative for display and search;
/// the `issuer`/`account` inside `totp` are cleared on add/update so
/// the two can never drift apart. The secret inside `totp` exists only
/// in the encrypted payload; DTOs expose issuer/account/algorithm/
/// digits/period and generated codes, never the secret.
///
/// `custom_logo_png_base64` is an optional user-uploaded logo, stored
/// inside the encrypted vault as base64 PNG (raster only — the command
/// layer rejects SVG and re-encodes PNG/JPEG/WebP uploads to PNG, so
/// rendering it can never execute script). Bundled issuer logos are a
/// frontend concern and are never stored or fetched.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatorAccount {
    pub id: Uuid,
    pub issuer: String,
    #[serde(default)]
    pub account: String,
    pub totp: TotpConfig,
    #[serde(default)]
    pub custom_logo_png_base64: Option<String>,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds.
    pub updated_at: i64,
    /// Unix seconds when moved to trash; `None` = active.
    #[serde(default)]
    pub deleted_at: Option<i64>,
}

impl AuthenticatorAccount {
    pub fn is_trashed(&self) -> bool {
        self.deleted_at.is_some()
    }

    pub(crate) fn wipe(&mut self) {
        self.totp.wipe();
        self.issuer.zeroize();
        self.account.zeroize();
        if let Some(logo) = &mut self.custom_logo_png_base64 {
            logo.zeroize();
        }
        self.custom_logo_png_base64 = None;
    }
}

/// Shape check for a stored custom logo: base64 text (standard
/// alphabet, optional `=` padding) that starts with the PNG magic
/// (`iVBORw0KGgo` is `\x89PNG\r\n\x1a\n` in base64) and fits the size
/// cap. This is a storage-shape guard, not an image decoder — the
/// command layer fully decodes and re-encodes uploads before they get
/// here, and the frontend renders the result only as an `<img>` data
/// URL, so even a crafted payload cannot turn a logo into script.
pub fn validate_custom_logo_png_base64(logo: &str) -> Result<(), String> {
    if logo.len() > MAX_CUSTOM_LOGO_BASE64_LEN {
        return Err("custom logo is too large".to_string());
    }
    if !logo.starts_with("iVBORw0KGgo") {
        return Err("custom logo must be a PNG image".to_string());
    }
    if !logo
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    {
        return Err("custom logo is not valid base64".to_string());
    }
    Ok(())
}

/// Fields needed to create an authenticator account; id and timestamps
/// are assigned by the vault.
#[derive(Debug, Clone, Default)]
pub struct NewAuthenticatorAccount {
    pub issuer: String,
    pub account: String,
    pub totp: TotpConfig,
    pub custom_logo_png_base64: Option<String>,
}

/// Partial update of an authenticator account: `None` leaves the field
/// unchanged. `custom_logo_png_base64: Some(None)` removes the custom
/// logo; `Some(Some(..))` replaces it.
#[derive(Debug, Clone, Default)]
pub struct AuthenticatorPatch {
    pub issuer: Option<String>,
    pub account: Option<String>,
    pub totp: Option<TotpConfig>,
    pub custom_logo_png_base64: Option<Option<String>>,
}

/// What an encrypted backup file contains. Serialized in the backup
/// payload as `"kind": "full" | "authenticator"`; backups written
/// before the Authenticator tab have no `kind` and default to
/// [`BackupKind::Full`], which is what they always were. A full-vault
/// restore refuses an authenticator-only backup (it would otherwise
/// replace a full vault with an empty one); authenticator backups are
/// merged in through the Authenticator tab instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackupKind {
    #[default]
    Full,
    Authenticator,
}

/// The plaintext payload that gets encrypted as a whole.
#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct VaultData {
    #[serde(default)]
    pub items: Vec<Item>,
    #[serde(default)]
    pub categories: Vec<String>,
    /// Standalone Authenticator accounts. Absent in v0.6.1 and older
    /// payloads; defaults to empty so upgrading is migration-safe.
    #[serde(default)]
    pub authenticator_accounts: Vec<AuthenticatorAccount>,
}

impl VaultData {
    pub(crate) fn wipe(&mut self) {
        for item in &mut self.items {
            item.wipe();
        }
        self.items.clear();
        self.categories.clear();
        for account in &mut self.authenticator_accounts {
            account.wipe();
        }
        self.authenticator_accounts.clear();
    }
}

/// Plaintext payload of an encrypted backup file: every item (including
/// trash and password history) plus the category list. The recovery slot
/// is deliberately NOT backed up: a restored vault starts with no recovery
/// code, so an old recovery code cannot be combined with a stolen backup,
/// and the user generates a fresh code after restore.
#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct BackupData {
    /// Unix seconds when the backup was exported; informational only.
    #[serde(default)]
    pub exported_at: i64,
    /// Absent in pre-Authenticator backups; defaults to full.
    #[serde(default)]
    pub kind: BackupKind,
    #[serde(default)]
    pub items: Vec<Item>,
    #[serde(default)]
    pub categories: Vec<String>,
    /// Standalone Authenticator accounts (including trashed ones, like
    /// items). Absent in pre-Authenticator backups; defaults to empty.
    /// In an authenticator-only backup this is the whole content and
    /// `items`/`categories` are empty.
    #[serde(default)]
    pub authenticator_accounts: Vec<AuthenticatorAccount>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn card_brand_detection() {
        // Fake test numbers (well-known payment-test prefixes).
        assert_eq!(detect_card_brand("4242 4242 4242 4242"), Some("visa"));
        assert_eq!(detect_card_brand("5555555555554444"), Some("mastercard"));
        assert_eq!(detect_card_brand("2223000048400011"), Some("mastercard"));
        assert_eq!(detect_card_brand("2720990000000000"), Some("mastercard"));
        assert_eq!(detect_card_brand("378282246310005"), Some("amex"));
        assert_eq!(detect_card_brand("371449635398431"), Some("amex"));
        assert_eq!(detect_card_brand("6011111111111117"), Some("other"));
        assert_eq!(detect_card_brand(""), None);
        assert_eq!(detect_card_brand("no digits"), None);
        // Just outside the Mastercard 2-series range.
        assert_eq!(detect_card_brand("2220000000000000"), Some("other"));
        assert_eq!(detect_card_brand("2721000000000000"), Some("other"));
    }

    #[test]
    fn item_type_wire_values() {
        assert_eq!(ItemType::Login.as_str(), "login");
        assert_eq!(ItemType::parse("note"), Some(ItemType::Note));
        assert_eq!(ItemType::parse("CARD"), Some(ItemType::Card));
        assert_eq!(ItemType::parse("identity"), Some(ItemType::Identity));
        assert_eq!(ItemType::parse("ssh"), None);
        assert_eq!(ItemType::default(), ItemType::Login);
    }
}
