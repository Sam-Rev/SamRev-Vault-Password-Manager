//! Command layer for SamRev Password Management (Phases 2-5).
//!
//! All desktop-app logic lives here, deliberately independent of Tauri, so it
//! compiles and tests on machines without webkit2gtk/gtk dev libraries. The
//! Tauri shell in `../src/lib.rs` is a thin 1:1 wrapper over [`VaultService`].
//!
//! Security rules enforced here:
//! - Item metadata sent to the frontend NEVER contains the password (or the
//!   notes, except in the explicit details call). The password only leaves
//!   this layer through [`VaultService::reveal_password`], an explicit action.
//! - The master password is taken by value, never stored, and zeroized on
//!   drop. Nothing secret is logged.
//! - Locked-vault operations return `Err("vault is locked")`, never panic.
//! - Every mutation is followed by `vault.save()` (atomic, in the core).
//! - Phase 3: delete soft-deletes to trash; password history metadata
//!   never carries passwords (reveal is explicit, per entry); backups are
//!   encrypted only (no plaintext export exists); a generated recovery
//!   code stays pending in memory until confirmed, and only then replaces
//!   any previously active code; import errors never contain secrets.
//! - Error strings are shown verbatim in the UI: keep them user-facing,
//!   with no secrets and no internal paths beyond what the user typed.
//! - Phase 5: item types login/note/card/identity. List/details DTOs
//!   carry `type`, `has_totp`, `card_brand`, and `card_last4` — never a
//!   TOTP secret, a full card number, or a CVV. Those leave only through
//!   the explicit `totp_code` (a generated code, not the secret) and
//!   `reveal_card` actions. Health stats (weak/reused/old/no-TOTP and
//!   the score) consider login items only; the Overview stats and the
//!   health report share one computation so they cannot disagree.
//!
//! - Authenticator tab: standalone TOTP accounts with secret-free DTOs;
//!   QR images are decoded locally in Rust (rqrr, size/type limited) and
//!   only preview metadata returns, the parsed config held pending until
//!   confirm; custom logos are raster-only and re-encoded to PNG in Rust
//!   before storage in the encrypted vault. Issuer logos are a bundled
//!   frontend set, never fetched.
//!
//! DTO field names are snake_case on the wire, matching the Rust names.
//! Tauri converts top-level command argument names to camelCase for the
//! frontend (e.g. `master_password` -> `masterPassword`), but nested DTO
//! fields stay snake_case.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use samrev_vault_core::{
    estimate_strength as core_estimate_strength, generate_passphrase as core_generate_passphrase,
    generate_password as core_generate_password,
    generate_recovery_code as core_generate_recovery_code,
    generate_username as core_generate_username, normalize_recovery_code, parse_totp_input,
    totp_code_now, AuthenticatorAccount, AuthenticatorPatch, GeneratorConfig, Item, ItemPatch,
    ItemType, NewAuthenticatorAccount, NewItem, PassphraseConfig, TotpAlgorithm, TotpConfig,
    UsernameConfig, UsernameMode, Vault, VaultError,
};

/// Authenticator tab image handling: local QR decoding (rqrr) and
/// raster-only custom-logo normalization. See the module docs.
mod authenticator;
mod import;

/// Phase 4: browser-extension IPC (length-prefixed JSON over a Unix
/// socket, strict host matching, locked vault refuses everything except
/// status). See the module docs for the protocol and security rules.
pub mod extension;

/// Re-exported for tests / future KDF migration only. The Tauri shell never
/// exposes this, so the frontend cannot request weaker parameters.
#[doc(hidden)]
pub use samrev_vault_core::KdfParams;

/// Display name used in stats (and accepted as a list filter) for items with
/// an empty category.
pub const UNCATEGORIZED: &str = "Uncategorized";

const LOCKED: &str = "vault is locked";

// ---------------------------------------------------------------------------
// DTOs (wire format between Rust and the frontend)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultStatus {
    /// Vault file present on disk.
    pub exists: bool,
    /// No vault opened yet, or the opened vault is locked.
    pub locked: bool,
    /// A recovery code is active (recovery slot present in the header).
    /// Known while locked, so the unlock screen can offer recovery.
    pub recovery_enabled: bool,
}

/// Item metadata for lists. No password, no notes, no TOTP secret, no
/// full card number, no CVV — by construction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemMeta {
    pub id: String,
    /// `"login" | "note" | "card" | "identity"`.
    #[serde(rename = "type")]
    pub item_type: String,
    pub title: String,
    pub username: String,
    pub url: String,
    /// Raw category; empty string means uncategorized.
    pub category: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds. Note: the core bumps this on any update, so `age_days`
    /// measures time since last edit, not strictly since password set.
    pub updated_at: i64,
    /// 0..=100, from the core strength estimate.
    pub strength_score: u8,
    /// "weak" | "fair" | "good" | "excellent" (empty password -> "weak").
    pub strength_label: String,
    /// Whole days since `updated_at`, clamped at 0.
    pub age_days: i64,
    /// True when another item shares the same (non-empty) password.
    /// Computed in Rust; passwords themselves never leave for this.
    pub reused: bool,
    /// Epoch MILLISECONDS when the item was moved to trash; `None` for
    /// active items. (The core stores unix seconds; the frontend formats
    /// this field as ms. `created_at`/`updated_at` stay seconds, as in
    /// Phase 2.)
    pub deleted_at: Option<i64>,
    /// Login with a TOTP config. The secret itself is never in a DTO.
    pub has_totp: bool,
    /// Cards only: `"visa" | "mastercard" | "amex" | "other"`, derived
    /// from the number prefix in the core. `None` otherwise.
    pub card_brand: Option<String>,
    /// Cards only: last four digits. The full number is reveal-only.
    pub card_last4: Option<String>,
}

/// Full item view for the details pane: metadata (including `type`,
/// `has_totp`, `card_brand`, `card_last4`) + notes and the type-specific
/// non-secret fields. Still no password, no TOTP secret, no full card
/// number, no CVV. Fields that do not belong to the item's type are
/// empty strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemDetails {
    #[serde(flatten)]
    pub meta: ItemMeta,
    pub notes: String,
    /// Secure-note body (notes only).
    pub note_body: String,
    /// Card fields (cards only); number/CVV are reveal-only.
    pub cardholder: String,
    pub expiry: String,
    /// Identity fields (identities only).
    pub full_name: String,
    pub email: String,
    pub phone: String,
    pub address: String,
    pub city: String,
    pub postal_code: String,
    pub country: String,
}

/// A generated TOTP code (never the secret) plus countdown timing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpCodeDto {
    pub code: String,
    pub period: u64,
    pub seconds_remaining: u64,
    pub digits: u8,
}

/// Explicit card reveal: the only way the full number/CVV leave Rust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardRevealDto {
    pub card_number: String,
    pub cvv: String,
}

/// Score points deducted per component (exact shares x 40/35/25,
/// rounded to two decimals for display).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct HealthDeductions {
    pub weak: f64,
    pub reused: f64,
    pub old: f64,
}

/// Health report over login items, from the same computation as
/// `vault_stats` (Overview). Lists carry list DTOs (no secrets).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthReport {
    pub score: u8,
    pub weak_count: usize,
    pub reused_count: usize,
    pub old_count: usize,
    pub no_totp_count: usize,
    pub total_logins: usize,
    pub deductions: HealthDeductions,
    pub weak: Vec<ItemMeta>,
    pub reused: Vec<ItemMeta>,
    pub old: Vec<ItemMeta>,
    pub no_totp: Vec<ItemMeta>,
}

/// Create/update payload from the frontend. On update, an empty/null
/// `password`, `card_number`, `cvv`, or `totp` keeps the existing value;
/// `clear_totp: true` removes the TOTP config. `type` is
/// `"login" | "note" | "card" | "identity"`; missing/empty means login
/// on create and "keep the current type" on update (older payloads).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ItemInput {
    #[serde(rename = "type")]
    pub item_type: Option<String>,
    pub title: String,
    pub username: String,
    pub password: Option<String>,
    pub url: String,
    pub notes: String,
    pub category: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    /// Raw base32 secret or otpauth:// URI (logins only).
    pub totp: Option<String>,
    /// Update only: remove the stored TOTP config.
    pub clear_totp: bool,
    pub note_body: String,
    pub cardholder: String,
    pub card_number: Option<String>,
    pub expiry: String,
    pub cvv: Option<String>,
    pub full_name: String,
    pub email: String,
    pub phone: String,
    pub address: String,
    pub city: String,
    pub postal_code: String,
    pub country: String,
}

/// Password generator options. Missing fields in JSON fall back to the
/// defaults below (matching the core defaults), so payloads from older
/// frontends still parse: `include_uppercase`/`include_lowercase` default
/// to true and `min_numbers`/`min_special` default to 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneratorConfigDto {
    pub length: usize,
    pub include_uppercase: bool,
    pub include_lowercase: bool,
    pub include_numbers: bool,
    pub include_symbols: bool,
    pub min_numbers: usize,
    pub min_special: usize,
    pub exclude_ambiguous: bool,
}

impl Default for GeneratorConfigDto {
    fn default() -> Self {
        Self {
            length: 20,
            include_uppercase: true,
            include_lowercase: true,
            include_numbers: true,
            include_symbols: true,
            min_numbers: 1,
            min_special: 1,
            exclude_ambiguous: false,
        }
    }
}

/// Passphrase generator options (EFF large wordlist in the core).
/// Missing fields fall back to the defaults below.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PassphraseConfigDto {
    /// 3..=12.
    pub word_count: usize,
    /// One of `"-"`, `"_"`, `"."`, `" "`.
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PassphraseConfigDto {
    fn default() -> Self {
        Self {
            word_count: 6,
            separator: "-".to_string(),
            capitalize: true,
            include_number: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeneratedPassphraseDto {
    pub value: String,
    pub entropy_bits: f64,
}

/// Username generator options. Missing fields fall back to the defaults
/// below. In random mode `capitalize`, `include_number`, and `separator`
/// are ignored; in word mode `length` is ignored and the optional
/// two-digit number is appended directly after the noun, with no
/// separator before it (e.g. `BraveFalcon42`, `brave-falcon42`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UsernameConfigDto {
    /// `"word"` or `"random"`.
    pub mode: String,
    pub capitalize: bool,
    pub include_number: bool,
    /// Word mode: one of `"-"`, `"_"`, `"."`, `""`.
    pub separator: String,
    /// Random mode length, 8..=32.
    pub length: usize,
}

impl Default for UsernameConfigDto {
    fn default() -> Self {
        Self {
            mode: "word".to_string(),
            capitalize: true,
            include_number: true,
            separator: "-".to_string(),
            length: 16,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrengthDto {
    pub score: u8,
    pub label: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrengthBuckets {
    pub excellent: usize,
    pub good: usize,
    pub fair: usize,
    pub weak: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryCount {
    pub name: String,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryAge {
    pub category: String,
    /// Integer percentages of this category's items in age bands
    /// [<90d, 90-180d, 180-365d, 365-730d, 730d+]. Rows sum to exactly 100
    /// (largest-remainder rounding). Categories with no items are omitted.
    pub bands: [u32; 5],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    /// All active items, every type.
    pub total: usize,
    /// Active login items; the denominator for weak/reused/old shares.
    pub total_logins: usize,
    /// Logins without a TOTP config.
    pub no_totp_count: usize,
    /// Items whose strength label is "weak" (empty password counts as weak).
    pub weak: usize,
    /// Items whose non-empty password is shared with another item.
    pub reused_items: usize,
    /// Number of distinct shared passwords.
    pub reused_groups: usize,
    /// Items with `age_days > 365`.
    pub old: usize,
    /// 0..=100 health score; see `health_score`. Empty vault = 100
    /// (with total = 0; the frontend shows its empty state).
    pub score: u8,
    pub strength: StrengthBuckets,
    /// Items per category, count descending then name ascending. Empty
    /// category appears as "Uncategorized". Zero-item categories omitted.
    pub categories: Vec<CategoryCount>,
    /// Same category order as `categories`.
    pub age_by_category: Vec<CategoryAge>,
}

/// One previous password of an item. Never carries the password itself.
/// `index` is the position in the newest-first list `item_history`
/// returns; reveal/restore interpret it with the same mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntryMeta {
    pub index: usize,
    /// Epoch MILLISECONDS when this password was set. (Core stores unix
    /// seconds; converted here because the frontend formats ms.)
    pub changed_at: i64,
    pub strength_score: u8,
    pub strength_label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupReport {
    /// The path as the user typed it.
    pub path: String,
    /// Active items backed up (trash/history are in the file too).
    pub item_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCodeDto {
    /// Grouped code, e.g. `XXXX-XXXX-...` (8 groups of 4, 160 bits).
    /// Pending until `confirm_recovery_code` succeeds.
    pub code: String,
}

/// Standalone Authenticator account metadata for the card grid. By
/// construction it carries issuer/account/algorithm/digits/period and
/// the optional custom logo (a PNG data URL, re-encoded in Rust from a
/// raster upload) — NEVER the TOTP secret. Codes come from
/// `authenticator_code`, computed in Rust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatorMeta {
    pub id: String,
    pub issuer: String,
    pub account: String,
    /// `"SHA1" | "SHA256" | "SHA512"`.
    pub algorithm: String,
    pub digits: u8,
    pub period: u64,
    /// `data:image/png;base64,...` when a custom logo is stored in
    /// the encrypted vault; `None` means the frontend matches a
    /// bundled local logo by issuer (never a network fetch) or falls
    /// back to colored initials.
    pub custom_logo_data_url: Option<String>,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds.
    pub updated_at: i64,
    /// Epoch MILLISECONDS when moved to trash; `None` = active.
    pub deleted_at: Option<i64>,
}

/// Add/update payload for an Authenticator account. On add, `secret`
/// is required: a raw base32 secret (manual entry, with
/// algorithm/digits/period from the form) or an `otpauth://` URI
/// (paste; form algorithm/digits/period, when present, override the
/// URI). Empty issuer/account fall back to the otpauth label. On
/// update, an empty/null `secret` keeps the stored secret while
/// algorithm/digits/period may still be adjusted. `custom_logo_base64`
/// is a raster upload (PNG/JPEG/WebP) that Rust decodes, shrinks, and
/// re-encodes as PNG before storage; `clear_custom_logo` removes it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthenticatorInput {
    pub issuer: String,
    pub account: String,
    pub secret: Option<String>,
    pub algorithm: Option<String>,
    pub digits: Option<u8>,
    pub period: Option<u64>,
    pub custom_logo_base64: Option<String>,
    pub clear_custom_logo: bool,
}

/// What a decoded QR image contains, for the confirm step. Metadata
/// only: the secret stays in Rust as pending state until
/// `confirm_authenticator_qr` stores it in the encrypted vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatorQrPreview {
    pub issuer: String,
    pub account: String,
    pub algorithm: String,
    pub digits: u8,
    pub period: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub added: usize,
    /// Duplicates and unsupported item types.
    pub skipped: usize,
    /// Rows missing a title or a type-required field (login password,
    /// card number).
    pub failed: usize,
    /// User-facing reasons (row numbers only, never secrets).
    pub errors: Vec<String>,
}

// ---------------------------------------------------------------------------
// Helpers (pure, unit-tested below)
// ---------------------------------------------------------------------------

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn age_days(updated_at: i64, now: i64) -> i64 {
    (now - updated_at).max(0) / 86_400
}

/// Band index for an age: [0,90) [90,180) [180,365) [365,730) [730,inf).
fn age_band(days: i64) -> usize {
    match days {
        d if d < 90 => 0,
        d if d < 180 => 1,
        d if d < 365 => 2,
        d if d < 730 => 3,
        _ => 4,
    }
}

/// Integer percentages summing to exactly 100 (largest remainder; ties go to
/// the earlier band). All-zero input yields all zeros.
fn band_percentages(counts: [usize; 5]) -> [u32; 5] {
    let total: usize = counts.iter().sum();
    if total == 0 {
        return [0; 5];
    }
    let mut out = [0u32; 5];
    let mut remainders = [0usize; 5];
    for i in 0..5 {
        out[i] = (counts[i] * 100 / total) as u32;
        remainders[i] = counts[i] * 100 % total;
    }
    let mut leftover = 100u32 - out.iter().sum::<u32>();
    let mut order: Vec<usize> = (0..5).collect();
    order.sort_by(|&a, &b| remainders[b].cmp(&remainders[a]).then(a.cmp(&b)));
    for &i in &order {
        if leftover == 0 {
            break;
        }
        out[i] += 1;
        leftover -= 1;
    }
    out
}

/// Health score 0..=100, over LOGIN items only.
///
/// Starts at 100 and subtracts proportional penalties by share of
/// logins: weak share x 40, reused share x 35, old (>365d) share x 25.
/// A vault where every login is weak + reused + old scores 0. No
/// logins scores 100. (No-TOTP is reported, but does not deduct: the
/// formula is unchanged from Phase 2.)
fn health_score(total_logins: usize, weak: usize, reused: usize, old: usize) -> u8 {
    let d = health_deductions(total_logins, weak, reused, old);
    (100.0 - d.weak - d.reused - d.old)
        .round()
        .clamp(0.0, 100.0) as u8
}

/// The three deduction components behind [`health_score`], rounded to
/// two decimals. The score is computed from these same components, so
/// Overview and the health report always agree.
fn health_deductions(
    total_logins: usize,
    weak: usize,
    reused: usize,
    old: usize,
) -> HealthDeductions {
    if total_logins == 0 {
        return HealthDeductions {
            weak: 0.0,
            reused: 0.0,
            old: 0.0,
        };
    }
    let t = total_logins as f64;
    let round2 = |x: f64| (x * 100.0).round() / 100.0;
    HealthDeductions {
        weak: round2(40.0 * (weak as f64 / t)),
        reused: round2(35.0 * (reused as f64 / t)),
        old: round2(25.0 * (old as f64 / t)),
    }
}

/// One shared health computation over active items: login-only counts,
/// score/deductions, and the item lists behind each count. Both
/// `stats()` (Overview) and `health_report()` are built from this, so
/// the two screens can never show different numbers.
struct HealthComputation<'a> {
    total_logins: usize,
    weak: Vec<&'a Item>,
    reused: Vec<&'a Item>,
    old: Vec<&'a Item>,
    no_totp: Vec<&'a Item>,
    reused_groups: usize,
    buckets: StrengthBuckets,
}

impl HealthComputation<'_> {
    fn score(&self) -> u8 {
        health_score(
            self.total_logins,
            self.weak.len(),
            self.reused.len(),
            self.old.len(),
        )
    }

    fn deductions(&self) -> HealthDeductions {
        health_deductions(
            self.total_logins,
            self.weak.len(),
            self.reused.len(),
            self.old.len(),
        )
    }
}

fn compute_health<'a>(items: &[&'a Item], now: i64) -> HealthComputation<'a> {
    let counts = password_counts(items);
    let mut health = HealthComputation {
        total_logins: 0,
        weak: Vec::new(),
        reused: Vec::new(),
        old: Vec::new(),
        no_totp: Vec::new(),
        reused_groups: counts.values().filter(|&&c| c > 1).count(),
        buckets: StrengthBuckets::default(),
    };
    for item in items.iter().copied().filter(|i| i.is_login()) {
        health.total_logins += 1;
        let label = normalize_label(core_estimate_strength(&item.password).label);
        match label {
            "excellent" => health.buckets.excellent += 1,
            "good" => health.buckets.good += 1,
            "fair" => health.buckets.fair += 1,
            _ => health.buckets.weak += 1,
        }
        if label == "weak" {
            health.weak.push(item);
        }
        if !item.password.is_empty() && counts.get(item.password.as_str()).copied().unwrap_or(0) > 1
        {
            health.reused.push(item);
        }
        if age_days(item.updated_at, now) > 365 {
            health.old.push(item);
        }
        if !item.has_totp() {
            health.no_totp.push(item);
        }
    }
    health
}

/// Sort metas the way list views do: favorites first, then title.
fn sort_metas(metas: &mut [ItemMeta]) {
    metas.sort_by(|a, b| {
        b.favorite
            .cmp(&a.favorite)
            .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// Parse the input `type` field. Missing/empty yields `None` (login on
/// create, keep-current on update); anything else must be a known type.
fn parse_item_type(raw: Option<&str>) -> Result<Option<ItemType>, String> {
    match raw.map(str::trim).filter(|t| !t.is_empty()) {
        None => Ok(None),
        Some(t) => ItemType::parse(t)
            .map(Some)
            .ok_or_else(|| "item type must be login, note, card, or identity".to_string()),
    }
}

/// Normalize/validate a card number as entered: spaces and hyphens are
/// grouping only and are stripped; the stored form is digits only.
/// Empty input is `Ok(None)` (keep existing on update / none on create).
fn normalize_card_number(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let digits: String = raw.chars().filter(|c| !matches!(c, ' ' | '-')).collect();
    if !digits.bytes().all(|b| b.is_ascii_digit()) || !(12..=19).contains(&digits.len()) {
        return Err("card number must be 12 to 19 digits".to_string());
    }
    Ok(Some(digits))
}

/// Validate a CVV as entered (3-4 digits). Empty is `Ok(None)`.
fn normalize_cvv(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    if !raw.bytes().all(|b| b.is_ascii_digit()) || !(3..=4).contains(&raw.len()) {
        return Err("CVV must be 3 or 4 digits".to_string());
    }
    Ok(Some(raw.to_string()))
}

/// Validate an expiry as entered (`MM/YY` or `MM/YYYY`). Empty is fine
/// (the field is optional); the stored form is the trimmed input.
fn validate_expiry(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(String::new());
    }
    let invalid = || "expiry must look like MM/YY or MM/YYYY".to_string();
    let (month, year) = raw.split_once('/').ok_or_else(invalid)?;
    let month: u32 = month.trim().parse().map_err(|_| invalid())?;
    let year = year.trim();
    if !(1..=12).contains(&month)
        || !(year.len() == 2 || year.len() == 4)
        || !year.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(invalid());
    }
    Ok(raw.to_string())
}

/// Resolve the TOTP part of an add/update input for an item of type
/// `item_type`. Returns `Some(config)` to set, `None` to keep/none;
/// clearing is reported separately by the caller via `clear_totp`.
fn parse_totp_field(input: &ItemInput, item_type: ItemType) -> Result<Option<TotpConfig>, String> {
    let raw = input
        .totp
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty());
    if input.clear_totp && raw.is_some() {
        return Err("choose either a new TOTP secret or removing TOTP, not both".to_string());
    }
    match raw {
        None => Ok(None),
        Some(raw) => {
            if item_type != ItemType::Login {
                return Err("TOTP codes can only be added to login items".to_string());
            }
            // Core errors are user-facing and never echo the secret;
            // strip the error-type prefix like the generator path does.
            parse_totp_input(raw)
                .map(Some)
                .map_err(|e| e.to_string().replace("invalid input: ", ""))
        }
    }
}

/// Authenticator DTO for one account: metadata + optional logo data
/// URL, never the secret.
fn authenticator_meta(account: &AuthenticatorAccount) -> AuthenticatorMeta {
    AuthenticatorMeta {
        id: account.id.to_string(),
        issuer: account.issuer.clone(),
        account: account.account.clone(),
        algorithm: account.totp.algorithm.as_str().to_string(),
        digits: account.totp.digits,
        period: account.totp.period,
        custom_logo_data_url: account
            .custom_logo_png_base64
            .as_ref()
            .map(|logo| format!("data:image/png;base64,{logo}")),
        created_at: account.created_at,
        updated_at: account.updated_at,
        deleted_at: account.deleted_at.map(|secs| secs * 1000),
    }
}

/// Sort Authenticator metas the way the card grid shows them: issuer,
/// then account, case-insensitive.
fn sort_authenticator_metas(metas: &mut [AuthenticatorMeta]) {
    metas.sort_by(|a, b| {
        a.issuer
            .to_lowercase()
            .cmp(&b.issuer.to_lowercase())
            .then_with(|| a.account.to_lowercase().cmp(&b.account.to_lowercase()))
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// Resolve an Authenticator add/update secret input into a validated
/// config plus the issuer/account to store. `secret` may be a raw
/// base32 secret or an otpauth URI (core parsing/validation either
/// way); explicit algorithm/digits/period in the input override the
/// parsed values, and non-empty issuer/account in the input override
/// the otpauth label. Returns `None` when no secret was supplied
/// (update keeps the stored one).
fn resolve_authenticator_secret(
    input: &AuthenticatorInput,
) -> Result<Option<(TotpConfig, String, String)>, String> {
    let raw = input
        .secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(raw) = raw else {
        return Ok(None);
    };
    let mut config =
        parse_totp_input(raw).map_err(|e| e.to_string().replace("invalid input: ", ""))?;
    if let Some(algorithm) = input
        .algorithm
        .as_deref()
        .map(str::trim)
        .filter(|a| !a.is_empty())
    {
        config.algorithm = TotpAlgorithm::parse(algorithm)
            .map_err(|e| e.to_string().replace("invalid input: ", ""))?;
    }
    if let Some(digits) = input.digits {
        config.digits = digits;
    }
    if let Some(period) = input.period {
        config.period = period;
    }
    config
        .validate()
        .map_err(|e| e.to_string().replace("invalid input: ", ""))?;
    let issuer = if input.issuer.trim().is_empty() {
        config.issuer.clone().unwrap_or_default()
    } else {
        input.issuer.trim().to_string()
    };
    let account = if input.account.trim().is_empty() {
        config.account.clone().unwrap_or_default()
    } else {
        input.account.trim().to_string()
    };
    Ok(Some((config, issuer, account)))
}

/// Resolve the custom-logo part of an Authenticator input: a raster
/// upload normalized to stored PNG base64, an explicit clear, or
/// neither. Both together are an error, never a silent choice.
fn resolve_custom_logo(input: &AuthenticatorInput) -> Result<Option<Option<String>>, String> {
    let upload = input
        .custom_logo_base64
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if input.clear_custom_logo && upload.is_some() {
        return Err("choose either a new custom logo or removing it, not both".to_string());
    }
    if input.clear_custom_logo {
        return Ok(Some(None));
    }
    match upload {
        Some(data) => Ok(Some(Some(authenticator::normalize_custom_logo(data)?))),
        None => Ok(None),
    }
}

/// The core labels an empty password "empty"; for UI buckets it is "weak".
fn normalize_label(label: &str) -> &str {
    if label == "empty" {
        "weak"
    } else {
        label
    }
}

fn display_category(category: &str) -> String {
    if category.is_empty() {
        UNCATEGORIZED.to_string()
    } else {
        category.to_string()
    }
}

/// Count occurrences of each non-empty LOGIN password. Other types
/// never take part in reuse detection.
fn password_counts<'a>(items: &[&'a Item]) -> HashMap<&'a str, usize> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for item in items.iter().filter(|i| i.is_login()) {
        if !item.password.is_empty() {
            *counts.entry(item.password.as_str()).or_insert(0) += 1;
        }
    }
    counts
}

fn meta_for(item: &Item, counts: &HashMap<&str, usize>, now: i64) -> ItemMeta {
    // Strength/reuse are login concepts; other types report the neutral
    // weak/0 shape the frontend already understands and hides by type.
    let strength = if item.is_login() {
        core_estimate_strength(&item.password)
    } else {
        core_estimate_strength("")
    };
    ItemMeta {
        id: item.id.to_string(),
        item_type: item.item_type.as_str().to_string(),
        title: item.title.clone(),
        // Username/url belong to logins; never surface a stale value
        // stored under another type.
        username: if item.is_login() {
            item.username.clone()
        } else {
            String::new()
        },
        url: if item.is_login() {
            item.url.clone()
        } else {
            String::new()
        },
        category: item.category.clone(),
        tags: item.tags.clone(),
        favorite: item.favorite,
        created_at: item.created_at,
        updated_at: item.updated_at,
        strength_score: strength.score,
        strength_label: normalize_label(strength.label).to_string(),
        age_days: age_days(item.updated_at, now),
        reused: item.is_login()
            && !item.password.is_empty()
            && counts.get(item.password.as_str()).copied().unwrap_or(0) > 1,
        // Core seconds -> DTO milliseconds (see field docs).
        deleted_at: item.deleted_at.map(|secs| secs * 1000),
        has_totp: item.has_totp(),
        card_brand: item.card_brand().map(str::to_string),
        card_last4: item.card_last4(),
    }
}

/// Expand a leading `~/` (or a bare `~`) in a user-typed path to the
/// home directory. Anything else is returned unchanged.
fn expand_tilde(path: &str) -> PathBuf {
    let trimmed = path.trim();
    if trimmed == "~" {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home);
        }
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(trimmed)
}

/// True when two paths name the same file, as far as can be told without
/// requiring both to exist (canonicalize when possible, else compare
/// absolute forms). Guards against exporting a backup over the vault.
fn same_file(a: &Path, b: &Path) -> bool {
    let canon = |p: &Path| -> PathBuf {
        if let Ok(c) = std::fs::canonicalize(p) {
            return c;
        }
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(p))
                .unwrap_or_else(|_| p.to_path_buf())
        }
    };
    canon(a) == canon(b)
}

fn parse_id(id: &str) -> Result<Uuid, String> {
    Uuid::parse_str(id).map_err(|_| "invalid item id".to_string())
}

/// Import dedupe key: normalized url + username. The url is lowercased
/// with scheme, `www.`, and trailing slash stripped; when there is no
/// url, the title stands in so unrelated no-url logins with the same
/// username are not collapsed. Usernames compare case-insensitively.
fn dedupe_key(url: &str, title: &str, username: &str) -> (String, String) {
    let mut site = url.trim().to_lowercase();
    for prefix in ["https://", "http://"] {
        if let Some(rest) = site.strip_prefix(prefix) {
            site = rest.to_string();
            break;
        }
    }
    if let Some(rest) = site.strip_prefix("www.") {
        site = rest.to_string();
    }
    while site.ends_with('/') {
        site.pop();
    }
    if site.is_empty() {
        site = format!("title:{}", title.trim().to_lowercase());
    }
    (site, username.trim().to_lowercase())
}

/// Import dedupe key per type: logins by normalized url+username (as
/// before), notes/cards/identities by type+title. The type is part of
/// the key, so a note and a login with the same title never collide.
fn typed_dedupe_key(
    item_type: ItemType,
    url: &str,
    title: &str,
    username: &str,
) -> (String, String, String) {
    match item_type {
        ItemType::Login => {
            let (site, user) = dedupe_key(url, title, username);
            (item_type.as_str().to_string(), site, user)
        }
        _ => (
            item_type.as_str().to_string(),
            title.trim().to_lowercase(),
            String::new(),
        ),
    }
}

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

pub struct VaultService {
    vault_path: PathBuf,
    vault: Option<Vault>,
    /// Recovery code generated but not yet confirmed. Memory only,
    /// zeroized on drop; overwritten by the next generate, cleared on
    /// lock and on successful confirm. The previously confirmed code (if
    /// any) stays active until a new one is confirmed.
    pending_recovery: Option<Zeroizing<String>>,
    /// TOTP config decoded from an uploaded QR image, waiting for the
    /// user to confirm issuer/account. Memory only; the secret never
    /// reaches the frontend. Cleared on confirm, cancel, a new QR
    /// decode, lock, and after 10 minutes.
    pending_authenticator_qr: Option<(TotpConfig, i64)>,
}

impl VaultService {
    pub fn new(vault_path: PathBuf) -> Self {
        Self {
            vault_path,
            vault: None,
            pending_recovery: None,
            pending_authenticator_qr: None,
        }
    }

    pub fn status(&self) -> VaultStatus {
        let recovery_enabled = match &self.vault {
            Some(vault) => vault.recovery_enabled(),
            // Not opened yet: read just the header so the unlock screen
            // knows whether to offer recovery.
            None if self.vault_path.exists() => {
                Vault::recovery_enabled_at(&self.vault_path).unwrap_or(false)
            }
            None => false,
        };
        VaultStatus {
            exists: self.vault_path.exists(),
            locked: self.vault.as_ref().is_none_or(|v| v.is_locked()),
            recovery_enabled,
        }
    }

    /// Create a new vault (production Argon2id parameters) and leave it
    /// unlocked. Fails if a vault file already exists.
    pub fn create(&mut self, master_password: String) -> Result<VaultStatus, String> {
        self.create_inner(master_password, None)
    }

    /// Test/migration hook mirroring the core's `create_with_params`.
    /// Not exposed through Tauri.
    #[doc(hidden)]
    pub fn create_with_params(
        &mut self,
        master_password: String,
        kdf: KdfParams,
    ) -> Result<VaultStatus, String> {
        self.create_inner(master_password, Some(kdf))
    }

    fn create_inner(
        &mut self,
        master_password: String,
        kdf: Option<KdfParams>,
    ) -> Result<VaultStatus, String> {
        let master_password = Zeroizing::new(master_password);
        if let Some(parent) = self.vault_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        let mut vault = match kdf {
            Some(params) => Vault::create_with_params(&self.vault_path, &master_password, params),
            None => Vault::create(&self.vault_path, &master_password),
        }
        .map_err(|e| e.to_string())?;
        // create() already saved; save again so the contract here is explicit.
        vault.save().map_err(|e| e.to_string())?;
        self.vault = Some(vault);
        self.pending_recovery = None;
        Ok(self.status())
    }

    /// Unlock an existing vault. Wrong password returns the core's error
    /// message and the vault stays locked (retry is possible). Calling this
    /// while already unlocked is a no-op returning the current status.
    pub fn unlock(&mut self, master_password: String) -> Result<VaultStatus, String> {
        let master_password = Zeroizing::new(master_password);
        if let Some(vault) = &self.vault {
            if !vault.is_locked() {
                return Ok(self.status());
            }
        }
        if self.vault.is_none() {
            self.vault = Some(Vault::open_locked(&self.vault_path).map_err(|e| e.to_string())?);
        }
        let vault = self.vault.as_mut().expect("vault just opened");
        vault.unlock(&master_password).map_err(|e| e.to_string())?;
        self.pending_recovery = None;
        Ok(self.status())
    }

    pub fn lock(&mut self) -> VaultStatus {
        if let Some(vault) = &mut self.vault {
            vault.lock();
        }
        self.pending_recovery = None;
        self.clear_pending_authenticator_qr();
        self.status()
    }

    fn clear_pending_authenticator_qr(&mut self) {
        if let Some((mut config, _)) = self.pending_authenticator_qr.take() {
            config.wipe();
        }
    }

    fn unlocked(&self) -> Result<&Vault, String> {
        match &self.vault {
            Some(vault) if !vault.is_locked() => Ok(vault),
            _ => Err(LOCKED.to_string()),
        }
    }

    fn unlocked_mut(&mut self) -> Result<&mut Vault, String> {
        match &mut self.vault {
            Some(vault) if !vault.is_locked() => Ok(vault),
            _ => Err(LOCKED.to_string()),
        }
    }

    fn meta_by_id(&self, id: Uuid) -> Result<ItemMeta, String> {
        let vault = self.unlocked()?;
        let items = vault.items().map_err(|e| e.to_string())?;
        let counts = password_counts(&items);
        let item = vault.get_item(id).map_err(|e| e.to_string())?;
        Ok(meta_for(item, &counts, now_unix()))
    }

    /// Search (title/username/url/category/tags, case-insensitive) then
    /// filter by category. `category: None` or empty = all categories;
    /// `"Uncategorized"` matches items with an empty category. Sorted
    /// favorites first, then title ascending.
    pub fn list_items(&self, query: &str, category: Option<&str>) -> Result<Vec<ItemMeta>, String> {
        let vault = self.unlocked()?;
        let active = vault.items().map_err(|e| e.to_string())?;
        let counts = password_counts(&active);
        let now = now_unix();
        let category = category.map(str::trim).filter(|c| !c.is_empty());
        let mut metas: Vec<ItemMeta> = vault
            .search(query)
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|item| match category {
                None => true,
                Some(UNCATEGORIZED) => item.category.is_empty() || item.category == UNCATEGORIZED,
                Some(c) => item.category == c,
            })
            .map(|item| meta_for(item, &counts, now))
            .collect();
        sort_metas(&mut metas);
        Ok(metas)
    }

    pub fn get_item_details(&self, id: &str) -> Result<ItemDetails, String> {
        let id = parse_id(id)?;
        let vault = self.unlocked()?;
        let active = vault.items().map_err(|e| e.to_string())?;
        let counts = password_counts(&active);
        let item = vault.get_item(id).map_err(|e| e.to_string())?;
        // Type-specific fields are surfaced only for their own type, so
        // a value stored under a previous type never leaks into a DTO.
        let for_type = |t: ItemType, value: &str| {
            if item.item_type == t {
                value.to_string()
            } else {
                String::new()
            }
        };
        Ok(ItemDetails {
            meta: meta_for(item, &counts, now_unix()),
            notes: item.notes.clone(),
            note_body: for_type(ItemType::Note, &item.note_body),
            cardholder: for_type(ItemType::Card, &item.cardholder),
            expiry: for_type(ItemType::Card, &item.expiry),
            full_name: for_type(ItemType::Identity, &item.full_name),
            email: for_type(ItemType::Identity, &item.email),
            phone: for_type(ItemType::Identity, &item.phone),
            address: for_type(ItemType::Identity, &item.address),
            city: for_type(ItemType::Identity, &item.city),
            postal_code: for_type(ItemType::Identity, &item.postal_code),
            country: for_type(ItemType::Identity, &item.country),
        })
    }

    /// The ONLY way a password leaves this layer: explicit reveal
    /// action, logins only.
    pub fn reveal_password(&self, id: &str) -> Result<String, String> {
        let id = parse_id(id)?;
        let item = self.unlocked()?.get_item(id).map_err(|e| e.to_string())?;
        if !item.is_login() {
            return Err("only login items have a password to reveal".to_string());
        }
        Ok(item.password.clone())
    }

    /// Current TOTP code for a login. Returns the generated code and
    /// countdown timing, never the secret.
    pub fn totp_code(&self, item_id: &str) -> Result<TotpCodeDto, String> {
        let id = parse_id(item_id)?;
        let item = self.unlocked()?.get_item(id).map_err(|e| e.to_string())?;
        if !item.is_login() {
            return Err("only login items can have a TOTP code".to_string());
        }
        let config = item
            .totp
            .as_ref()
            .ok_or_else(|| "this login has no TOTP code set up".to_string())?;
        let code = totp_code_now(config).map_err(|e| e.to_string())?;
        Ok(TotpCodeDto {
            code: code.code,
            period: code.period,
            seconds_remaining: code.seconds_remaining,
            digits: code.digits,
        })
    }

    /// Explicit card reveal: full number + CVV, cards only. List and
    /// details DTOs carry only brand + last4.
    pub fn reveal_card(&self, item_id: &str) -> Result<CardRevealDto, String> {
        let id = parse_id(item_id)?;
        let item = self.unlocked()?.get_item(id).map_err(|e| e.to_string())?;
        if item.item_type != ItemType::Card {
            return Err("only card items have a card number to reveal".to_string());
        }
        Ok(CardRevealDto {
            card_number: item.card_number.clone(),
            cvv: item.cvv.clone(),
        })
    }

    // -----------------------------------------------------------------
    // Standalone Authenticator accounts. DTOs never carry the secret;
    // codes are computed in Rust and only code + period + countdown
    // cross to the frontend. Every mutation saves immediately.
    // -----------------------------------------------------------------

    fn authenticator_meta_by_id(&self, id: Uuid) -> Result<AuthenticatorMeta, String> {
        let account = self
            .unlocked()?
            .get_authenticator_account(id)
            .map_err(|e| e.to_string())?;
        Ok(authenticator_meta(account))
    }

    /// Active Authenticator accounts matching `query` (issuer/account,
    /// case-insensitive; empty = all), sorted for the card grid.
    pub fn list_authenticators(&self, query: &str) -> Result<Vec<AuthenticatorMeta>, String> {
        let mut metas: Vec<AuthenticatorMeta> = self
            .unlocked()?
            .search_authenticator_accounts(query)
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(authenticator_meta)
            .collect();
        sort_authenticator_metas(&mut metas);
        Ok(metas)
    }

    /// Trashed Authenticator accounts, most recently deleted first.
    pub fn list_trashed_authenticators(&self) -> Result<Vec<AuthenticatorMeta>, String> {
        let mut metas: Vec<AuthenticatorMeta> = self
            .unlocked()?
            .trashed_authenticator_accounts()
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(authenticator_meta)
            .collect();
        metas.sort_by(|a, b| {
            b.deleted_at
                .cmp(&a.deleted_at)
                .then_with(|| a.issuer.to_lowercase().cmp(&b.issuer.to_lowercase()))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(metas)
    }

    /// Add an Authenticator account from a manual secret or a pasted
    /// otpauth URI. (QR uploads go through decode + confirm so the
    /// secret never reaches the frontend.)
    pub fn add_authenticator(
        &mut self,
        input: AuthenticatorInput,
    ) -> Result<AuthenticatorMeta, String> {
        self.unlocked()?;
        let (config, issuer, account) = resolve_authenticator_secret(&input)?
            .ok_or_else(|| "Enter the secret key, or paste an otpauth link.".to_string())?;
        if issuer.trim().is_empty() {
            return Err("Enter the issuer (the site or app name).".to_string());
        }
        let logo = resolve_custom_logo(&input)?.flatten();
        let id = self
            .unlocked_mut()?
            .add_authenticator_account(NewAuthenticatorAccount {
                issuer,
                account,
                totp: config,
                custom_logo_png_base64: logo,
            })
            .map_err(|e| e.to_string())?;
        self.unlocked_mut()?.save().map_err(|e| e.to_string())?;
        self.authenticator_meta_by_id(id)
    }

    /// Edit an Authenticator account: issuer/account, optional secret
    /// replacement (manual or otpauth), algorithm/digits/period
    /// adjustment without replacing the secret, and custom logo
    /// replace/remove. There is no "remove secret" for a standalone
    /// account — deleting the account (to trash) is that action.
    pub fn update_authenticator(
        &mut self,
        id: &str,
        input: AuthenticatorInput,
    ) -> Result<AuthenticatorMeta, String> {
        let id = parse_id(id)?;
        // Current config, so algorithm/digits/period can be adjusted
        // without the frontend ever seeing the secret.
        let current = self
            .unlocked()?
            .get_authenticator_account(id)
            .map_err(|e| e.to_string())?
            .totp
            .clone();
        let resolved = resolve_authenticator_secret(&input)?;
        let (totp, issuer, account) = match resolved {
            Some((config, issuer, account)) => (Some(config), issuer, account),
            None => {
                // No new secret: apply any algorithm/digits/period
                // adjustment to the stored config.
                let mut config = current;
                let mut changed = false;
                if let Some(algorithm) = input
                    .algorithm
                    .as_deref()
                    .map(str::trim)
                    .filter(|a| !a.is_empty())
                {
                    config.algorithm = TotpAlgorithm::parse(algorithm)
                        .map_err(|e| e.to_string().replace("invalid input: ", ""))?;
                    changed = true;
                }
                if let Some(digits) = input.digits {
                    config.digits = digits;
                    changed = true;
                }
                if let Some(period) = input.period {
                    config.period = period;
                    changed = true;
                }
                if changed {
                    config
                        .validate()
                        .map_err(|e| e.to_string().replace("invalid input: ", ""))?;
                    (Some(config), input.issuer.clone(), input.account.clone())
                } else {
                    (None, input.issuer.clone(), input.account.clone())
                }
            }
        };
        if issuer.trim().is_empty() {
            return Err("Enter the issuer (the site or app name).".to_string());
        }
        let logo = resolve_custom_logo(&input)?;
        self.unlocked_mut()?
            .update_authenticator_account(
                id,
                AuthenticatorPatch {
                    issuer: Some(issuer),
                    account: Some(account),
                    totp,
                    custom_logo_png_base64: logo,
                },
            )
            .map_err(|e| e.to_string())?;
        self.unlocked_mut()?.save().map_err(|e| e.to_string())?;
        self.authenticator_meta_by_id(id)
    }

    /// Soft-delete an Authenticator account to trash.
    pub fn delete_authenticator(&mut self, id: &str) -> Result<(), String> {
        let id = parse_id(id)?;
        self.unlocked_mut()?
            .delete_authenticator_account(id)
            .map_err(|e| e.to_string())?;
        self.unlocked_mut()?.save().map_err(|e| e.to_string())
    }

    pub fn restore_authenticator(&mut self, id: &str) -> Result<(), String> {
        let id = parse_id(id)?;
        self.unlocked_mut()?
            .restore_authenticator_account(id)
            .map_err(|e| e.to_string())?;
        self.unlocked_mut()?.save().map_err(|e| e.to_string())
    }

    pub fn permanently_delete_authenticator(&mut self, id: &str) -> Result<(), String> {
        let id = parse_id(id)?;
        self.unlocked_mut()?
            .permanently_delete_authenticator_account(id)
            .map_err(|e| e.to_string())?;
        self.unlocked_mut()?.save().map_err(|e| e.to_string())
    }

    /// Current code for a standalone Authenticator account. Returns
    /// the generated code and countdown timing, never the secret.
    pub fn authenticator_code(&self, id: &str) -> Result<TotpCodeDto, String> {
        let id = parse_id(id)?;
        let account = self
            .unlocked()?
            .get_authenticator_account(id)
            .map_err(|e| e.to_string())?;
        let code = totp_code_now(&account.totp).map_err(|e| e.to_string())?;
        Ok(TotpCodeDto {
            code: code.code,
            period: code.period,
            seconds_remaining: code.seconds_remaining,
            digits: code.digits,
        })
    }

    /// Decode an uploaded QR image (base64 PNG/JPEG/WebP, size/type
    /// limited, decoded locally and discarded) and hold the parsed
    /// config pending. Returns preview metadata only — the secret
    /// stays in Rust until `confirm_authenticator_qr`.
    pub fn decode_authenticator_qr(
        &mut self,
        image_base64: String,
    ) -> Result<AuthenticatorQrPreview, String> {
        self.unlocked()?;
        self.clear_pending_authenticator_qr();
        let image_base64 = Zeroizing::new(image_base64);
        let config = authenticator::decode_qr_image(&image_base64)?;
        let preview = AuthenticatorQrPreview {
            issuer: config.issuer.clone().unwrap_or_default(),
            account: config.account.clone().unwrap_or_default(),
            algorithm: config.algorithm.as_str().to_string(),
            digits: config.digits,
            period: config.period,
        };
        self.pending_authenticator_qr = Some((config, now_unix()));
        Ok(preview)
    }

    /// Store the pending QR-decoded account with the confirmed
    /// issuer/account (empty values fall back to the QR label) and an
    /// optional custom-logo upload. The pending secret is wiped either
    /// way; an expired or missing pending decode is a clear error.
    pub fn confirm_authenticator_qr(
        &mut self,
        issuer: String,
        account: String,
        custom_logo_base64: Option<String>,
    ) -> Result<AuthenticatorMeta, String> {
        self.unlocked()?;
        let (mut config, decoded_at) = self
            .pending_authenticator_qr
            .take()
            .ok_or_else(|| "Upload a QR image first, then confirm the account.".to_string())?;
        if now_unix() - decoded_at > 600 {
            config.wipe();
            return Err("That QR upload expired. Upload the QR image again.".to_string());
        }
        let issuer = if issuer.trim().is_empty() {
            config.issuer.clone().unwrap_or_default()
        } else {
            issuer.trim().to_string()
        };
        let account = if account.trim().is_empty() {
            config.account.clone().unwrap_or_default()
        } else {
            account.trim().to_string()
        };
        if issuer.is_empty() {
            // Keep the pending config so the user can type an issuer
            // and confirm again without re-uploading.
            self.pending_authenticator_qr = Some((config, decoded_at));
            return Err("Enter the issuer (the site or app name).".to_string());
        }
        let logo = match custom_logo_base64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(data) => match authenticator::normalize_custom_logo(data) {
                Ok(logo) => Some(logo),
                Err(e) => {
                    self.pending_authenticator_qr = Some((config, decoded_at));
                    return Err(e);
                }
            },
            None => None,
        };
        let id = self
            .unlocked_mut()?
            .add_authenticator_account(NewAuthenticatorAccount {
                issuer,
                account,
                totp: config,
                custom_logo_png_base64: logo,
            })
            .map_err(|e| e.to_string())?;
        self.unlocked_mut()?.save().map_err(|e| e.to_string())?;
        self.authenticator_meta_by_id(id)
    }

    /// Discard a pending QR decode without storing anything.
    pub fn cancel_authenticator_qr(&mut self) {
        self.clear_pending_authenticator_qr();
    }

    /// Export an encrypted backup of ONLY the Authenticator accounts
    /// (same format as the full backup, marked authenticator-only).
    /// `item_count` in the report is the active account count.
    pub fn export_authenticator_backup(
        &mut self,
        path: String,
        backup_password: String,
    ) -> Result<BackupReport, String> {
        self.export_authenticator_backup_inner(path, backup_password, None)
    }

    /// Test hook mirroring `create_with_params`; not exposed via Tauri.
    #[doc(hidden)]
    pub fn export_authenticator_backup_with_params(
        &mut self,
        path: String,
        backup_password: String,
        kdf: KdfParams,
    ) -> Result<BackupReport, String> {
        self.export_authenticator_backup_inner(path, backup_password, Some(kdf))
    }

    fn export_authenticator_backup_inner(
        &mut self,
        path: String,
        backup_password: String,
        kdf: Option<KdfParams>,
    ) -> Result<BackupReport, String> {
        let backup_password = Zeroizing::new(backup_password);
        if path.trim().is_empty() {
            return Err("Choose where to save the export file.".to_string());
        }
        if backup_password.chars().count() < 8 {
            return Err("Backup password must be at least 8 characters.".to_string());
        }
        let expanded = expand_tilde(&path);
        if same_file(&expanded, &self.vault_path) {
            return Err(
                "That is your vault file itself. Choose a different place for the export."
                    .to_string(),
            );
        }
        if let Some(parent) = expanded.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                return Err(
                    "That folder does not exist. Check the export path and try again.".to_string(),
                );
            }
        }
        let vault = self.unlocked()?;
        let item_count = match kdf {
            Some(params) => {
                vault.export_authenticator_backup_with_params(&expanded, &backup_password, params)
            }
            None => vault.export_authenticator_backup(&expanded, &backup_password),
        }
        .map_err(|e| e.to_string())?;
        Ok(BackupReport {
            path: path.trim().to_string(),
            item_count,
        })
    }

    /// Merge Authenticator accounts from an encrypted backup
    /// (authenticator-only or full) into the unlocked vault.
    /// Duplicates (issuer+account+secret) are skipped; vault items
    /// are never touched by this path.
    pub fn import_authenticator_backup(
        &mut self,
        path: String,
        backup_password: String,
    ) -> Result<ImportReport, String> {
        let backup_password = Zeroizing::new(backup_password);
        self.unlocked()?;
        if path.trim().is_empty() {
            return Err("Enter the path of the backup file to import.".to_string());
        }
        if backup_password.is_empty() {
            return Err("Enter the backup password.".to_string());
        }
        let expanded = expand_tilde(&path);
        if !expanded.exists() {
            return Err(
                "That backup file does not exist. Check the path and try again.".to_string(),
            );
        }
        let (added, skipped) = self
            .unlocked_mut()?
            .import_authenticator_backup(&expanded, &backup_password)
            .map_err(|e| match e {
                VaultError::BackupUnlockFailed => {
                    "That backup password is not correct for this file, or the file is damaged."
                        .to_string()
                }
                other => other.to_string(),
            })?;
        if added > 0 {
            self.unlocked_mut()?.save().map_err(|e| e.to_string())?;
        }
        Ok(ImportReport {
            added,
            skipped,
            failed: 0,
            errors: if skipped > 0 {
                vec![format!(
                    "{skipped} account(s) were already in your Authenticator and were skipped."
                )]
            } else {
                Vec::new()
            },
        })
    }

    pub fn add_item(&mut self, input: ItemInput) -> Result<ItemMeta, String> {
        let item_type = parse_item_type(input.item_type.as_deref())?.unwrap_or(ItemType::Login);
        let totp = parse_totp_field(&input, item_type)?;
        if input.clear_totp {
            return Err("clear_totp only applies when updating an item".to_string());
        }
        let card_number = normalize_card_number(input.card_number.as_deref())?;
        let cvv = normalize_cvv(input.cvv.as_deref())?;
        let expiry = validate_expiry(&input.expiry)?;
        let id = self
            .unlocked_mut()?
            .add_item(NewItem {
                item_type,
                title: input.title,
                username: input.username,
                password: input.password.unwrap_or_default(),
                url: input.url,
                notes: input.notes,
                category: input.category,
                tags: input.tags,
                favorite: input.favorite,
                totp,
                note_body: input.note_body,
                cardholder: input.cardholder,
                card_number: card_number.unwrap_or_default(),
                expiry,
                cvv: cvv.unwrap_or_default(),
                full_name: input.full_name,
                email: input.email,
                phone: input.phone,
                address: input.address,
                city: input.city,
                postal_code: input.postal_code,
                country: input.country,
            })
            .map_err(|e| e.to_string())?;
        self.unlocked_mut()?.save().map_err(|e| e.to_string())?;
        self.meta_by_id(id)
    }

    /// Full-field update from the edit form. Empty/null `password`,
    /// `card_number`, `cvv`, and `totp` keep the existing values;
    /// `clear_totp: true` removes the TOTP config. A missing `type`
    /// keeps the item's current type.
    pub fn update_item(&mut self, id: &str, input: ItemInput) -> Result<ItemMeta, String> {
        let id = parse_id(id)?;
        let current_type = self
            .unlocked()?
            .get_item(id)
            .map_err(|e| e.to_string())?
            .item_type;
        let item_type = parse_item_type(input.item_type.as_deref())?.unwrap_or(current_type);
        let totp = parse_totp_field(&input, item_type)?;
        let card_number = normalize_card_number(input.card_number.as_deref())?;
        let cvv = normalize_cvv(input.cvv.as_deref())?;
        let expiry = validate_expiry(&input.expiry)?;
        let password = match input.password {
            Some(p) if !p.is_empty() => Some(p),
            _ => None,
        };
        self.unlocked_mut()?
            .update_item(
                id,
                ItemPatch {
                    item_type: Some(item_type),
                    title: Some(input.title),
                    username: Some(input.username),
                    password,
                    url: Some(input.url),
                    notes: Some(input.notes),
                    category: Some(input.category),
                    tags: Some(input.tags),
                    favorite: Some(input.favorite),
                    totp,
                    clear_totp: input.clear_totp,
                    note_body: Some(input.note_body),
                    cardholder: Some(input.cardholder),
                    card_number,
                    expiry: Some(expiry),
                    cvv,
                    full_name: Some(input.full_name),
                    email: Some(input.email),
                    phone: Some(input.phone),
                    address: Some(input.address),
                    city: Some(input.city),
                    postal_code: Some(input.postal_code),
                    country: Some(input.country),
                },
            )
            .map_err(|e| e.to_string())?;
        self.unlocked_mut()?.save().map_err(|e| e.to_string())?;
        self.meta_by_id(id)
    }

    /// Soft-delete: move the item to trash (see `list_trash`).
    pub fn delete_item(&mut self, id: &str) -> Result<(), String> {
        let id = parse_id(id)?;
        self.unlocked_mut()?
            .delete_item(id)
            .map_err(|e| e.to_string())?;
        self.unlocked_mut()?.save().map_err(|e| e.to_string())
    }

    /// Trashed items, most recently deleted first. Cheap in-memory read;
    /// the frontend calls this on every refresh for the nav badge.
    pub fn list_trash(&self) -> Result<Vec<ItemMeta>, String> {
        let vault = self.unlocked()?;
        let active = vault.items().map_err(|e| e.to_string())?;
        let counts = password_counts(&active);
        let now = now_unix();
        let mut metas: Vec<ItemMeta> = vault
            .trashed_items()
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|item| meta_for(item, &counts, now))
            .collect();
        metas.sort_by(|a, b| {
            b.deleted_at
                .cmp(&a.deleted_at)
                .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(metas)
    }

    pub fn restore_item(&mut self, id: &str) -> Result<(), String> {
        let id = parse_id(id)?;
        self.unlocked_mut()?
            .restore_item(id)
            .map_err(|e| e.to_string())?;
        self.unlocked_mut()?.save().map_err(|e| e.to_string())
    }

    pub fn permanently_delete_item(&mut self, id: &str) -> Result<(), String> {
        let id = parse_id(id)?;
        self.unlocked_mut()?
            .permanently_delete_item(id)
            .map_err(|e| e.to_string())?;
        self.unlocked_mut()?.save().map_err(|e| e.to_string())
    }

    /// Permanently delete everything in trash; returns the count removed.
    pub fn empty_trash(&mut self) -> Result<usize, String> {
        let removed = self
            .unlocked_mut()?
            .empty_trash()
            .map_err(|e| e.to_string())?;
        if removed > 0 {
            self.unlocked_mut()?.save().map_err(|e| e.to_string())?;
        }
        Ok(removed)
    }

    /// Previous passwords, newest first. `index` in each entry is its
    /// position in this returned list; reveal/restore use the same
    /// newest-first mapping. No passwords in the metadata.
    pub fn item_history(&self, id: &str) -> Result<Vec<HistoryEntryMeta>, String> {
        let id = parse_id(id)?;
        let history = self
            .unlocked()?
            .item_history(id)
            .map_err(|e| e.to_string())?;
        Ok(history
            .iter()
            .rev()
            .enumerate()
            .map(|(index, entry)| {
                let strength = core_estimate_strength(&entry.password);
                HistoryEntryMeta {
                    index,
                    // Core seconds -> DTO milliseconds (see field docs).
                    changed_at: entry.changed_at * 1000,
                    strength_score: strength.score,
                    strength_label: normalize_label(strength.label).to_string(),
                }
            })
            .collect())
    }

    /// Map a newest-first DTO index to the core's oldest-first storage
    /// index, validating the range.
    fn history_storage_index(&self, id: Uuid, index: usize) -> Result<usize, String> {
        let len = self
            .unlocked()?
            .item_history(id)
            .map_err(|e| e.to_string())?
            .len();
        if index >= len {
            return Err("history entry not found".to_string());
        }
        Ok(len - 1 - index)
    }

    /// Explicit reveal of one previous password (newest-first index).
    pub fn reveal_history_password(&self, id: &str, index: usize) -> Result<String, String> {
        let id = parse_id(id)?;
        let storage = self.history_storage_index(id, index)?;
        self.unlocked()?
            .history_password(id, storage)
            .map_err(|e| e.to_string())
    }

    /// Make a previous password current again (newest-first index). The
    /// replaced current password is archived into history.
    pub fn restore_history_password(&mut self, id: &str, index: usize) -> Result<ItemMeta, String> {
        let id = parse_id(id)?;
        let storage = self.history_storage_index(id, index)?;
        self.unlocked_mut()?
            .restore_history_password(id, storage)
            .map_err(|e| e.to_string())?;
        self.unlocked_mut()?.save().map_err(|e| e.to_string())?;
        self.meta_by_id(id)
    }

    /// Export an encrypted backup (the only export that exists; there is
    /// no plaintext export). `path` may start with `~/`.
    pub fn export_backup(
        &mut self,
        path: String,
        backup_password: String,
    ) -> Result<BackupReport, String> {
        self.export_backup_inner(path, backup_password, None)
    }

    /// Test hook mirroring `create_with_params`; not exposed via Tauri.
    #[doc(hidden)]
    pub fn export_backup_with_params(
        &mut self,
        path: String,
        backup_password: String,
        kdf: KdfParams,
    ) -> Result<BackupReport, String> {
        self.export_backup_inner(path, backup_password, Some(kdf))
    }

    fn export_backup_inner(
        &mut self,
        path: String,
        backup_password: String,
        kdf: Option<KdfParams>,
    ) -> Result<BackupReport, String> {
        let backup_password = Zeroizing::new(backup_password);
        if path.trim().is_empty() {
            return Err("Choose where to save the backup file.".to_string());
        }
        if backup_password.chars().count() < 8 {
            return Err("Backup password must be at least 8 characters.".to_string());
        }
        let expanded = expand_tilde(&path);
        if same_file(&expanded, &self.vault_path) {
            return Err(
                "That is your vault file itself. Choose a different place for the backup."
                    .to_string(),
            );
        }
        if let Some(parent) = expanded.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                return Err(
                    "That folder does not exist. Check the backup path and try again.".to_string(),
                );
            }
        }
        let vault = self.unlocked()?;
        let item_count = match kdf {
            Some(params) => vault.export_backup_with_params(&expanded, &backup_password, params),
            None => vault.export_backup(&expanded, &backup_password),
        }
        .map_err(|e| e.to_string())?;
        Ok(BackupReport {
            path: path.trim().to_string(),
            item_count,
        })
    }

    /// Restore an encrypted backup, replacing the current vault only when
    /// `replace_existing` is true. On success the vault is unlocked with
    /// `new_master_password` and has no recovery code (generate a fresh
    /// one). On any failure the existing vault is untouched.
    pub fn restore_backup(
        &mut self,
        path: String,
        backup_password: String,
        new_master_password: String,
        replace_existing: bool,
    ) -> Result<VaultStatus, String> {
        self.restore_backup_inner(
            path,
            backup_password,
            new_master_password,
            replace_existing,
            None,
        )
    }

    /// Test hook mirroring `create_with_params`; not exposed via Tauri.
    #[doc(hidden)]
    pub fn restore_backup_with_params(
        &mut self,
        path: String,
        backup_password: String,
        new_master_password: String,
        replace_existing: bool,
        kdf: KdfParams,
    ) -> Result<VaultStatus, String> {
        self.restore_backup_inner(
            path,
            backup_password,
            new_master_password,
            replace_existing,
            Some(kdf),
        )
    }

    fn restore_backup_inner(
        &mut self,
        path: String,
        backup_password: String,
        new_master_password: String,
        replace_existing: bool,
        kdf: Option<KdfParams>,
    ) -> Result<VaultStatus, String> {
        let backup_password = Zeroizing::new(backup_password);
        let new_master_password = Zeroizing::new(new_master_password);
        if path.trim().is_empty() {
            return Err("Enter the backup file path.".to_string());
        }
        if backup_password.is_empty() {
            return Err("Enter the backup password.".to_string());
        }
        if new_master_password.chars().count() < 8 {
            return Err("New master password must be at least 8 characters.".to_string());
        }
        if self.vault_path.exists() && !replace_existing {
            return Err(
                "A vault already exists on this PC. Confirm that restoring replaces it."
                    .to_string(),
            );
        }
        let expanded = expand_tilde(&path);
        if !expanded.exists() {
            return Err(
                "That backup file does not exist. Check the path and try again.".to_string(),
            );
        }
        if let Some(parent) = self.vault_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|_| "The vault folder could not be created.".to_string())?;
            }
        }
        // The core validates the backup fully before writing anything, so
        // a failure here leaves the current vault (file and memory) as-is.
        let vault = match kdf {
            Some(params) => Vault::restore_backup_with_params(
                &expanded,
                &backup_password,
                &self.vault_path,
                &new_master_password,
                replace_existing,
                params,
            ),
            None => Vault::restore_backup(
                &expanded,
                &backup_password,
                &self.vault_path,
                &new_master_password,
                replace_existing,
            ),
        }
        .map_err(|e| e.to_string())?;
        self.vault = Some(vault);
        self.pending_recovery = None;
        Ok(self.status())
    }

    /// Generate a recovery code and hold it pending in memory. It is NOT
    /// active yet: any previously confirmed code keeps working until the
    /// new one is confirmed. Generating again overwrites the pending
    /// code; locking clears it.
    pub fn generate_recovery_code(&mut self) -> Result<RecoveryCodeDto, String> {
        self.unlocked()?;
        let code = core_generate_recovery_code().map_err(|e| e.to_string())?;
        self.pending_recovery = Some(Zeroizing::new(code.clone()));
        Ok(RecoveryCodeDto { code })
    }

    /// Activate the pending recovery code after the user re-types it
    /// (case/dashes/spaces are normalized). A mismatch keeps the pending
    /// code so a typo can be retried; the previously active code is
    /// invalidated only on success.
    pub fn confirm_recovery_code(&mut self, code: String) -> Result<VaultStatus, String> {
        self.unlocked()?;
        let pending = self
            .pending_recovery
            .as_ref()
            .ok_or_else(|| "Generate a recovery code first, then confirm it.".to_string())?;
        let typed = Zeroizing::new(normalize_recovery_code(&code));
        let expected = Zeroizing::new(normalize_recovery_code(pending));
        if typed.as_str() != expected.as_str() {
            return Err(
                "That code does not match the one shown. Check it and try again.".to_string(),
            );
        }
        let pending_code = Zeroizing::new(pending.as_str().to_string());
        self.unlocked_mut()?
            .set_recovery_code(&pending_code)
            .map_err(|e| e.to_string())?;
        self.pending_recovery = None;
        Ok(self.status())
    }

    /// Unlock from the locked state with the recovery code and set a new
    /// master password. A wrong code fails with a plain message and the
    /// vault stays locked.
    pub fn unlock_with_recovery(
        &mut self,
        code: String,
        new_master_password: String,
    ) -> Result<VaultStatus, String> {
        let code = Zeroizing::new(code);
        let new_master_password = Zeroizing::new(new_master_password);
        if new_master_password.chars().count() < 8 {
            return Err("New master password must be at least 8 characters.".to_string());
        }
        if let Some(vault) = &self.vault {
            if !vault.is_locked() {
                return Err("The vault is already unlocked.".to_string());
            }
        }
        if !self.vault_path.exists() {
            return Err("No vault exists on this PC yet.".to_string());
        }
        if self.vault.is_none() {
            self.vault = Some(Vault::open_locked(&self.vault_path).map_err(|e| e.to_string())?);
        }
        let vault = self.vault.as_mut().expect("vault just opened");
        vault
            .unlock_with_recovery(&code, &new_master_password)
            .map_err(|e| match e {
                VaultError::UnlockFailed => {
                    "That recovery code is not correct for this vault.".to_string()
                }
                other => other.to_string(),
            })?;
        self.pending_recovery = None;
        Ok(self.status())
    }

    /// Change the master password (vault must be unlocked). The old
    /// password stops working; an active recovery code keeps working.
    pub fn change_master_password(
        &mut self,
        current_password: String,
        new_password: String,
    ) -> Result<VaultStatus, String> {
        let current_password = Zeroizing::new(current_password);
        let new_password = Zeroizing::new(new_password);
        if new_password.chars().count() < 8 {
            return Err("New master password must be at least 8 characters.".to_string());
        }
        self.unlocked_mut()?
            .change_master_password(&current_password, &new_password)
            .map_err(|e| match e {
                VaultError::UnlockFailed => "That is not your current master password.".to_string(),
                other => other.to_string(),
            })?;
        Ok(self.status())
    }

    /// Import items from a Bitwarden JSON (logins incl. TOTP, secure
    /// notes, cards, identities) / Chrome CSV / generic CSV (logins)
    /// file. Duplicates are skipped: logins by url+username, other
    /// types by type+title, against active items and earlier rows in
    /// the file. Rows missing a title or a type-required field fail
    /// with a reason. Errors never contain secrets.
    pub fn import_items(&mut self, path: String, format: String) -> Result<ImportReport, String> {
        self.unlocked()?;
        if path.trim().is_empty() {
            return Err("Enter the path of the file to import.".to_string());
        }
        let expanded = expand_tilde(&path);
        let content = Zeroizing::new(std::fs::read_to_string(&expanded).map_err(|_| {
            "That import file could not be read. Check the path and try again.".to_string()
        })?);
        let parsed = import::parse_import(&content, &expanded.to_string_lossy(), &format)?;

        // Dedupe against active items (trash does not block re-import)
        // and within the file itself.
        let mut seen: HashSet<(String, String, String)> = self
            .unlocked()?
            .items()
            .map_err(|e| e.to_string())?
            .iter()
            .map(|item| typed_dedupe_key(item.item_type, &item.url, &item.title, &item.username))
            .collect();

        let mut added = 0usize;
        let mut skipped = parsed.skipped;
        let mut failed = parsed.failed;
        let mut errors = parsed.errors;
        for mut candidate in parsed.candidates {
            let key = typed_dedupe_key(
                candidate.item_type,
                &candidate.url,
                &candidate.title,
                &candidate.username,
            );
            if !seen.insert(key) {
                candidate.wipe();
                skipped += 1;
                continue;
            }
            let result = self.unlocked_mut()?.add_item(NewItem {
                item_type: candidate.item_type,
                title: candidate.title,
                username: candidate.username,
                password: candidate.password,
                url: candidate.url,
                notes: candidate.notes,
                category: candidate.category,
                tags: Vec::new(),
                favorite: candidate.favorite,
                totp: candidate.totp,
                note_body: candidate.note_body,
                cardholder: candidate.cardholder,
                card_number: candidate.card_number,
                expiry: candidate.expiry,
                cvv: candidate.cvv,
                full_name: candidate.full_name,
                email: candidate.email,
                phone: candidate.phone,
                address: candidate.address,
                city: candidate.city,
                postal_code: candidate.postal_code,
                country: candidate.country,
            });
            match result {
                Ok(_) => added += 1,
                Err(_) => {
                    failed += 1;
                    errors.push("One item could not be added.".to_string());
                }
            }
        }
        if added > 0 {
            self.unlocked_mut()?.save().map_err(|e| e.to_string())?;
        }
        if skipped > 0 {
            errors.push(format!(
                "{skipped} duplicate or unsupported item(s) were skipped."
            ));
        }
        // Keep the report readable even for a huge broken file.
        if errors.len() > 100 {
            let extra = errors.len() - 100;
            errors.truncate(100);
            errors.push(format!("...and {extra} more problem(s)."));
        }
        Ok(ImportReport {
            added,
            skipped,
            failed,
            errors,
        })
    }

    pub fn list_categories(&self) -> Result<Vec<String>, String> {
        Ok(self
            .unlocked()?
            .categories()
            .map_err(|e| e.to_string())?
            .to_vec())
    }

    pub fn add_category(&mut self, name: &str) -> Result<Vec<String>, String> {
        self.unlocked_mut()?
            .add_category(name)
            .map_err(|e| e.to_string())?;
        self.unlocked_mut()?.save().map_err(|e| e.to_string())?;
        self.list_categories()
    }

    /// Delete a category; its items become uncategorized, never deleted.
    pub fn delete_category(&mut self, name: &str) -> Result<Vec<String>, String> {
        self.unlocked_mut()?
            .delete_category(name)
            .map_err(|e| e.to_string())?;
        self.unlocked_mut()?.save().map_err(|e| e.to_string())?;
        self.list_categories()
    }

    /// Rename a category (merges if the new name already exists).
    pub fn rename_category(&mut self, old: &str, new: &str) -> Result<Vec<String>, String> {
        self.unlocked_mut()?
            .rename_category(old, new)
            .map_err(|e| e.to_string())?;
        self.unlocked_mut()?.save().map_err(|e| e.to_string())?;
        self.list_categories()
    }

    /// Generator passthrough. Works while locked (e.g. on the create screen).
    /// Invalid combinations return the core's validation message.
    pub fn generate_password(&self, config: GeneratorConfigDto) -> Result<String, String> {
        core_generate_password(&GeneratorConfig {
            length: config.length,
            include_uppercase: config.include_uppercase,
            include_lowercase: config.include_lowercase,
            include_numbers: config.include_numbers,
            include_symbols: config.include_symbols,
            min_numbers: config.min_numbers,
            min_special: config.min_special,
            exclude_ambiguous: config.exclude_ambiguous,
        })
        .map_err(|e| e.to_string())
    }

    /// Passphrase generator passthrough. Works while locked.
    pub fn generate_passphrase(
        &self,
        config: PassphraseConfigDto,
    ) -> Result<GeneratedPassphraseDto, String> {
        let generated = core_generate_passphrase(&PassphraseConfig {
            word_count: config.word_count,
            separator: config.separator,
            capitalize: config.capitalize,
            include_number: config.include_number,
        })
        .map_err(|e| e.to_string())?;
        Ok(GeneratedPassphraseDto {
            value: generated.value,
            entropy_bits: generated.entropy_bits,
        })
    }

    /// Username generator passthrough. Works while locked. `mode` must be
    /// `"word"` or `"random"`.
    pub fn generate_username(&self, config: UsernameConfigDto) -> Result<String, String> {
        let mode = match config.mode.as_str() {
            "word" => UsernameMode::Word,
            "random" => UsernameMode::Random,
            _ => return Err("username mode must be \"word\" or \"random\"".to_string()),
        };
        core_generate_username(&UsernameConfig {
            mode,
            capitalize: config.capitalize,
            include_number: config.include_number,
            separator: config.separator,
            length: config.length,
        })
        .map_err(|e| e.to_string())
    }

    /// Strength passthrough. Works while locked.
    pub fn estimate_strength(&self, password: &str) -> StrengthDto {
        let strength = core_estimate_strength(password);
        StrengthDto {
            score: strength.score,
            label: normalize_label(strength.label).to_string(),
        }
    }

    /// Stats over active items only; trash is excluded from every
    /// count. `total`, categories, and age bands cover every type;
    /// weak/reused/old/no-TOTP, strength buckets, and the score
    /// consider logins only (shared with [`VaultService::health_report`]
    /// via `compute_health`).
    pub fn stats(&self) -> Result<Stats, String> {
        let vault = self.unlocked()?;
        let items = vault.items().map_err(|e| e.to_string())?;
        let now = now_unix();
        let health = compute_health(&items, now);

        // display category -> age band counts (all types)
        let mut by_category: BTreeMap<String, [usize; 5]> = BTreeMap::new();
        for item in &items {
            let bands = by_category
                .entry(display_category(&item.category))
                .or_insert([0; 5]);
            bands[age_band(age_days(item.updated_at, now))] += 1;
        }

        let mut category_rows: Vec<(String, [usize; 5])> = by_category.into_iter().collect();
        category_rows.sort_by(|a, b| {
            let count_a: usize = a.1.iter().sum();
            let count_b: usize = b.1.iter().sum();
            count_b.cmp(&count_a).then_with(|| a.0.cmp(&b.0))
        });

        let categories = category_rows
            .iter()
            .map(|(name, bands)| CategoryCount {
                name: name.clone(),
                count: bands.iter().sum(),
            })
            .collect();
        let age_by_category = category_rows
            .iter()
            .map(|(name, bands)| CategoryAge {
                category: name.clone(),
                bands: band_percentages(*bands),
            })
            .collect();

        Ok(Stats {
            total: items.len(),
            total_logins: health.total_logins,
            no_totp_count: health.no_totp.len(),
            weak: health.weak.len(),
            reused_items: health.reused.len(),
            reused_groups: health.reused_groups,
            old: health.old.len(),
            score: health.score(),
            strength: health.buckets,
            categories,
            age_by_category,
        })
    }

    /// Health report: score, deduction breakdown, and the login lists
    /// behind each count, from the same `compute_health` as `stats()`.
    pub fn health_report(&self) -> Result<HealthReport, String> {
        let vault = self.unlocked()?;
        let items = vault.items().map_err(|e| e.to_string())?;
        let now = now_unix();
        let counts = password_counts(&items);
        let health = compute_health(&items, now);
        let metas = |list: &[&Item]| {
            let mut metas: Vec<ItemMeta> = list
                .iter()
                .map(|item| meta_for(item, &counts, now))
                .collect();
            sort_metas(&mut metas);
            metas
        };
        Ok(HealthReport {
            score: health.score(),
            weak_count: health.weak.len(),
            reused_count: health.reused.len(),
            old_count: health.old.len(),
            no_totp_count: health.no_totp.len(),
            total_logins: health.total_logins,
            deductions: health.deductions(),
            weak: metas(&health.weak),
            reused: metas(&health.reused),
            old: metas(&health.old),
            no_totp: metas(&health.no_totp),
        })
    }
}

// ---------------------------------------------------------------------------
// Unit tests for the pure helpers (integration tests live in tests/)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn age_band_boundaries() {
        assert_eq!(age_band(0), 0);
        assert_eq!(age_band(89), 0);
        assert_eq!(age_band(90), 1);
        assert_eq!(age_band(179), 1);
        assert_eq!(age_band(180), 2);
        assert_eq!(age_band(364), 2);
        assert_eq!(age_band(365), 3);
        assert_eq!(age_band(729), 3);
        assert_eq!(age_band(730), 4);
        assert_eq!(age_band(5000), 4);
    }

    #[test]
    fn band_percentages_sum_to_100() {
        assert_eq!(band_percentages([0, 0, 0, 0, 0]), [0, 0, 0, 0, 0]);
        assert_eq!(band_percentages([5, 0, 0, 0, 0]), [100, 0, 0, 0, 0]);
        // Largest remainder: the extra point goes to the earliest tied band.
        assert_eq!(band_percentages([1, 1, 1, 0, 0]), [34, 33, 33, 0, 0]);
        assert_eq!(band_percentages([2, 1, 0, 0, 0]), [67, 33, 0, 0, 0]);
        assert_eq!(band_percentages([1, 2, 3, 4, 5]), [7, 13, 20, 27, 33]);
        for counts in [[3, 3, 3, 3, 3], [7, 1, 1, 1, 0], [10, 20, 30, 25, 15]] {
            assert_eq!(band_percentages(counts).iter().sum::<u32>(), 100);
        }
    }

    #[test]
    fn health_score_formula() {
        assert_eq!(health_score(0, 0, 0, 0), 100); // empty vault
        assert_eq!(health_score(10, 0, 0, 0), 100);
        assert_eq!(health_score(10, 10, 10, 10), 0); // everything bad
        assert_eq!(health_score(10, 5, 0, 0), 80); // half weak: -20
        assert_eq!(health_score(5, 1, 2, 0), 78); // -8 weak, -14 reused
        assert_eq!(health_score(4, 0, 0, 4), 75); // all old: -25
    }

    #[test]
    fn age_days_clamps_future() {
        let now = 1_800_000_000;
        assert_eq!(age_days(now, now), 0);
        assert_eq!(age_days(now - 86_400 * 400, now), 400);
        assert_eq!(age_days(now + 86_400, now), 0);
    }

    #[test]
    fn expand_tilde_paths() {
        let home = std::env::var("HOME").unwrap_or_default();
        if !home.is_empty() {
            assert_eq!(
                expand_tilde("~/backups/vault.samrev"),
                PathBuf::from(&home).join("backups/vault.samrev")
            );
            assert_eq!(expand_tilde("~"), PathBuf::from(&home));
        }
        assert_eq!(
            expand_tilde("/abs/path.samrev"),
            PathBuf::from("/abs/path.samrev")
        );
        assert_eq!(
            expand_tilde("relative/path.samrev"),
            PathBuf::from("relative/path.samrev")
        );
        assert_eq!(expand_tilde("~other/x"), PathBuf::from("~other/x"));
    }

    #[test]
    fn health_deductions_components() {
        let d = health_deductions(0, 0, 0, 0);
        assert_eq!((d.weak, d.reused, d.old), (0.0, 0.0, 0.0));
        let d = health_deductions(4, 1, 2, 0);
        assert_eq!((d.weak, d.reused, d.old), (10.0, 17.5, 0.0));
        // Score is 100 minus the same components (rounded).
        assert_eq!(health_score(4, 1, 2, 0), 73);
        let d = health_deductions(3, 1, 1, 1);
        assert_eq!((d.weak, d.reused, d.old), (13.33, 11.67, 8.33));
    }

    #[test]
    fn card_input_validation() {
        assert_eq!(
            normalize_card_number(Some("4242 4242-4242 4242")).unwrap(),
            Some("4242424242424242".to_string())
        );
        assert_eq!(normalize_card_number(None).unwrap(), None);
        assert_eq!(normalize_card_number(Some("  ")).unwrap(), None);
        assert!(normalize_card_number(Some("4242")).is_err());
        assert!(normalize_card_number(Some("424242424242424a")).is_err());
        assert_eq!(normalize_cvv(Some("737")).unwrap(), Some("737".to_string()));
        assert_eq!(normalize_cvv(Some("")).unwrap(), None);
        assert!(normalize_cvv(Some("73")).is_err());
        assert!(normalize_cvv(Some("73737")).is_err());
        assert_eq!(validate_expiry("12/2028").unwrap(), "12/2028");
        assert_eq!(validate_expiry("01/29").unwrap(), "01/29");
        assert_eq!(validate_expiry("").unwrap(), "");
        assert!(validate_expiry("13/2028").is_err());
        assert!(validate_expiry("2028-12").is_err());
        assert_eq!(parse_item_type(None).unwrap(), None);
        assert_eq!(parse_item_type(Some("")).unwrap(), None);
        assert_eq!(parse_item_type(Some("card")).unwrap(), Some(ItemType::Card));
        assert!(parse_item_type(Some("ssh")).is_err());
    }

    #[test]
    fn empty_password_label_is_weak() {
        assert_eq!(normalize_label("empty"), "weak");
        assert_eq!(normalize_label("good"), "good");
    }
}
