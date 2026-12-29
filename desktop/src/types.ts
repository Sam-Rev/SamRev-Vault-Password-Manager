// Shapes shared with the Rust core over the Tauri bridge.
// Field names match the serde JSON exactly (snake_case where the core uses it).

export interface VaultStatus {
  exists: boolean;
  locked: boolean;
  recovery_enabled: boolean;
}

export type ItemType = "login" | "note" | "card" | "identity";

export interface ItemMeta {
  id: string;
  type: ItemType;
  title: string;
  username: string;
  url: string;
  category: string;
  tags: string[];
  favorite: boolean;
  created_at: number;
  updated_at: number;
  strength_score: number; // 0..100
  strength_label: string; // weak | fair | good | excellent
  age_days: number;
  reused: boolean;
  deleted_at: number | null; // epoch ms when moved to trash, null = active
  // Phase 5 list fields. has_totp only ever says a secret exists — the
  // secret itself never crosses the bridge; codes come from totp_code.
  has_totp: boolean;
  card_brand: string; // e.g. "Visa"; "" for non-cards / unknown brand
  card_last4: string; // last 4 digits only; "" for non-cards
}

export interface ItemDetails extends ItemMeta {
  notes: string;
  // Deliberately no password / TOTP secret / full card number / CVV:
  // those only cross the bridge on explicit reveal (reveal_password,
  // totp_code, reveal_card).
  note_body: string;
  cardholder: string;
  expiry: string; // MM/YY as entered; "" when unset
  full_name: string;
  email: string;
  phone: string;
  address: string;
  city: string;
  postal_code: string;
  country: string;
}

export interface ItemInput {
  type: ItemType;
  title: string;
  category: string;
  tags: string[];
  favorite: boolean;
  notes: string;
  // login
  username: string;
  password: string | null; // null/empty on update = keep existing
  url: string;
  totp: string | null; // base32 secret or otpauth:// URI; null/empty on update = keep
  clear_totp: boolean; // true = remove the stored TOTP secret
  // note
  note_body: string;
  // card (empty card_number/cvv on update = keep existing)
  cardholder: string;
  card_number: string;
  expiry: string;
  cvv: string;
  // identity
  full_name: string;
  email: string;
  phone: string;
  address: string;
  city: string;
  postal_code: string;
  country: string;
}

/** A blank input of the given type (add form / type switch defaults). */
export function emptyItemInput(type: ItemType = "login"): ItemInput {
  return {
    type,
    title: "",
    category: "",
    tags: [],
    favorite: false,
    notes: "",
    username: "",
    password: null,
    url: "",
    totp: null,
    clear_totp: false,
    note_body: "",
    cardholder: "",
    card_number: "",
    expiry: "",
    cvv: "",
    full_name: "",
    email: "",
    phone: "",
    address: "",
    city: "",
    postal_code: "",
    country: "",
  };
}

/** Live one-time code from totp_code. The secret never leaves the core. */
export interface TotpCode {
  code: string;
  period: number; // seconds per code, normally 30
  seconds_remaining: number;
  digits: number;
}

/** Explicit card reveal. Masked brand + last4 are the default everywhere. */
export interface CardReveal {
  card_number: string;
  cvv: string;
}

export interface HealthReport {
  score: number; // 0..100
  weak_count: number;
  reused_count: number;
  old_count: number;
  no_totp_count: number;
  total_logins: number;
  deductions: { weak: number; reused: number; old: number }; // points lost
  weak: ItemMeta[];
  reused: ItemMeta[];
  old: ItemMeta[];
  no_totp: ItemMeta[];
}

export interface GeneratorConfig {
  length: number; // 12..128
  include_uppercase: boolean;
  include_lowercase: boolean;
  include_numbers: boolean;
  include_symbols: boolean; // symbol set is exactly !@#$%^&*
  min_numbers: number;
  min_special: number;
  exclude_ambiguous: boolean;
}

export const DEFAULT_GENERATOR_CONFIG: GeneratorConfig = {
  length: 20,
  include_uppercase: true,
  include_lowercase: true,
  include_numbers: true,
  include_symbols: true,
  min_numbers: 1,
  min_special: 1,
  exclude_ambiguous: false,
};

export type PassphraseSeparator = "-" | "_" | "." | " ";

export interface PassphraseConfig {
  word_count: number; // 3..12
  separator: PassphraseSeparator;
  capitalize: boolean;
  include_number: boolean; // one digit appended to the last word
}

export const DEFAULT_PASSPHRASE_CONFIG: PassphraseConfig = {
  word_count: 6,
  separator: "-",
  capitalize: true,
  include_number: true,
};

export interface GeneratedPassphrase {
  value: string;
  entropy_bits: number;
}

export type UsernameMode = "word" | "random";
export type UsernameSeparator = "-" | "_" | "." | "";

export interface UsernameConfig {
  mode: UsernameMode;
  capitalize: boolean;
  include_number: boolean; // 2-digit number appended after the noun (word mode)
  separator: UsernameSeparator;
  length: number; // 8..32, random mode
}

export const DEFAULT_USERNAME_CONFIG: UsernameConfig = {
  mode: "word",
  capitalize: true,
  include_number: true,
  separator: "-",
  length: 16,
};

export interface StrengthEstimate {
  score: number; // 0..100
  label: string;
}

export interface Stats {
  total: number; // all items, every type
  weak: number; // logins only
  reused_items: number;
  reused_groups: number;
  old: number; // logins older than 1 year
  no_totp_count: number; // logins without a TOTP secret
  total_logins: number;
  score: number; // 0..100, same formula as the health report
  strength: { excellent: number; good: number; fair: number; weak: number };
  categories: { name: string; count: number }[];
  // bands: [<90d, 90-180d, 180-365d, 365-730d, 730d+] as % per category
  age_by_category: { category: string; bands: [number, number, number, number, number] }[];
}

// --- Phase 3: safety net ---------------------------------------------------

/** One previous password of an item. Never carries the password itself. */
export interface HistoryEntry {
  index: number;
  changed_at: number; // epoch ms
  strength_score: number; // 0..100
  strength_label: string;
}

export interface BackupExportResult {
  path: string;
  item_count: number;
}

export interface RecoveryCodeResult {
  code: string;
}

// --- Authenticator tab: standalone TOTP accounts ---------------------------
// DTOs never carry the secret; codes come from authenticator_code and are
// computed in Rust. custom_logo_data_url is a PNG re-encoded in Rust from
// a raster upload and stored in the encrypted vault; when null the UI
// matches a bundled local logo by issuer (never a network fetch).

export interface AuthenticatorMeta {
  id: string;
  issuer: string;
  account: string;
  algorithm: string; // SHA1 | SHA256 | SHA512
  digits: number; // 6 | 8
  period: number; // seconds per code, normally 30
  custom_logo_data_url: string | null;
  created_at: number; // unix seconds
  updated_at: number; // unix seconds
  deleted_at: number | null; // epoch ms when trashed, null = active
}

export interface AuthenticatorInput {
  issuer: string;
  account: string;
  secret: string | null; // base32 or otpauth:// URI; null/empty on update = keep
  algorithm: string | null;
  digits: number | null;
  period: number | null;
  custom_logo_base64: string | null; // raster upload; Rust re-encodes to PNG
  clear_custom_logo: boolean;
}

/** QR decode preview: metadata only, the secret stays in Rust pending confirm. */
export interface AuthenticatorQrPreview {
  issuer: string;
  account: string;
  algorithm: string;
  digits: number;
  period: number;
}

export type ImportFormat = "auto" | "bitwarden" | "chrome" | "generic";

export interface ImportReport {
  added: number;
  skipped: number;
  failed: number;
  errors: string[];
}
