// Shared types for the SamRev extension frontend.
//
// Native protocol (fixed — the Rust native host implements the same contract):
//   Request  { id, type, ...params }
//   Response { id, ok: true, result } | { id, ok: false, error: { code, message } }
// Transport: chrome.runtime.connectNative("com.samrev.passwordmanagement").

export const NATIVE_HOST = "com.samrev.passwordmanagement";

export type NativeErrorCode =
  | "locked"
  | "host_mismatch"
  | "invalid_url"
  | "not_found"
  | "already_exists"
  | "invalid_request"
  | "internal"
  | "desktop_not_running";

export interface NativeError {
  code: NativeErrorCode;
  message: string;
}

export interface VaultStatus {
  running: boolean;
  exists: boolean;
  locked: boolean;
  recovery_enabled: boolean;
}

/** Metadata only — never carries a password. */
export interface ItemMeta {
  id: string;
  title: string;
  username: string;
  url: string;
  category: string;
  favorite: boolean;
  /** A TOTP secret is stored for this login. The secret itself never
   *  leaves the desktop; codes come from the totp_code request. */
  has_totp: boolean;
}

/** Live one-time code from the desktop (host re-validated there). */
export interface TotpCode {
  code: string;
  period: number; // seconds per code, normally 30
  seconds_remaining: number;
}

export interface SearchItem extends ItemMeta {
  matches_current_site: boolean;
}

export type CheckLoginState = "new" | "existing_same" | "existing_changed";

export interface CheckLoginResult {
  state: CheckLoginState;
  item_id: string | null;
  title: string | null;
}

export interface GeneratorOptions {
  length: number; // 12..128
  include_uppercase: boolean;
  include_lowercase: boolean;
  include_numbers: boolean;
  include_symbols: boolean; // symbol set is exactly !@#$%^&*
  min_numbers: number;
  min_special: number;
  exclude_ambiguous: boolean;
}

export type PassphraseSeparator = "-" | "_" | "." | " ";

export interface PassphraseOptions {
  word_count: number; // 3..12
  separator: PassphraseSeparator;
  capitalize: boolean;
  include_number: boolean; // one digit appended to the last word
}

export interface GeneratedPassphrase {
  value: string;
  entropy_bits: number;
}

export type UsernameMode = "word" | "random";
export type UsernameSeparator = "-" | "_" | "." | "";

export interface UsernameOptions {
  mode: UsernameMode;
  capitalize: boolean;
  include_number: boolean; // 2-digit number appended after the noun (word mode)
  separator: UsernameSeparator;
  length: number; // 8..32, random mode
}

/** Messages between popup / content script and the background service worker. */
export type BgRequest =
  | { kind: "popup_init"; url: string }
  | { kind: "search"; query: string; url: string }
  | { kind: "fill"; itemId: string; url: string; tabId: number }
  | { kind: "totp_code"; itemId: string; url: string }
  | { kind: "fill_code"; itemId: string; url: string; tabId: number }
  | { kind: "generate"; options: GeneratorOptions }
  | { kind: "generate_passphrase"; options: PassphraseOptions }
  | { kind: "generate_username"; options: UsernameOptions }
  | {
      kind: "login_submitted";
      url: string;
      title: string;
      username: string;
      password: string;
    }
  | { kind: "pending_prompt"; url: string }
  | { kind: "prompt_action"; action: "save" | "update" | "dismiss"; url: string };

export interface PromptInfo {
  action: "save" | "update";
  host: string;
  username: string;
  title: string;
}

export type PopupState =
  | { state: "not_running" }
  | { state: "no_vault" }
  | { state: "locked" }
  | { state: "ready"; host: string; items: ItemMeta[] }
  | { state: "unsupported_page" }
  | { state: "error"; message: string };
