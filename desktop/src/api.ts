import { invoke } from "@tauri-apps/api/core";
import wordlistRaw from "../../vault-core/src/eff_large_wordlist.txt?raw";
import type {
  AuthenticatorInput,
  AuthenticatorMeta,
  AuthenticatorQrPreview,
  BackupExportResult,
  CardReveal,
  GeneratedPassphrase,
  HealthReport,
  GeneratorConfig,
  HistoryEntry,
  ImportFormat,
  ImportReport,
  ItemDetails,
  ItemInput,
  ItemMeta,
  PassphraseConfig,
  RecoveryCodeResult,
  Stats,
  TotpCode,
  StrengthEstimate,
  UsernameConfig,
  VaultStatus,
} from "./types";
import { clamp } from "./util";

export interface VaultApi {
  readonly sample: boolean;
  vaultStatus(): Promise<VaultStatus>;
  createVault(masterPassword: string): Promise<VaultStatus>;
  unlockVault(masterPassword: string): Promise<VaultStatus>;
  lockVault(): Promise<VaultStatus>;
  listItems(query: string, category: string | null): Promise<ItemMeta[]>;
  getItemDetails(id: string): Promise<ItemDetails>;
  revealPassword(id: string): Promise<string>;
  totpCode(id: string): Promise<TotpCode>;
  revealCard(id: string): Promise<CardReveal>;
  healthReport(): Promise<HealthReport>;
  addItem(input: ItemInput): Promise<ItemMeta>;
  updateItem(id: string, input: ItemInput): Promise<ItemMeta>;
  deleteItem(id: string): Promise<void>;
  listCategories(): Promise<string[]>;
  addCategory(name: string): Promise<string[]>;
  deleteCategory(name: string): Promise<string[]>;
  renameCategory(oldName: string, newName: string): Promise<string[]>;
  generatePassword(config: GeneratorConfig): Promise<string>;
  generatePassphrase(config: PassphraseConfig): Promise<GeneratedPassphrase>;
  generateUsername(config: UsernameConfig): Promise<string>;
  estimateStrength(password: string): Promise<StrengthEstimate>;
  vaultStats(): Promise<Stats>;
  // Phase 3 safety net. deleteItem now soft-deletes to trash.
  listTrash(): Promise<ItemMeta[]>;
  restoreItem(id: string): Promise<void>;
  permanentlyDeleteItem(id: string): Promise<void>;
  emptyTrash(): Promise<number>;
  itemHistory(id: string): Promise<HistoryEntry[]>;
  revealHistoryPassword(id: string, index: number): Promise<string>;
  restoreHistoryPassword(id: string, index: number): Promise<ItemMeta>;
  exportBackup(path: string, backupPassword: string): Promise<BackupExportResult>;
  restoreBackup(
    path: string,
    backupPassword: string,
    newMasterPassword: string,
    replaceExisting: boolean,
  ): Promise<VaultStatus>;
  generateRecoveryCode(): Promise<RecoveryCodeResult>;
  confirmRecoveryCode(code: string): Promise<VaultStatus>;
  unlockWithRecovery(code: string, newMasterPassword: string): Promise<VaultStatus>;
  changeMasterPassword(currentPassword: string, newPassword: string): Promise<VaultStatus>;
  importItems(path: string, format: ImportFormat): Promise<ImportReport>;
  // Authenticator tab: standalone TOTP accounts. DTOs never carry the
  // secret; QR images are decoded in Rust and only preview metadata
  // returns, with the parsed config held pending until confirm.
  listAuthenticators(query: string): Promise<AuthenticatorMeta[]>;
  listTrashedAuthenticators(): Promise<AuthenticatorMeta[]>;
  addAuthenticator(input: AuthenticatorInput): Promise<AuthenticatorMeta>;
  updateAuthenticator(id: string, input: AuthenticatorInput): Promise<AuthenticatorMeta>;
  deleteAuthenticator(id: string): Promise<void>;
  restoreAuthenticator(id: string): Promise<void>;
  permanentlyDeleteAuthenticator(id: string): Promise<void>;
  authenticatorCode(id: string): Promise<TotpCode>;
  decodeAuthenticatorQr(imageBase64: string): Promise<AuthenticatorQrPreview>;
  confirmAuthenticatorQr(
    issuer: string,
    account: string,
    customLogoBase64: string | null,
  ): Promise<AuthenticatorMeta>;
  cancelAuthenticatorQr(): Promise<void>;
  exportAuthenticatorBackup(path: string, backupPassword: string): Promise<BackupExportResult>;
  importAuthenticatorBackup(path: string, backupPassword: string): Promise<ImportReport>;
}

/** True when running inside the Tauri shell (real vault), false in a plain browser (sample data). */
export function isTauri(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

// Phase 6: native file picker (Tauri dialog plugin). Returns the chosen
// absolute path, or null when cancelled / not running in the desktop shell
// (sample mode keeps the typed-path fallback). The path is only ever handed
// to the Rust backup/restore/import commands; the frontend reads no files.
export async function pickSaveFile(
  defaultPath: string,
  filters: { name: string; extensions: string[] }[],
): Promise<string | null> {
  if (!isTauri()) return null;
  const { save } = await import("@tauri-apps/plugin-dialog");
  const chosen = await save({ defaultPath, filters });
  return typeof chosen === "string" && chosen ? chosen : null;
}

export async function pickOpenFile(
  filters: { name: string; extensions: string[] }[],
): Promise<string | null> {
  if (!isTauri()) return null;
  const { open } = await import("@tauri-apps/plugin-dialog");
  const chosen = await open({ multiple: false, directory: false, filters });
  return typeof chosen === "string" && chosen ? chosen : null;
}

class RealApi implements VaultApi {
  readonly sample = false;
  vaultStatus() {
    return invoke<VaultStatus>("vault_status");
  }
  createVault(masterPassword: string) {
    return invoke<VaultStatus>("create_vault", { masterPassword });
  }
  unlockVault(masterPassword: string) {
    return invoke<VaultStatus>("unlock_vault", { masterPassword });
  }
  lockVault() {
    return invoke<VaultStatus>("lock_vault");
  }
  listItems(query: string, category: string | null) {
    return invoke<ItemMeta[]>("list_items", { query, category });
  }
  getItemDetails(id: string) {
    return invoke<ItemDetails>("get_item_details", { id });
  }
  revealPassword(id: string) {
    return invoke<string>("reveal_password", { id });
  }
  totpCode(id: string) {
    return invoke<TotpCode>("totp_code", { itemId: id });
  }
  revealCard(id: string) {
    return invoke<CardReveal>("reveal_card", { itemId: id });
  }
  healthReport() {
    return invoke<HealthReport>("health_report");
  }
  addItem(input: ItemInput) {
    return invoke<ItemMeta>("add_item", { input });
  }
  updateItem(id: string, input: ItemInput) {
    return invoke<ItemMeta>("update_item", { id, input });
  }
  deleteItem(id: string) {
    return invoke<void>("delete_item", { id });
  }
  listCategories() {
    return invoke<string[]>("list_categories");
  }
  addCategory(name: string) {
    return invoke<string[]>("add_category", { name });
  }
  deleteCategory(name: string) {
    return invoke<string[]>("delete_category", { name });
  }
  renameCategory(oldName: string, newName: string) {
    return invoke<string[]>("rename_category", { old: oldName, new: newName });
  }
  generatePassword(config: GeneratorConfig) {
    return invoke<string>("generate_password", { config });
  }
  generatePassphrase(config: PassphraseConfig) {
    return invoke<GeneratedPassphrase>("generate_passphrase", { config });
  }
  generateUsername(config: UsernameConfig) {
    return invoke<string>("generate_username", { config });
  }
  estimateStrength(password: string) {
    return invoke<StrengthEstimate>("estimate_strength", { password });
  }
  vaultStats() {
    return invoke<Stats>("vault_stats");
  }
  listTrash() {
    return invoke<ItemMeta[]>("list_trash");
  }
  restoreItem(id: string) {
    return invoke<void>("restore_item", { id });
  }
  permanentlyDeleteItem(id: string) {
    return invoke<void>("permanently_delete_item", { id });
  }
  emptyTrash() {
    return invoke<number>("empty_trash");
  }
  itemHistory(id: string) {
    return invoke<HistoryEntry[]>("item_history", { id });
  }
  revealHistoryPassword(id: string, index: number) {
    return invoke<string>("reveal_history_password", { id, index });
  }
  restoreHistoryPassword(id: string, index: number) {
    return invoke<ItemMeta>("restore_history_password", { id, index });
  }
  exportBackup(path: string, backupPassword: string) {
    return invoke<BackupExportResult>("export_backup", { path, backupPassword });
  }
  restoreBackup(path: string, backupPassword: string, newMasterPassword: string, replaceExisting: boolean) {
    return invoke<VaultStatus>("restore_backup", { path, backupPassword, newMasterPassword, replaceExisting });
  }
  generateRecoveryCode() {
    return invoke<RecoveryCodeResult>("generate_recovery_code");
  }
  confirmRecoveryCode(code: string) {
    return invoke<VaultStatus>("confirm_recovery_code", { code });
  }
  unlockWithRecovery(code: string, newMasterPassword: string) {
    return invoke<VaultStatus>("unlock_with_recovery", { code, newMasterPassword });
  }
  changeMasterPassword(currentPassword: string, newPassword: string) {
    return invoke<VaultStatus>("change_master_password", { currentPassword, newPassword });
  }
  importItems(path: string, format: ImportFormat) {
    return invoke<ImportReport>("import_items", { path, format });
  }
  listAuthenticators(query: string) {
    return invoke<AuthenticatorMeta[]>("list_authenticators", { query });
  }
  listTrashedAuthenticators() {
    return invoke<AuthenticatorMeta[]>("list_trashed_authenticators");
  }
  addAuthenticator(input: AuthenticatorInput) {
    return invoke<AuthenticatorMeta>("add_authenticator", { input });
  }
  updateAuthenticator(id: string, input: AuthenticatorInput) {
    return invoke<AuthenticatorMeta>("update_authenticator", { id, input });
  }
  deleteAuthenticator(id: string) {
    return invoke<void>("delete_authenticator", { id });
  }
  restoreAuthenticator(id: string) {
    return invoke<void>("restore_authenticator", { id });
  }
  permanentlyDeleteAuthenticator(id: string) {
    return invoke<void>("permanently_delete_authenticator", { id });
  }
  authenticatorCode(id: string) {
    return invoke<TotpCode>("authenticator_code", { id });
  }
  decodeAuthenticatorQr(imageBase64: string) {
    return invoke<AuthenticatorQrPreview>("decode_authenticator_qr", { imageBase64 });
  }
  confirmAuthenticatorQr(issuer: string, account: string, customLogoBase64: string | null) {
    return invoke<AuthenticatorMeta>("confirm_authenticator_qr", {
      issuer,
      account,
      customLogoBase64,
    });
  }
  cancelAuthenticatorQr() {
    return invoke<void>("cancel_authenticator_qr");
  }
  exportAuthenticatorBackup(path: string, backupPassword: string) {
    return invoke<BackupExportResult>("export_authenticator_backup", { path, backupPassword });
  }
  importAuthenticatorBackup(path: string, backupPassword: string) {
    return invoke<ImportReport>("import_authenticator_backup", { path, backupPassword });
  }
}

// ---------------------------------------------------------------------------
// Local strength estimate + generator.
// Mirrors the Rust core (vault-core/src/generator.rs) so sample mode and the
// pre-unlock strength hint behave the same as the real commands.
// ---------------------------------------------------------------------------

export function localEstimateStrength(password: string): StrengthEstimate {
  if (!password) return { score: 0, label: "empty" };
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(password)) pool += 32;
  if (pool === 0) pool = 26;
  let bits = [...password].length * Math.log2(pool);
  const lower = password.toLowerCase();
  for (const common of ["password", "123456", "qwerty", "letmein", "admin", "samrev"]) {
    if (lower.includes(common)) bits -= 30;
  }
  const chars = [...password];
  let repeats = 0;
  for (let i = 1; i < chars.length; i++) if (chars[i] === chars[i - 1]) repeats++;
  bits -= repeats * 2;
  const score = Math.floor(clamp((bits / 110) * 100, 0, 100));
  const label = score <= 24 ? "weak" : score <= 49 ? "fair" : score <= 74 ? "good" : "excellent";
  return { score, label };
}

function randomBelow(n: number): number {
  // Rejection sampling over crypto.getRandomValues: no modulo bias.
  const limit = Math.floor(256 / n) * n;
  const buf = new Uint8Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % n;
  }
}

/** Symbol set for generated passwords — exactly these 8, matching the core. */
export const GENERATOR_SYMBOLS = "!@#$%^&*";

/**
 * Validation mirroring the Rust core generator rules. Returns the error
 * message to show inline, or null when the config can generate.
 */
export function validateGeneratorConfig(config: GeneratorConfig): string | null {
  if (!Number.isInteger(config.length) || config.length < 12 || config.length > 128) {
    return "password length must be between 12 and 128";
  }
  if (
    !config.include_uppercase &&
    !config.include_lowercase &&
    !config.include_numbers &&
    !config.include_symbols
  ) {
    return "at least one character class must be enabled";
  }
  if (!Number.isInteger(config.min_numbers) || config.min_numbers < 0) {
    return "Minimum numbers must be 0 or more.";
  }
  if (!Number.isInteger(config.min_special) || config.min_special < 0) {
    return "Minimum special must be 0 or more.";
  }
  if (config.min_numbers > 0 && !config.include_numbers) {
    return "min_numbers requires numbers to be enabled";
  }
  if (config.min_special > 0 && !config.include_symbols) {
    return "min_special requires symbols to be enabled";
  }
  // Every enabled class is guaranteed at least one slot; the minimums must
  // fit alongside those guaranteed slots.
  const required =
    (config.include_uppercase ? 1 : 0) +
    (config.include_lowercase ? 1 : 0) +
    (config.include_numbers ? Math.max(1, config.min_numbers) : 0) +
    (config.include_symbols ? Math.max(1, config.min_special) : 0);
  if (required > config.length) {
    return `minimums require ${required} characters, which exceeds the password length of ${config.length}`;
  }
  return null;
}

export function validatePassphraseConfig(config: PassphraseConfig): string | null {
  if (!Number.isInteger(config.word_count) || config.word_count < 3 || config.word_count > 12) {
    return "passphrase word count must be between 3 and 12";
  }
  if (!["-", "_", ".", " "].includes(config.separator)) {
    return 'passphrase separator must be one of "-", "_", ".", or a space';
  }
  return null;
}

export function validateUsernameConfig(config: UsernameConfig): string | null {
  if (config.mode !== "word" && config.mode !== "random") {
    return "Username mode must be word or random.";
  }
  if (config.mode === "word" && !["-", "_", ".", ""].includes(config.separator)) {
    return 'username separator must be one of "-", "_", ".", or empty';
  }
  if (config.mode === "random" && (!Number.isInteger(config.length) || config.length < 8 || config.length > 32)) {
    return "username length must be between 8 and 32";
  }
  return null;
}

export function localGeneratePassword(config: GeneratorConfig): string {
  const error = validateGeneratorConfig(config);
  if (error) throw new Error(error);
  const lower = config.exclude_ambiguous ? "abcdefghijkmnpqrstuvwxyz" : "abcdefghijklmnopqrstuvwxyz";
  const upper = config.exclude_ambiguous ? "ABCDEFGHJKLMNPQRSTUVWXYZ" : "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const digits = config.exclude_ambiguous ? "23456789" : "0123456789";
  const symbols = GENERATOR_SYMBOLS;
  const classes: { set: string; guaranteed: number }[] = [];
  if (config.include_uppercase) classes.push({ set: upper, guaranteed: 1 });
  if (config.include_lowercase) classes.push({ set: lower, guaranteed: 1 });
  if (config.include_numbers) classes.push({ set: digits, guaranteed: Math.max(1, config.min_numbers) });
  if (config.include_symbols) classes.push({ set: symbols, guaranteed: Math.max(1, config.min_special) });
  const pool = classes.map((c) => c.set).join("");
  const out: string[] = [];
  for (const c of classes) {
    for (let i = 0; i < c.guaranteed; i++) out.push(c.set[randomBelow(c.set.length)]);
  }
  while (out.length < config.length) out.push(pool[randomBelow(pool.length)]);
  for (let i = out.length - 1; i > 0; i--) {
    const j = randomBelow(i + 1);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out.join("");
}

/** Uniform index in 0..n for large n (wordlist), rejection sampling. */
function randomBelowLarge(n: number): number {
  const limit = Math.floor(0x1_0000_0000 / n) * n;
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % n;
  }
}

// Same EFF large wordlist the Rust core embeds (7,776 words). The file has a
// # comment header; lines are one word each (a leading dice number, if ever
// present, is dropped by taking the last token).
const EFF_WORDS: string[] = wordlistRaw
  .split(/\r?\n/)
  .map((line) => line.trim())
  .filter((line) => line && !line.startsWith("#"))
  .map((line) => line.split(/\s+/).pop() as string)
  .filter(Boolean);

export function localGeneratePassphrase(config: PassphraseConfig): GeneratedPassphrase {
  const error = validatePassphraseConfig(config);
  if (error) throw new Error(error);
  if (EFF_WORDS.length === 0) throw new Error("Wordlist unavailable.");
  const words: string[] = [];
  for (let i = 0; i < config.word_count; i++) {
    const word = EFF_WORDS[randomBelowLarge(EFF_WORDS.length)];
    words.push(config.capitalize ? word.charAt(0).toUpperCase() + word.slice(1) : word);
  }
  if (config.include_number) words[words.length - 1] += String(randomBelow(10));
  const entropy_bits =
    config.word_count * Math.log2(7776) + (config.include_number ? Math.log2(10) : 0);
  return { value: words.join(config.separator), entropy_bits };
}

const USERNAME_ADJECTIVES = [
  "amber", "brave", "bright", "calm", "cedar", "clever", "cosmic", "crisp",
  "daring", "eager", "gentle", "golden", "happy", "harbor", "hidden", "jolly",
  "keen", "lucky", "lunar", "mellow", "mighty", "noble", "orange", "patient",
  "quiet", "rapid", "royal", "rustic", "silent", "silver", "solar", "steady",
  "sunny", "swift", "velvet", "vivid", "warm", "wild", "wise", "zealous",
];
const USERNAME_NOUNS = [
  "atlas", "badger", "beacon", "breeze", "canyon", "comet", "compass", "desert",
  "eagle", "ember", "falcon", "forest", "glacier", "harbor", "island", "jaguar",
  "lagoon", "lantern", "meadow", "meteor", "mountain", "oasis", "ocean", "orbit",
  "otter", "panda", "peak", "phoenix", "quartz", "raven", "river", "sahara",
  "summit", "tiger", "valley", "voyager", "willow", "wolf", "zephyr", "zenith",
];

export function localGenerateUsername(config: UsernameConfig): string {
  const error = validateUsernameConfig(config);
  if (error) throw new Error(error);
  if (config.mode === "random") {
    const letters = "abcdefghijklmnopqrstuvwxyz";
    const pool = letters + "0123456789";
    let out = letters[randomBelow(letters.length)];
    while (out.length < config.length) out += pool[randomBelow(pool.length)];
    return out; // random mode ignores capitalize, like the core
  }
  const cap = (w: string) => (config.capitalize ? w.charAt(0).toUpperCase() + w.slice(1) : w);
  const adjective = cap(USERNAME_ADJECTIVES[randomBelow(USERNAME_ADJECTIVES.length)]);
  const noun = cap(USERNAME_NOUNS[randomBelow(USERNAME_NOUNS.length)]);
  const number = config.include_number ? String(10 + randomBelow(90)) : "";
  return `${adjective}${config.separator}${noun}${number}`;
}

// ---------------------------------------------------------------------------
// Sample mode: in-memory fake vault for browser previews / screenshots.
// Every item is obviously fake; the UI shows a SAMPLE DATA badge everywhere.
// ---------------------------------------------------------------------------

interface SampleItem {
  id: string;
  type: ItemInput["type"];
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  category: string;
  tags: string[];
  favorite: boolean;
  created_at: number;
  updated_at: number;
  deleted_at: number | null;
  history: { password: string; changed_at: number }[]; // previous passwords, oldest first
  // Phase 5 fields (all fake in sample mode).
  totp: string; // "" = no TOTP secret
  note_body: string;
  cardholder: string;
  card_number: string;
  expiry: string;
  cvv: string;
  full_name: string;
  email: string;
  phone: string;
  address: string;
  city: string;
  postal_code: string;
  country: string;
}

const SAMPLE_TYPE_DEFAULTS = {
  totp: "",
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
} satisfies Partial<SampleItem>;

/** Card brand from the number prefix (display only; the core does the same). */
export function detectCardBrand(cardNumber: string): string {
  const digits = cardNumber.replace(/\D/g, "");
  if (/^4/.test(digits)) return "Visa";
  if (/^(5[1-5]|2[2-7])/.test(digits)) return "Mastercard";
  if (/^3[47]/.test(digits)) return "Amex";
  if (/^6(011|5)/.test(digits)) return "Discover";
  return digits ? "Card" : "";
}

/**
 * Obviously-fake sample TOTP code: a deterministic 6-digit value per
 * 30-second window so the countdown/refresh UI behaves like the real
 * command. This is NOT a real TOTP computation — sample data only.
 */
function sampleTotpCode(seed: string, period = 30, digits = 6): TotpCode {
  const nowSec = Math.floor(Date.now() / 1000);
  const window = Math.floor(nowSec / period);
  let hash = 2166136261;
  for (const ch of `${seed}:${window}`) {
    hash ^= ch.charCodeAt(0);
    hash = Math.imul(hash, 16777619) >>> 0;
  }
  return {
    code: String(hash % 10 ** digits).padStart(digits, "0"),
    period,
    seconds_remaining: period - (nowSec % period),
    digits,
  };
}

const DAY = 86_400_000;
const REUSED = "Sample-Reused-42!";

function seedItems(): SampleItem[] {
  const now = Date.now();
  // [title, category, password, ageDays, favorite, tags]
  const rows: [string, string, string, number, boolean, string[]][] = [
    ["Sample Bank", "Banking", "Sample!River-4829-Quartz", 40, true, ["main"]],
    ["Sample Savings", "Banking", "demo1", 500, false, []],
    ["Sample Card Portal", "Banking", REUSED, 200, false, ["card"]],
    ["Sample Mail", "Email", "Sample!Harbor-7392-Lantern", 20, true, ["main"]],
    ["Sample Mail Backup", "Email", "mail2024", 400, false, []],
    ["Sample Newsletter", "Email", REUSED, 700, false, ["news"]],
    ["Sample Social", "Social", "Sample!Cedar-6158-Meadow", 15, true, []],
    ["Sample Video", "Social", "video2024", 120, false, ["video"]],
    ["Sample Forum", "Social", "qwerty1", 800, false, []],
    ["Sample Chat", "Social", "Sample!Orbit-2046-Velvet", 60, false, []],
    ["Sample Work VPN", "Work", "Sample!Summit-8810-Cobalt", 30, true, ["vpn"]],
    ["Sample Code Host", "Work", "Sample!Falcon-3371-Indigo", 90, false, ["code"]],
    ["Sample Docs", "Work", REUSED, 300, false, ["docs"]],
    ["Sample Ticketing", "Work", "Ticket99", 180, false, []],
    ["Sample Shop", "Shopping", REUSED, 450, false, []],
    ["Sample Market", "Shopping", "abc12", 260, false, []],
    ["Sample Delivery", "Shopping", "Deliver4829", 75, false, []],
    ["Sample ISP", "Utilities", "ispHome7392", 150, false, ["home"]],
    ["Sample Cloud Drive", "Utilities", "Sample!Willow-5294-Amber", 25, true, ["files"]],
    ["Sample Gym", "Utilities", "gym2024!", 380, false, ["health"]],
    ["Sample Airline", "Travel", "Sample!Atlas-5517-Breeze", 35, true, ["flights"]],
    ["Sample Hotel", "Travel", REUSED, 210, false, []],
    ["Sample Rail", "Travel", "rail2024pass", 320, false, []],
    ["Sample Streaming", "Social", "Sample!Pixel-8841-Harbor", 18, false, ["video"]],
    ["Sample Music", "Social", "music1234", 540, false, []],
    ["Sample Photo Cloud", "Utilities", "Sample!Lens-2290-Meadow", 55, true, ["files"]],
    ["Sample Domain Registrar", "Work", "Sample!Domain-6712-Quartz", 80, false, ["infra"]],
    ["Sample Server Panel", "Work", "Sample!Server-9034-Cobalt", 12, true, ["infra"]],
    ["Sample Freelance Board", "Work", REUSED, 430, false, []],
    ["Sample Crypto Exchange", "Banking", "Sample!Vault-1188-Lantern", 28, true, ["main"]],
    ["Sample Tax Portal", "Banking", "tax2024portal", 610, false, []],
    ["Sample Pharmacy", "Shopping", "Sample!Herb-4471-Velvet", 95, false, []],
    ["Sample Bookstore", "Shopping", "books2024", 260, false, []],
    ["Sample Language Course", "Personal", "Sample!Words-7765-Atlas", 44, false, ["learning"]],
    ["Sample Family Photos", "Personal", REUSED, 720, false, []],
    ["Sample Second Mail", "Email", "Sample!Inbox-3329-Falcon", 66, false, []],
  ];
  const totpTitles = new Set([
    "Sample Bank",
    "Sample Card Portal",
    "Sample Mail",
    "Sample Social",
    "Sample Chat",
    "Sample Work VPN",
    "Sample Code Host",
    "Sample Cloud Drive",
    "Sample Crypto Exchange",
    "Sample Server Panel",
    "Sample Domain Registrar",
    "Sample Airline",
  ]);
  const logins: SampleItem[] = rows.map(([title, category, password, ageDays, favorite, tags], i) => ({
    ...SAMPLE_TYPE_DEFAULTS,
    totp: totpTitles.has(title) ? "SAMPLEONLYSECRET4242" : "",
    id: `sample-${i + 1}`,
    type: "login" as const,
    title,
    username: "samir.sample@example.com",
    password,
    url: `https://${title.toLowerCase().replaceAll(" ", "-")}.example.com`,
    notes: "Sample item — not a real account.",
    category,
    tags,
    favorite,
    created_at: now - (ageDays + 30) * DAY,
    updated_at: now - ageDays * DAY,
    deleted_at: null,
    // A few items carry fake password history so the history UI is clickable.
    history:
      i % 5 === 0
        ? [
            { password: "Sample-Old-1111-weak", changed_at: now - (ageDays + 210) * DAY },
            { password: "Sample!Older-4829-Quartz", changed_at: now - (ageDays + 95) * DAY },
          ]
        : i % 5 === 2
          ? [{ password: "Sample-Previous-7392", changed_at: now - (ageDays + 140) * DAY }]
          : [],
  }));
  const extras: SampleItem[] = [
    {
      ...SAMPLE_TYPE_DEFAULTS,
      id: "sample-note-1",
      type: "note",
      title: "Sample Recovery Notes",
      username: "",
      password: "",
      url: "",
      notes: "Sample secure note — not a real account.",
      note_body:
        "Sample secure note — everything here is fake.\n\n" +
        "Guest Wi-Fi (sample): Sample-Guest-4242\n" +
        "Alarm code hint (sample): the sample house year + 42\n" +
        "Spare key (sample): with the sample neighbour, flat 4\n\n" +
        "Real notes like this stay encrypted in the local vault.",
      category: "Personal",
      tags: ["recovery"],
      favorite: true,
      created_at: now - 90 * DAY,
      updated_at: now - 12 * DAY,
      deleted_at: null,
      history: [],
    },
    {
      ...SAMPLE_TYPE_DEFAULTS,
      id: "sample-card-1",
      type: "card",
      title: "Sample Visa Card",
      username: "",
      password: "",
      url: "",
      notes: "Sample card — the well-known 4242 test number, not a real card.",
      cardholder: "SAMIR SAMPLE",
      card_number: "4242 4242 4242 4242",
      expiry: "12/28",
      cvv: "424",
      category: "Banking",
      tags: ["main"],
      favorite: true,
      created_at: now - 200 * DAY,
      updated_at: now - 45 * DAY,
      deleted_at: null,
      history: [],
    },
    {
      ...SAMPLE_TYPE_DEFAULTS,
      id: "sample-identity-1",
      type: "identity",
      title: "Sample Identity",
      username: "",
      password: "",
      url: "",
      notes: "Sample identity — not a real person.",
      full_name: "Samir Sample",
      email: "samir.sample@example.com",
      phone: "+212 6 00 00 00 00",
      address: "1 Example Street",
      city: "Example City",
      postal_code: "10000",
      country: "Morocco",
      category: "Personal",
      tags: ["main"],
      favorite: false,
      created_at: now - 160 * DAY,
      updated_at: now - 30 * DAY,
      deleted_at: null,
      history: [],
    },
  ];
  return [...logins, ...extras];
}

interface SampleAuthenticator {
  id: string;
  issuer: string;
  account: string;
  algorithm: string;
  digits: number;
  period: number;
  seed: string; // fake; drives the mock code, never a real secret
  custom_logo_data_url: string | null;
  created_at: number;
  updated_at: number;
  deleted_at: number | null;
}

function seedAuthenticators(): SampleAuthenticator[] {
  const now = Math.floor(Date.now() / 1000);
  // The 18 preview accounts (fake; 3 rows of 6), so the sample tab matches the
  // approved design: bundled logos, 6 cards per row.
  const rows: [string, string][] = [
    ["Google", "samir@example.com"],
    ["Claude", "samir@example.com"],
    ["PayPal", "samir@example.com"],
    ["GitHub", "samir-dev"],
    ["Cloudflare", "samir@example.com"],
    ["Discord", "samrev"],
    ["Microsoft", "samir@outlook.com"],
    ["Amazon", "samir@example.com"],
    ["Facebook", "samir.rev"],
    ["Instagram", "samrev"],
    ["Binance", "samir@example.com"],
    ["Proton", "samir@proton.me"],
    ["GitLab", "samir-dev"],
    ["Notion", "samir@example.com"],
    ["Spotify", "samrev"],
    ["Steam", "samrev"],
    ["Dropbox", "samir@example.com"],
    ["LinkedIn", "samir-rev"],
  ];
  return rows.map(([issuer, account], i) => ({
    id: `sample-auth-${i + 1}`,
    issuer,
    account,
    algorithm: "SHA1",
    digits: 6,
    period: 30,
    seed: `sample-auth-seed-${issuer.toLowerCase()}`,
    custom_logo_data_url: null,
    created_at: now - 90 * 86_400,
    updated_at: now - 10 * 86_400,
    deleted_at: null,
  }));
}

class SampleApi implements VaultApi {
  readonly sample = true;
  private items: SampleItem[] = seedItems();
  private categories: string[] = ["Banking", "Email", "Personal", "Shopping", "Social", "Travel", "Utilities", "Work"];
  private exists = true;
  private locked = false;
  private seq = 100;
  private recoveryEnabled = false;
  private pendingRecovery: string | null = null;
  private activeRecovery: string | null = null;
  private authenticators: SampleAuthenticator[] = seedAuthenticators();
  private trashedAuthenticators: SampleAuthenticator[] = [
    {
      id: "sample-auth-trash-1",
      issuer: "Sample Old Forum",
      account: "samir.sample",
      algorithm: "SHA1",
      digits: 6,
      period: 30,
      seed: "sample-auth-seed-trashed",
      custom_logo_data_url: null,
      created_at: Math.floor(Date.now() / 1000) - 200 * 86_400,
      updated_at: Math.floor(Date.now() / 1000) - 100 * 86_400,
      deleted_at: Date.now() - 3 * DAY,
    },
  ];
  private pendingQr: AuthenticatorQrPreview | null = null;
  private trash: SampleItem[] = (() => {
    const now = Date.now();
    const mk = (id: string, title: string, category: string, password: string, deletedDays: number): SampleItem => ({
      ...SAMPLE_TYPE_DEFAULTS,
      id, type: "login", title, username: "samir.sample@example.com", password,
      url: `https://${title.toLowerCase().replaceAll(" ", "-")}.example.com`,
      notes: "Sample trashed item — not a real account.", category, tags: [], favorite: false,
      created_at: now - 300 * DAY, updated_at: now - 120 * DAY,
      deleted_at: now - deletedDays * DAY, history: [],
    });
    return [
      mk("sample-trash-1", "Sample Old Forum", "Social", "Sample!Trashed-1111", 2),
      mk("sample-trash-2", "Sample Trial Shop", "Shopping", "trial2024", 9),
      mk("sample-trash-3", "Sample Temp VPN", "Work", "Sample!Temp-8820-Vault", 21),
    ];
  })();

  async vaultStatus(): Promise<VaultStatus> {
    return { exists: this.exists, locked: this.locked, recovery_enabled: this.recoveryEnabled };
  }
  async createVault(): Promise<VaultStatus> {
    this.exists = true;
    this.locked = false;
    return this.vaultStatus();
  }
  async unlockVault(): Promise<VaultStatus> {
    // Sample mode: any password unlocks.
    this.locked = false;
    return this.vaultStatus();
  }
  async lockVault(): Promise<VaultStatus> {
    this.locked = true;
    return this.vaultStatus();
  }

  private reusedIds(): Set<string> {
    // Reuse is a login-only concept; notes/cards/identities have no password.
    const logins = this.items.filter((it) => it.type === "login" && it.password);
    const counts = new Map<string, number>();
    for (const it of logins) counts.set(it.password, (counts.get(it.password) ?? 0) + 1);
    return new Set(logins.filter((it) => (counts.get(it.password) ?? 0) > 1).map((it) => it.id));
  }

  private meta(it: SampleItem, reused: Set<string>): ItemMeta {
    const s =
      it.type === "login"
        ? localEstimateStrength(it.password)
        : { score: 0, label: "empty" };
    const digits = it.card_number.replace(/\D/g, "");
    return {
      id: it.id,
      type: it.type,
      title: it.title,
      username: it.username,
      url: it.url,
      category: it.category,
      tags: [...it.tags],
      favorite: it.favorite,
      created_at: it.created_at,
      updated_at: it.updated_at,
      strength_score: s.score,
      strength_label: s.label,
      age_days: Math.max(0, Math.floor((Date.now() - it.updated_at) / DAY)),
      reused: reused.has(it.id),
      deleted_at: it.deleted_at,
      has_totp: it.type === "login" && it.totp !== "",
      card_brand: it.type === "card" ? detectCardBrand(it.card_number) : "",
      card_last4: it.type === "card" ? digits.slice(-4) : "",
    };
  }

  async listItems(query: string, category: string | null): Promise<ItemMeta[]> {
    const q = query.trim().toLowerCase();
    const reused = this.reusedIds();
    return this.items
      .filter((it) => !category || it.category === category)
      .filter((it) => {
        if (!q) return true;
        // Search across every type's visible fields — never secrets
        // (password, TOTP secret, full card number and CVV are excluded).
        const haystack = [
          it.type,
          it.title,
          it.username,
          it.url,
          it.category,
          it.notes,
          it.note_body,
          it.cardholder,
          it.type === "card" ? detectCardBrand(it.card_number) : "",
          it.type === "card" ? it.card_number.replace(/\D/g, "").slice(-4) : "",
          it.full_name,
          it.email,
          it.phone,
          it.city,
          it.country,
          ...it.tags,
        ]
          .join(" ")
          .toLowerCase();
        return haystack.includes(q);
      })
      .map((it) => this.meta(it, reused))
      .sort((a, b) => Number(b.favorite) - Number(a.favorite) || a.title.localeCompare(b.title));
  }

  async getItemDetails(id: string): Promise<ItemDetails> {
    const it = this.mustFind(id);
    return {
      ...this.meta(it, this.reusedIds()),
      notes: it.notes,
      note_body: it.note_body,
      cardholder: it.cardholder,
      expiry: it.expiry,
      full_name: it.full_name,
      email: it.email,
      phone: it.phone,
      address: it.address,
      city: it.city,
      postal_code: it.postal_code,
      country: it.country,
    };
  }

  async revealPassword(id: string): Promise<string> {
    const it = this.mustFind(id);
    if (it.type !== "login") throw new Error("Only logins have a password to reveal.");
    return it.password;
  }

  async totpCode(id: string): Promise<TotpCode> {
    const it = this.mustFind(id);
    if (it.type !== "login" || !it.totp) {
      throw new Error("This item has no TOTP secret.");
    }
    return sampleTotpCode(it.totp);
  }

  async revealCard(id: string): Promise<CardReveal> {
    const it = this.mustFind(id);
    if (it.type !== "card") throw new Error("Only cards can be revealed this way.");
    return { card_number: it.card_number, cvv: it.cvv };
  }

  async healthReport(): Promise<HealthReport> {
    // Same formula as the core: 100 - 40*weak - 35*reused - 25*old,
    // each share taken over logins only. No-TOTP is reported, not scored.
    const reused = this.reusedIds();
    const logins = this.items
      .filter((it) => it.type === "login")
      .map((it) => this.meta(it, reused));
    const total = logins.length;
    const weak = logins.filter((m) => m.strength_label === "weak");
    const reusedItems = logins.filter((m) => m.reused);
    const old = logins.filter((m) => m.age_days > 365);
    const noTotp = logins.filter((m) => !m.has_totp);
    const share = (n: number) => (total === 0 ? 0 : n / total);
    const deductions = {
      weak: Math.round(40 * share(weak.length) * 10) / 10,
      reused: Math.round(35 * share(reusedItems.length) * 10) / 10,
      old: Math.round(25 * share(old.length) * 10) / 10,
    };
    const score =
      total === 0
        ? 100
        : Math.round(
            clamp(100 - 40 * share(weak.length) - 35 * share(reusedItems.length) - 25 * share(old.length), 0, 100),
          );
    const byTitle = (a: ItemMeta, b: ItemMeta) => a.title.localeCompare(b.title);
    return {
      score,
      weak_count: weak.length,
      reused_count: reusedItems.length,
      old_count: old.length,
      no_totp_count: noTotp.length,
      total_logins: total,
      deductions,
      weak: [...weak].sort(byTitle),
      reused: [...reusedItems].sort(byTitle),
      old: [...old].sort((a, b) => b.age_days - a.age_days),
      no_totp: [...noTotp].sort(byTitle),
    };
  }

  async addItem(input: ItemInput): Promise<ItemMeta> {
    const now = Date.now();
    const it: SampleItem = {
      ...SAMPLE_TYPE_DEFAULTS,
      id: `sample-${++this.seq}`,
      type: input.type,
      title: input.title,
      username: input.username,
      password: input.password ?? "",
      url: input.url,
      notes: input.notes,
      category: input.category,
      tags: [...input.tags],
      favorite: input.favorite,
      created_at: now,
      updated_at: now,
      deleted_at: null,
      history: [],
      totp: input.clear_totp ? "" : (input.totp ?? ""),
      note_body: input.note_body,
      cardholder: input.cardholder,
      card_number: input.card_number,
      expiry: input.expiry,
      cvv: input.cvv,
      full_name: input.full_name,
      email: input.email,
      phone: input.phone,
      address: input.address,
      city: input.city,
      postal_code: input.postal_code,
      country: input.country,
    };
    this.items.push(it);
    if (input.category && !this.categories.includes(input.category)) this.categories.push(input.category);
    return this.meta(it, this.reusedIds());
  }

  async updateItem(id: string, input: ItemInput): Promise<ItemMeta> {
    const it = this.mustFind(id);
    it.type = input.type;
    it.title = input.title;
    it.username = input.username;
    it.url = input.url;
    it.notes = input.notes;
    it.category = input.category;
    it.tags = [...input.tags];
    it.favorite = input.favorite;
    it.note_body = input.note_body;
    it.cardholder = input.cardholder;
    it.expiry = input.expiry;
    it.full_name = input.full_name;
    it.email = input.email;
    it.phone = input.phone;
    it.address = input.address;
    it.city = input.city;
    it.postal_code = input.postal_code;
    it.country = input.country;
    // Empty secret fields keep the existing secret (core contract).
    if (input.clear_totp) it.totp = "";
    else if (input.totp) it.totp = input.totp;
    if (input.card_number) it.card_number = input.card_number;
    if (input.cvv) it.cvv = input.cvv;
    if (input.password && input.password !== it.password) {
      it.history.push({ password: it.password, changed_at: it.updated_at });
      it.password = input.password;
      it.updated_at = Date.now();
    }
    if (input.category && !this.categories.includes(input.category)) this.categories.push(input.category);
    return this.meta(it, this.reusedIds());
  }

  async deleteItem(id: string): Promise<void> {
    const it = this.mustFind(id);
    it.deleted_at = Date.now();
    this.items = this.items.filter((x) => x.id !== id);
    this.trash.unshift(it);
  }

  async listTrash(): Promise<ItemMeta[]> {
    const reused = this.reusedIds();
    return [...this.trash]
      .sort((a, b) => (b.deleted_at ?? 0) - (a.deleted_at ?? 0))
      .map((it) => this.meta(it, reused));
  }

  async restoreItem(id: string): Promise<void> {
    const it = this.trash.find((x) => x.id === id);
    if (!it) throw new Error("Item not found in trash.");
    it.deleted_at = null;
    this.trash = this.trash.filter((x) => x.id !== id);
    this.items.push(it);
  }

  async permanentlyDeleteItem(id: string): Promise<void> {
    if (!this.trash.some((x) => x.id === id)) throw new Error("Item not found in trash.");
    this.trash = this.trash.filter((x) => x.id !== id);
  }

  async emptyTrash(): Promise<number> {
    const count = this.trash.length + this.trashedAuthenticators.length;
    this.trash = [];
    this.trashedAuthenticators = [];
    return count;
  }

  async itemHistory(id: string): Promise<HistoryEntry[]> {
    const it = this.mustFind(id);
    // Newest first; index is the stable position the reveal/restore calls use.
    return it.history
      .map((h, index) => {
        const s = localEstimateStrength(h.password);
        return { index, changed_at: h.changed_at, strength_score: s.score, strength_label: s.label };
      })
      .reverse();
  }

  async revealHistoryPassword(id: string, index: number): Promise<string> {
    const h = this.mustFind(id).history[index];
    if (!h) throw new Error("History entry not found.");
    return h.password;
  }

  async restoreHistoryPassword(id: string, index: number): Promise<ItemMeta> {
    const it = this.mustFind(id);
    const h = it.history[index];
    if (!h) throw new Error("History entry not found.");
    it.history.push({ password: it.password, changed_at: it.updated_at });
    it.password = h.password;
    it.updated_at = Date.now();
    return this.meta(it, this.reusedIds());
  }

  async exportBackup(path: string, backupPassword: string): Promise<BackupExportResult> {
    if (!path.trim()) throw new Error("Choose where to save the backup file.");
    if (backupPassword.length < 8) throw new Error("Backup password must be at least 8 characters.");
    return { path: path.trim(), item_count: this.items.length };
  }

  async restoreBackup(
    path: string,
    backupPassword: string,
    newMasterPassword: string,
    replaceExisting: boolean,
  ): Promise<VaultStatus> {
    if (!path.trim()) throw new Error("Enter the backup file path.");
    if (!backupPassword) throw new Error("Enter the backup password.");
    if (newMasterPassword.length < 8) throw new Error("New master password must be at least 8 characters.");
    if (this.exists && !replaceExisting) {
      throw new Error("A vault already exists on this PC — confirm that restoring replaces it.");
    }
    this.exists = true;
    this.locked = false;
    return this.vaultStatus();
  }

  async generateRecoveryCode(): Promise<RecoveryCodeResult> {
    // Obviously fake sample code; stays pending until confirmRecoveryCode.
    this.pendingRecovery = "SAMP-LE42-7K9P-X3QD-M8HT-2W5N-9R4T-K6XD";
    return { code: this.pendingRecovery };
  }

  async confirmRecoveryCode(code: string): Promise<VaultStatus> {
    const norm = (c: string) => c.toUpperCase().replace(/[^A-Z0-9]/g, "");
    if (!this.pendingRecovery || norm(code) !== norm(this.pendingRecovery)) {
      throw new Error("That code does not match the one shown. Check it and try again.");
    }
    this.activeRecovery = this.pendingRecovery;
    this.pendingRecovery = null;
    this.recoveryEnabled = true;
    return this.vaultStatus();
  }

  async unlockWithRecovery(code: string, newMasterPassword: string): Promise<VaultStatus> {
    const norm = (c: string) => c.toUpperCase().replace(/[^A-Z0-9]/g, "");
    const expected = this.activeRecovery ?? "SAMP-LE42-7K9P-X3QD-M8HT-2W5N-9R4T-K6XD";
    if (norm(code) !== norm(expected)) {
      throw new Error("That recovery code is not correct for this vault.");
    }
    if (newMasterPassword.length < 8) throw new Error("New master password must be at least 8 characters.");
    this.locked = false;
    this.recoveryEnabled = true;
    return this.vaultStatus();
  }

  async changeMasterPassword(currentPassword: string, newPassword: string): Promise<VaultStatus> {
    if (!currentPassword) throw new Error("Enter your current master password.");
    if (newPassword.length < 8) throw new Error("New master password must be at least 8 characters.");
    return this.vaultStatus();
  }

  async importItems(path: string, _format: ImportFormat): Promise<ImportReport> {
    if (!path.trim()) throw new Error("Enter the path of the file to import.");
    // Simulated report so the whole flow is clickable in sample mode.
    return {
      added: 12,
      skipped: 2,
      failed: 1,
      errors: ["Row 7: missing password — skipped as failed.", "2 duplicates already in the vault were skipped."],
    };
  }

  private authMeta(a: SampleAuthenticator): AuthenticatorMeta {
    return {
      id: a.id,
      issuer: a.issuer,
      account: a.account,
      algorithm: a.algorithm,
      digits: a.digits,
      period: a.period,
      custom_logo_data_url: a.custom_logo_data_url,
      created_at: a.created_at,
      updated_at: a.updated_at,
      deleted_at: a.deleted_at,
    };
  }

  async listAuthenticators(query: string): Promise<AuthenticatorMeta[]> {
    const q = query.trim().toLowerCase();
    return this.authenticators
      .filter((a) => !q || a.issuer.toLowerCase().includes(q) || a.account.toLowerCase().includes(q))
      .map((a) => this.authMeta(a))
      .sort((a, b) => a.issuer.localeCompare(b.issuer) || a.account.localeCompare(b.account));
  }

  async listTrashedAuthenticators(): Promise<AuthenticatorMeta[]> {
    return [...this.trashedAuthenticators]
      .sort((a, b) => (b.deleted_at ?? 0) - (a.deleted_at ?? 0))
      .map((a) => this.authMeta(a));
  }

  async addAuthenticator(input: AuthenticatorInput): Promise<AuthenticatorMeta> {
    if (!input.secret?.trim()) throw new Error("Enter the secret key, or paste an otpauth link.");
    let issuer = input.issuer.trim();
    let account = input.account.trim();
    if (input.secret.trim().toLowerCase().startsWith("otpauth://")) {
      // Sample-mode label parse only; the real core validates fully.
      const label = decodeURIComponent(input.secret.split("/")[3]?.split("?")[0] ?? "");
      const [labelIssuer, labelAccount] = label.includes(":") ? label.split(/:(.*)/s) : ["", label];
      issuer = issuer || labelIssuer;
      account = account || (labelAccount ?? "");
    }
    if (!issuer) throw new Error("Enter the issuer (the site or app name).");
    const now = Math.floor(Date.now() / 1000);
    const a: SampleAuthenticator = {
      id: `sample-auth-${++this.seq}`,
      issuer,
      account,
      algorithm: input.algorithm ?? "SHA1",
      digits: input.digits ?? 6,
      period: input.period ?? 30,
      seed: `sample-auth-seed-${issuer.toLowerCase()}-${this.seq}`,
      custom_logo_data_url: input.custom_logo_base64
        ? `data:image/png;base64,${input.custom_logo_base64}`
        : null,
      created_at: now,
      updated_at: now,
      deleted_at: null,
    };
    this.authenticators.push(a);
    return this.authMeta(a);
  }

  async updateAuthenticator(id: string, input: AuthenticatorInput): Promise<AuthenticatorMeta> {
    const a = this.authenticators.find((x) => x.id === id);
    if (!a) throw new Error("Authenticator account not found.");
    if (input.issuer.trim()) a.issuer = input.issuer.trim();
    a.account = input.account.trim();
    if (input.algorithm) a.algorithm = input.algorithm;
    if (input.digits) a.digits = input.digits;
    if (input.period) a.period = input.period;
    if (input.clear_custom_logo) a.custom_logo_data_url = null;
    else if (input.custom_logo_base64) {
      a.custom_logo_data_url = `data:image/png;base64,${input.custom_logo_base64}`;
    }
    a.updated_at = Math.floor(Date.now() / 1000);
    return this.authMeta(a);
  }

  async deleteAuthenticator(id: string): Promise<void> {
    const a = this.authenticators.find((x) => x.id === id);
    if (!a) throw new Error("Authenticator account not found.");
    a.deleted_at = Date.now();
    this.authenticators = this.authenticators.filter((x) => x.id !== id);
    this.trashedAuthenticators.unshift(a);
  }

  async restoreAuthenticator(id: string): Promise<void> {
    const a = this.trashedAuthenticators.find((x) => x.id === id);
    if (!a) throw new Error("Authenticator account not found in trash.");
    a.deleted_at = null;
    this.trashedAuthenticators = this.trashedAuthenticators.filter((x) => x.id !== id);
    this.authenticators.push(a);
  }

  async permanentlyDeleteAuthenticator(id: string): Promise<void> {
    if (!this.trashedAuthenticators.some((x) => x.id === id)) {
      throw new Error("Authenticator account not found in trash.");
    }
    this.trashedAuthenticators = this.trashedAuthenticators.filter((x) => x.id !== id);
  }

  async authenticatorCode(id: string): Promise<TotpCode> {
    const a = this.authenticators.find((x) => x.id === id);
    if (!a) throw new Error("Authenticator account not found.");
    return sampleTotpCode(a.seed, a.period, a.digits);
  }

  async decodeAuthenticatorQr(imageBase64: string): Promise<AuthenticatorQrPreview> {
    if (!imageBase64.trim()) throw new Error("Choose a QR image first.");
    // Sample mode cannot decode real QR images; it simulates the
    // preview step with a fake account so the flow stays clickable.
    this.pendingQr = {
      issuer: "Sample QR Site",
      account: "samir.sample@example.com",
      algorithm: "SHA1",
      digits: 6,
      period: 30,
    };
    return this.pendingQr;
  }

  async confirmAuthenticatorQr(
    issuer: string,
    account: string,
    customLogoBase64: string | null,
  ): Promise<AuthenticatorMeta> {
    if (!this.pendingQr) throw new Error("Upload a QR image first, then confirm the account.");
    const preview = this.pendingQr;
    this.pendingQr = null;
    return this.addAuthenticator({
      issuer: issuer.trim() || preview.issuer,
      account: account.trim() || preview.account,
      secret: "SAMPLEONLYSECRET4242",
      algorithm: preview.algorithm,
      digits: preview.digits,
      period: preview.period,
      custom_logo_base64: customLogoBase64,
      clear_custom_logo: false,
    });
  }

  async cancelAuthenticatorQr(): Promise<void> {
    this.pendingQr = null;
  }

  async exportAuthenticatorBackup(
    path: string,
    backupPassword: string,
  ): Promise<BackupExportResult> {
    if (!path.trim()) throw new Error("Choose where to save the export file.");
    if (backupPassword.length < 8) throw new Error("Backup password must be at least 8 characters.");
    return { path: path.trim(), item_count: this.authenticators.length };
  }

  async importAuthenticatorBackup(path: string, backupPassword: string): Promise<ImportReport> {
    if (!path.trim()) throw new Error("Enter the path of the backup file to import.");
    if (!backupPassword) throw new Error("Enter the backup password.");
    return { added: 0, skipped: this.authenticators.length, failed: 0, errors: [] };
  }

  async listCategories(): Promise<string[]> {
    return [...this.categories].sort((a, b) => a.localeCompare(b));
  }

  async addCategory(name: string): Promise<string[]> {
    const clean = name.trim();
    if (clean && !this.categories.includes(clean)) this.categories.push(clean);
    return this.listCategories();
  }

  async deleteCategory(name: string): Promise<string[]> {
    this.categories = this.categories.filter((c) => c !== name);
    for (const it of this.items) if (it.category === name) it.category = "";
    return this.listCategories();
  }

  async renameCategory(oldName: string, newName: string): Promise<string[]> {
    const clean = newName.trim();
    if (!clean) throw new Error("Category must not be empty.");
    this.categories = this.categories.filter((c) => c !== oldName);
    if (!this.categories.includes(clean)) this.categories.push(clean);
    for (const it of this.items) if (it.category === oldName) it.category = clean;
    return this.listCategories();
  }

  async generatePassword(config: GeneratorConfig): Promise<string> {
    if (this.locked) throw new Error("Vault is locked.");
    return localGeneratePassword(config);
  }

  async generatePassphrase(config: PassphraseConfig): Promise<GeneratedPassphrase> {
    if (this.locked) throw new Error("Vault is locked.");
    return localGeneratePassphrase(config);
  }

  async generateUsername(config: UsernameConfig): Promise<string> {
    if (this.locked) throw new Error("Vault is locked.");
    return localGenerateUsername(config);
  }

  async estimateStrength(password: string): Promise<StrengthEstimate> {
    return localEstimateStrength(password);
  }

  async vaultStats(): Promise<Stats> {
    const reused = this.reusedIds();
    const metas = this.items.map((it) => this.meta(it, reused));
    const logins = metas.filter((m) => m.type === "login");
    const total = metas.length;
    const totalLogins = logins.length;
    const weak = logins.filter((m) => m.strength_label === "weak").length;
    const reusedItems = logins.filter((m) => m.reused).length;
    const reusedPasswords = new Set(this.items.filter((it) => reused.has(it.id)).map((it) => it.password));
    const old = logins.filter((m) => m.age_days > 365).length;
    const noTotp = logins.filter((m) => !m.has_totp).length;
    // Same formula as healthReport (and the core): shares over logins.
    const share = (n: number) => (totalLogins === 0 ? 0 : n / totalLogins);
    const score =
      totalLogins === 0
        ? 100
        : Math.round(clamp(100 - 40 * share(weak) - 35 * share(reusedItems) - 25 * share(old), 0, 100));
    const strength = { excellent: 0, good: 0, fair: 0, weak: 0 };
    for (const m of logins) {
      if (m.strength_label in strength) strength[m.strength_label as keyof typeof strength]++;
    }
    const byCategory = new Map<string, ItemMeta[]>();
    for (const m of metas) {
      const list = byCategory.get(m.category) ?? [];
      list.push(m);
      byCategory.set(m.category, list);
    }
    const categories = [...byCategory.entries()]
      .map(([name, list]) => ({ name, count: list.length }))
      .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
    const bandOf = (days: number) => (days < 90 ? 0 : days < 180 ? 1 : days < 365 ? 2 : days < 730 ? 3 : 4);
    const age_by_category = categories.map(({ name }) => {
      const list = byCategory.get(name) ?? [];
      const counts = [0, 0, 0, 0, 0];
      for (const m of list) counts[bandOf(m.age_days)]++;
      const bands = counts.map((c) => (list.length ? Math.round((c / list.length) * 100) : 0)) as [
        number,
        number,
        number,
        number,
        number,
      ];
      return { category: name, bands };
    });
    return {
      total,
      weak,
      reused_items: reusedItems,
      reused_groups: reusedPasswords.size,
      old,
      no_totp_count: noTotp,
      total_logins: totalLogins,
      score,
      strength,
      categories,
      age_by_category,
    };
  }

  private mustFind(id: string): SampleItem {
    const it = this.items.find((x) => x.id === id);
    if (!it) throw new Error("Item not found.");
    return it;
  }
}

export function createApi(): VaultApi {
  return isTauri() ? new RealApi() : new SampleApi();
}
