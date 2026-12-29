// Pure logic: no chrome.* APIs, no DOM. Unit-tested in test/pure.test.mjs.
// The content script adapts real DOM inputs into FieldDescriptor values.

import type {
  CheckLoginState,
  GeneratorOptions,
  PassphraseOptions,
  UsernameOptions,
} from "./types.js";

/* ---------------- URL / host rules ---------------- */

/** Hostname of an http(s) URL, or null for anything else (chrome://, file:, …). */
export function hostOf(url: string): string | null {
  try {
    const u = new URL(url);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    return u.hostname.toLowerCase() || null;
  } catch {
    return null;
  }
}

export function isFillableUrl(url: string): boolean {
  return hostOf(url) !== null;
}

/**
 * Exact-host comparison only. No subdomain matching: a login saved for
 * example.com is never offered on login.example.com (and vice versa).
 * The Rust side re-validates this; the frontend mirrors it for display.
 */
export function sameHost(a: string, b: string): boolean {
  const ha = hostOf(a);
  const hb = hostOf(b);
  return ha !== null && hb !== null && ha === hb;
}

/* ---------------- Login-field detection heuristics ---------------- */

export interface FieldDescriptor {
  /** input type attribute, lower-cased ("text", "password", "email", …) */
  type: string;
  name: string;
  id: string;
  autocomplete: string;
  placeholder: string;
  ariaLabel: string;
  /** visible and not disabled/read-only */
  usable: boolean;
  /** maxlength attribute, -1/undefined when unset (split OTP boxes use 1) */
  maxLength?: number | undefined;
  /** inputmode attribute, lower-cased ("numeric", "tel", …) */
  inputMode?: string | undefined;
}

const USERNAME_HINTS = [
  "username", "user-name", "user_name", "userid", "user-id", "user_id",
  "login", "email", "e-mail", "mail", "account", "phone", "mobile",
  "identifier", "handle",
];
const PASSWORD_HINTS = ["password", "passwd", "pwd", "passwort", "motdepasse"];
const EXCLUDE_HINTS = [
  "search", "query", "otp", "one-time", "onetime", "verification",
  "captcha", "coupon", "promo", "zip", "postal", "card", "cc-", "cvv",
  "amount", "quantity",
];

function haystack(f: FieldDescriptor): string {
  return `${f.name} ${f.id} ${f.placeholder} ${f.ariaLabel}`.toLowerCase();
}

function hasHint(text: string, hints: string[]): boolean {
  return hints.some((h) => text.includes(h));
}

export function scorePasswordField(f: FieldDescriptor): number {
  if (!f.usable) return -Infinity;
  const ac = f.autocomplete.toLowerCase();
  if (ac.includes("one-time-code") || ac.startsWith("cc-")) return -Infinity;
  if (f.type !== "password") return -Infinity;
  let score = 100;
  if (ac === "current-password") score += 40;
  if (ac === "new-password") score += 25;
  if (hasHint(haystack(f), PASSWORD_HINTS)) score += 10;
  return score;
}

export function scoreUsernameField(
  f: FieldDescriptor,
  index: number,
  passwordIndex: number,
): number {
  if (!f.usable) return -Infinity;
  if (!["text", "email", "tel", ""].includes(f.type)) return -Infinity;
  const ac = f.autocomplete.toLowerCase();
  if (
    ac.includes("one-time-code") ||
    ac.startsWith("cc-") ||
    ac === "off" && hasHint(haystack(f), EXCLUDE_HINTS)
  ) {
    return -Infinity;
  }
  const text = haystack(f);
  if (hasHint(text, EXCLUDE_HINTS) && !hasHint(text, USERNAME_HINTS)) {
    return -Infinity;
  }
  let score = 0;
  if (ac === "username") score += 60;
  if (ac === "email") score += 55;
  if (f.type === "email") score += 35;
  if (f.type === "tel") score += 10;
  if (hasHint(text, USERNAME_HINTS)) score += 40;
  // The username field normally sits just before the password field.
  if (passwordIndex >= 0 && index < passwordIndex) {
    score += Math.max(0, 20 - (passwordIndex - index) * 4);
  } else if (passwordIndex >= 0 && index > passwordIndex) {
    score -= 30;
  }
  return score;
}

export interface PickedFields {
  usernameIndex: number; // -1 when none found
  passwordIndex: number; // -1 when none found
}

/**
 * Pick the most likely username + password fields from descriptors in DOM
 * order. A password field is required; username is optional (some sites
 * ask for the password only, e.g. unlock / re-auth screens).
 */
export function pickLoginFields(fields: FieldDescriptor[]): PickedFields {
  let passwordIndex = -1;
  let bestPassword = 0;
  fields.forEach((f, i) => {
    const s = scorePasswordField(f);
    // Strictly greater keeps the FIRST password field on ties, so a
    // sign-up form's "confirm password" is not chosen over the real one.
    if (s > bestPassword) {
      bestPassword = s;
      passwordIndex = i;
    }
  });
  if (passwordIndex === -1) return { usernameIndex: -1, passwordIndex: -1 };

  let usernameIndex = -1;
  let bestUsername = 0;
  fields.forEach((f, i) => {
    if (i === passwordIndex) return;
    const s = scoreUsernameField(f, i, passwordIndex);
    if (s > bestUsername) {
      bestUsername = s;
      usernameIndex = i;
    }
  });
  return { usernameIndex, passwordIndex };
}

/* ---------------- One-time-code (OTP) field detection ---------------- */

const OTP_HINTS = [
  "otp", "one-time", "onetime", "one_time", "totp", "2fa", "two-factor",
  "two_factor", "twofactor", "verification-code", "verification_code",
  "auth-code", "auth_code", "security-code", "security_code", "mfa",
  "authenticator",
];
const OTP_EXCLUDE_HINTS = [
  "search", "query", "captcha", "coupon", "promo", "zip", "postal",
  "card", "cc-", "cvv", "amount", "quantity", "username", "email",
  "password", "passwd",
];

/**
 * Score a field as a one-time-code input. autocomplete="one-time-code" is
 * the strongest signal; otp/totp/2fa wording in name/id/placeholder/label
 * is next. Login fields, card fields and search boxes never score.
 */
export function scoreOtpField(f: FieldDescriptor): number {
  if (!f.usable) return -Infinity;
  if (!["text", "tel", "number", "password", ""].includes(f.type)) return -Infinity;
  const ac = f.autocomplete.toLowerCase();
  if (ac.startsWith("cc-") || ac === "current-password" || ac === "new-password") {
    return -Infinity;
  }
  if (ac === "username" || ac === "email") return -Infinity;
  const text = haystack(f);
  const hinted = hasHint(text, OTP_HINTS);
  if (ac.includes("one-time-code")) return 100 + (hinted ? 10 : 0);
  if (!hinted) {
    // A bare "code"/"pin" field only counts with a digit-length shape,
    // so coupon/promo code boxes are not mistaken for OTP inputs.
    const bareCode = /(^|[\s_-])(code|pin)([\s_-]|$)/.test(text);
    const digitShape =
      f.maxLength === 6 || f.maxLength === 8 || /6[- ]?digit|8[- ]?digit/.test(text);
    if (!(bareCode && digitShape)) return -Infinity;
    if (hasHint(text, OTP_EXCLUDE_HINTS)) return -Infinity;
    return 40;
  }
  if (hasHint(text, ["captcha", "coupon", "promo", "card", "cvv"])) return -Infinity;
  let score = 60;
  if (/6[- ]?digit|8[- ]?digit/.test(text)) score += 15;
  if (f.inputMode === "numeric" || f.inputMode === "tel") score += 10;
  if (f.maxLength === 6 || f.maxLength === 8) score += 10;
  if (f.type === "tel" || f.type === "number") score += 5;
  return score;
}

/**
 * Indices of the OTP input(s) to fill, in DOM order. Split one-box-per-
 * digit forms return the run of consecutive maxlength=1 boxes starting at
 * the best field; a normal single field returns just itself. Empty when
 * no OTP field is present — the caller must not guess.
 */
export function pickOtpFieldIndices(fields: FieldDescriptor[]): number[] {
  let bestIndex = -1;
  let bestScore = 0;
  fields.forEach((f, i) => {
    const score = scoreOtpField(f);
    if (score > bestScore) {
      bestScore = score;
      bestIndex = i;
    }
  });
  if (bestIndex === -1) return [];
  if (fields[bestIndex]?.maxLength === 1) {
    // Continue the run only through boxes that look like siblings of the
    // first (same name/id base, e.g. otp, otp-1…otp-6, digit1…digit6, or
    // no name at all) so an unrelated single-character field is not filled.
    const base = (f: FieldDescriptor) =>
      `${f.name} ${f.id}`.toLowerCase().replace(/[\d\s_-]+$/g, "").trim();
    const firstBase = base(fields[bestIndex] as FieldDescriptor);
    const run: number[] = [];
    for (let i = bestIndex; i < fields.length && run.length < 10; i++) {
      const f = fields[i] as FieldDescriptor;
      if (!f.usable || f.maxLength !== 1) break;
      if (i > bestIndex && firstBase && base(f) && base(f) !== firstBase) break;
      run.push(i);
    }
    if (run.length > 1) return run;
  }
  return [bestIndex];
}

/** "123456" -> "123 456" for display; the filled/copied value stays raw. */
export function formatTotpCode(code: string): string {
  const half = Math.ceil(code.length / 2);
  return code.length > 4 ? `${code.slice(0, half)} ${code.slice(half)}` : code;
}

/** Last seconds of a window: warn the user the code is about to change. */
export function isTotpUrgent(secondsRemaining: number): boolean {
  return secondsRemaining <= 5;
}

/* ---------------- Save / update prompt decision ---------------- */

export type PromptDecision = "none" | "save" | "update";

/**
 * The prompt appears ONLY when the desktop says the submitted login is new
 * or changed. Same password already stored -> stay silent. Never save
 * without an explicit click on the prompt.
 */
export function promptDecision(state: CheckLoginState): PromptDecision {
  switch (state) {
    case "new":
      return "save";
    case "existing_changed":
      return "update";
    case "existing_same":
      return "none";
  }
}

/* ---------------- Captured-credential cache policy ---------------- */

/** Captured credentials live in service-worker memory at most this long. */
export const CAPTURE_TTL_MS = 2 * 60 * 1000;

export function isExpired(capturedAt: number, now: number, ttl = CAPTURE_TTL_MS): boolean {
  return now - capturedAt >= ttl;
}

/** Dedupe key for repeated submit events (submit + Enter + click storms). */
export function captureKey(host: string, username: string): string {
  return `${host}\n${username.toLowerCase()}`;
}

/** Two captures of the same login inside this window count as one submit. */
export const CAPTURE_DEDUPE_MS = 3000;

export function isDuplicateCapture(
  lastAt: number | undefined,
  now: number,
  windowMs = CAPTURE_DEDUPE_MS,
): boolean {
  return lastAt !== undefined && now - lastAt < windowMs;
}

/* ---------------- Generator settings (the only stored settings) ---------------- */

export const DEFAULT_GENERATOR: GeneratorOptions = {
  length: 20,
  include_uppercase: true,
  include_lowercase: true,
  include_numbers: true,
  include_symbols: true,
  min_numbers: 1,
  min_special: 1,
  exclude_ambiguous: false,
};

export const DEFAULT_PASSPHRASE: PassphraseOptions = {
  word_count: 6,
  separator: "-",
  capitalize: true,
  include_number: true,
};

export const DEFAULT_USERNAME: UsernameOptions = {
  mode: "word",
  capitalize: true,
  include_number: true,
  separator: "-",
  length: 16,
};

function clampInt(value: number | undefined, fallback: number, lo: number, hi: number): number {
  const n = Math.round(value ?? fallback);
  return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : fallback;
}

/** For stored settings only — the popup validates raw input instead. */
export function clampGeneratorOptions(raw: Partial<GeneratorOptions>): GeneratorOptions {
  return {
    length: clampInt(raw.length, DEFAULT_GENERATOR.length, 12, 128),
    include_uppercase: raw.include_uppercase ?? DEFAULT_GENERATOR.include_uppercase,
    include_lowercase: raw.include_lowercase ?? DEFAULT_GENERATOR.include_lowercase,
    include_numbers: raw.include_numbers ?? DEFAULT_GENERATOR.include_numbers,
    include_symbols: raw.include_symbols ?? DEFAULT_GENERATOR.include_symbols,
    min_numbers: clampInt(raw.min_numbers, DEFAULT_GENERATOR.min_numbers, 0, 128),
    min_special: clampInt(raw.min_special, DEFAULT_GENERATOR.min_special, 0, 128),
    exclude_ambiguous: raw.exclude_ambiguous ?? DEFAULT_GENERATOR.exclude_ambiguous,
  };
}

export function clampPassphraseOptions(raw: Partial<PassphraseOptions>): PassphraseOptions {
  return {
    word_count: clampInt(raw.word_count, DEFAULT_PASSPHRASE.word_count, 3, 12),
    separator: ["-", "_", ".", " "].includes(raw.separator ?? "")
      ? (raw.separator as PassphraseOptions["separator"])
      : DEFAULT_PASSPHRASE.separator,
    capitalize: raw.capitalize ?? DEFAULT_PASSPHRASE.capitalize,
    include_number: raw.include_number ?? DEFAULT_PASSPHRASE.include_number,
  };
}

export function clampUsernameOptions(raw: Partial<UsernameOptions>): UsernameOptions {
  return {
    mode: raw.mode === "random" ? "random" : "word",
    capitalize: raw.capitalize ?? DEFAULT_USERNAME.capitalize,
    include_number: raw.include_number ?? DEFAULT_USERNAME.include_number,
    separator: ["-", "_", ".", ""].includes(raw.separator ?? "x")
      ? (raw.separator as UsernameOptions["separator"])
      : DEFAULT_USERNAME.separator,
    length: clampInt(raw.length, DEFAULT_USERNAME.length, 8, 32),
  };
}

/**
 * Validation mirroring the Rust core generator rules. Returns the error
 * message to show inline, or null when the options can generate.
 */
export function validateGeneratorOptions(options: GeneratorOptions): string | null {
  if (!Number.isInteger(options.length) || options.length < 12 || options.length > 128) {
    return "password length must be between 12 and 128";
  }
  if (
    !options.include_uppercase &&
    !options.include_lowercase &&
    !options.include_numbers &&
    !options.include_symbols
  ) {
    return "at least one character class must be enabled";
  }
  if (!Number.isInteger(options.min_numbers) || options.min_numbers < 0) {
    return "Minimum numbers must be 0 or more.";
  }
  if (!Number.isInteger(options.min_special) || options.min_special < 0) {
    return "Minimum special must be 0 or more.";
  }
  if (options.min_numbers > 0 && !options.include_numbers) {
    return "min_numbers requires numbers to be enabled";
  }
  if (options.min_special > 0 && !options.include_symbols) {
    return "min_special requires symbols to be enabled";
  }
  // Every enabled class is guaranteed at least one slot; the minimums must
  // fit alongside those guaranteed slots.
  const required =
    (options.include_uppercase ? 1 : 0) +
    (options.include_lowercase ? 1 : 0) +
    (options.include_numbers ? Math.max(1, options.min_numbers) : 0) +
    (options.include_symbols ? Math.max(1, options.min_special) : 0);
  if (required > options.length) {
    return `minimums require ${required} characters, which exceeds the password length of ${options.length}`;
  }
  return null;
}

export function validatePassphraseOptions(options: PassphraseOptions): string | null {
  if (!Number.isInteger(options.word_count) || options.word_count < 3 || options.word_count > 12) {
    return "passphrase word count must be between 3 and 12";
  }
  if (!["-", "_", ".", " "].includes(options.separator)) {
    return 'passphrase separator must be one of "-", "_", ".", or a space';
  }
  return null;
}

export function validateUsernameOptions(options: UsernameOptions): string | null {
  if (options.mode !== "word" && options.mode !== "random") {
    return "Username mode must be word or random.";
  }
  if (options.mode === "word" && !["-", "_", ".", ""].includes(options.separator)) {
    return 'username separator must be one of "-", "_", ".", or empty';
  }
  if (
    options.mode === "random" &&
    (!Number.isInteger(options.length) || options.length < 8 || options.length > 32)
  ) {
    return "username length must be between 8 and 32";
  }
  return null;
}

/** Rough label for the generated password, by length + character classes. */
export function strengthLabel(password: string): string {
  if (!password) return "";
  let classes = 0;
  if (/[a-z]/.test(password)) classes++;
  if (/[A-Z]/.test(password)) classes++;
  if (/[0-9]/.test(password)) classes++;
  if (/[^A-Za-z0-9]/.test(password)) classes++;
  const bits = password.length * Math.log2(Math.max(2, classes * 16));
  if (bits >= 110) return "Excellent";
  if (bits >= 80) return "Strong";
  if (bits >= 55) return "Good";
  return "Fair";
}
