// SAMPLE bridge for screenshots/design work only. Active when the popup is
// opened with ?mock=<state> or when chrome extension APIs are absent
// (plain browser / file://). Every sample screen shows a SAMPLE DATA badge.
// Fake items only — no real usernames, no real passwords.

import type {
  GeneratedPassphrase,
  GeneratorOptions,
  ItemMeta,
  PassphraseOptions,
  PopupState,
  SearchItem,
  TotpCode,
  UsernameOptions,
} from "./types.js";

export type MockState =
  | "matches"
  | "no-matches"
  | "locked"
  | "not-running"
  | "no-vault"
  | "generator"
  | "search";

const SAMPLE_MATCHES: ItemMeta[] = [
  {
    id: "sample-1",
    title: "Example Mail (sample)",
    username: "samir@example.com",
    url: "https://example.com/login",
    category: "Email",
    favorite: true,
    has_totp: true,
  },
  {
    id: "sample-2",
    title: "Example Work (sample)",
    username: "samir.work@example.com",
    url: "https://example.com/",
    category: "Work",
    favorite: false,
    has_totp: false,
  },
];

const SAMPLE_SEARCH: SearchItem[] = [
  { ...SAMPLE_MATCHES[0]!, matches_current_site: true },
  {
    id: "sample-3",
    title: "Other Site (sample)",
    username: "samir@other.example",
    url: "https://other.example/",
    category: "Social",
    favorite: false,
    has_totp: true,
    matches_current_site: false,
  },
];

export function mockPopupState(state: MockState): PopupState {
  switch (state) {
    case "locked":
      return { state: "locked" };
    case "not-running":
      return { state: "not_running" };
    case "no-vault":
      return { state: "no_vault" };
    case "no-matches":
      return { state: "ready", host: "example.com", items: [] };
    case "matches":
    case "search":
    case "generator":
      return { state: "ready", host: "example.com", items: SAMPLE_MATCHES };
  }
}

export function mockSearch(): SearchItem[] {
  return SAMPLE_SEARCH;
}

/**
 * Obviously-fake generated password for sample screenshots. Honors the
 * chosen classes/minimums roughly (sample characters only, deterministic
 * rotation — never use for a real account).
 */
export function mockGenerate(options: GeneratorOptions): string {
  const strip = (set: string, ambiguous: string) =>
    options.exclude_ambiguous ? [...set].filter((c) => !ambiguous.includes(c)).join("") : set;
  const classes: { set: string; guaranteed: number }[] = [];
  if (options.include_uppercase) classes.push({ set: strip("SAMPLEONLYABCDEFGH", "IO"), guaranteed: 1 });
  if (options.include_lowercase) classes.push({ set: strip("sampleonlyabcdefgh", "lo"), guaranteed: 1 });
  if (options.include_numbers)
    classes.push({ set: strip("420123456789", "01"), guaranteed: Math.max(1, options.min_numbers) });
  if (options.include_symbols)
    classes.push({ set: "!@#$%^&*", guaranteed: Math.max(1, options.min_special) });
  if (classes.length === 0) return "Sample-Only-42!";
  const pool = classes.map((c) => c.set).join("");
  const out: string[] = [];
  let tick = 0;
  const next = (set: string) => set[tick++ % set.length]!;
  for (const c of classes) for (let i = 0; i < c.guaranteed; i++) out.push(next(c.set));
  while (out.length < options.length) out.push(next(pool));
  // Deterministic interleave so guaranteed chars are not all up front.
  return out
    .map((ch, i) => [((i * 7) % Math.max(1, out.length)), ch] as const)
    .sort((a, b) => a[0] - b[0])
    .map(([, ch]) => ch)
    .join("")
    .slice(0, options.length);
}

const MOCK_WORDS = [
  "sample", "correct", "horse", "battery", "staple", "river", "lantern",
  "quartz", "meadow", "falcon", "harbor", "cedar", "orbit", "velvet",
];

/** Obviously-fake passphrase for sample screenshots. */
export function mockPassphrase(options: PassphraseOptions): GeneratedPassphrase {
  const words: string[] = [];
  for (let i = 0; i < options.word_count; i++) {
    const word = MOCK_WORDS[Math.floor(Math.random() * MOCK_WORDS.length)]!;
    words.push(options.capitalize ? word.charAt(0).toUpperCase() + word.slice(1) : word);
  }
  if (options.include_number) words[words.length - 1] += String(Math.floor(Math.random() * 10));
  return {
    value: words.join(options.separator),
    entropy_bits:
      options.word_count * Math.log2(7776) + (options.include_number ? Math.log2(10) : 0),
  };
}

/** Obviously-fake username for sample screenshots. */
export function mockUsername(options: UsernameOptions): string {
  if (options.mode === "random") {
    const letters = "sampleonlyabcdefgh";
    const pool = letters + "420123456789";
    let out = letters[Math.floor(Math.random() * letters.length)]!;
    while (out.length < options.length) out += pool[Math.floor(Math.random() * pool.length)];
    return out; // random mode ignores capitalize, like the core
  }
  const adjectives = ["Sample", "Brave", "Golden", "Silent", "Swift"];
  const nouns = ["Falcon", "River", "Lantern", "Quartz", "Meadow"];
  const pick = (list: string[]) => list[Math.floor(Math.random() * list.length)]!;
  const cap = (w: string) => (options.capitalize ? w : w.toLowerCase());
  const number = options.include_number ? String(10 + Math.floor(Math.random() * 90)) : "";
  return `${cap(pick(adjectives))}${options.separator}${cap(pick(nouns))}${number}`;
}

/**
 * Obviously-fake sample TOTP code: deterministic per 30-second window so
 * the popup countdown behaves like the real desktop command. NOT a real
 * TOTP computation — sample data only.
 */
export function mockTotp(itemId: string): TotpCode {
  const period = 30;
  const nowSec = Math.floor(Date.now() / 1000);
  const window = Math.floor(nowSec / period);
  let hash = 2166136261;
  for (const ch of `sample:${itemId}:${window}`) {
    hash ^= ch.charCodeAt(0);
    hash = Math.imul(hash, 16777619) >>> 0;
  }
  return {
    code: String(hash % 1_000_000).padStart(6, "0"),
    period,
    seconds_remaining: period - (nowSec % period),
  };
}
