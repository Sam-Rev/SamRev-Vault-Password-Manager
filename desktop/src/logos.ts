// Bundled local issuer logos for the Authenticator tab.
//
// Privacy rule: logos are matched locally from this bundled set by
// issuer name and are NEVER fetched from the network — fetching a
// favicon would reveal which services the user has accounts with.
// The marks are simplified inline SVG approximations drawn locally
// (same approach as the approved preview), not downloaded brand
// assets. Unknown issuers get a colored initials tile; a custom
// uploaded logo (stored in the encrypted vault) wins over both.

export interface IssuerLogo {
  bg: string;
  svg: string;
}

/** Simple letter mark on a transparent tile (bg carries the color). */
function letter(text: string, color: string, size = 14): string {
  return `<svg viewBox="0 0 24 24" aria-hidden="true"><text x="12" y="${12 + size * 0.36}" text-anchor="middle" font-size="${size}" font-weight="800" fill="${color}" font-family="Arial, sans-serif">${text}</text></svg>`;
}

function mark(bg: string, svg: string): IssuerLogo {
  return { bg, svg };
}

// Keyed by normalized issuer word (lowercase, alphanumeric only).
// Aliases point at the same mark.
const LOGOS: Record<string, IssuerLogo> = {
  google: mark(
    "#f5f2ee",
    `<svg viewBox="0 0 24 24" aria-hidden="true"><path fill="#4285F4" d="M23.5 12.3c0-.9-.1-1.5-.3-2.2H12v4.3h6.5c-.1 1.1-.8 2.7-2.4 3.8l3.7 2.9c2.3-2.1 3.7-5.1 3.7-8.8z"/><path fill="#34A853" d="M12 24c3.2 0 5.9-1.1 7.9-2.9l-3.7-2.9c-1 .7-2.4 1.2-4.2 1.2-3.2 0-5.9-2.1-6.8-5L1.3 17.2C3.3 21.2 7.3 24 12 24z"/><path fill="#FBBC05" d="M5.2 14.4c-.2-.7-.4-1.5-.4-2.4s.1-1.7.4-2.4L1.3 6.8C.5 8.4 0 10.1 0 12s.5 3.6 1.3 5.2l3.9-2.8z"/><path fill="#EA4335" d="M12 4.7c1.8 0 3 .8 3.7 1.4l3.3-3.2C17.9 1.1 15.2 0 12 0 7.3 0 3.3 2.8 1.3 6.8l3.9 2.8c.9-2.9 3.6-4.9 6.8-4.9z"/></svg>`,
  ),
  claude: mark(
    "#2a1c14",
    `<svg viewBox="0 0 24 24" fill="#D97757" aria-hidden="true">${Array.from({ length: 12 }, (_, i) => `<rect x="11" y="1.5" width="2" height="7" rx="1" transform="rotate(${i * 30} 12 12)"/>`).join("")}</svg>`,
  ),
  anthropic: mark(
    "#2a1c14",
    `<svg viewBox="0 0 24 24" fill="#D97757" aria-hidden="true">${Array.from({ length: 12 }, (_, i) => `<rect x="11" y="1.5" width="2" height="7" rx="1" transform="rotate(${i * 30} 12 12)"/>`).join("")}</svg>`,
  ),
  openai: mark("#101010", letter("AI", "#f5f2ee", 11)),
  chatgpt: mark("#0e3b33", letter("AI", "#a7f0d1", 11)),
  paypal: mark(
    "#e8f2fb",
    `<svg viewBox="0 0 24 24" aria-hidden="true"><path fill="#009CDE" d="M7 21 8.6 4.2c.1-.7.7-1.2 1.4-1.2h4.6c3.4 0 5.6 2.1 5.2 5.3-.4 3.5-2.9 5.5-6.4 5.5H10l-.7 6.2c-.1.6-.6 1-1.2 1H7z"/><path fill="#012169" opacity=".85" d="M5.4 21.6 7 5.4c.1-.7.7-1.2 1.4-1.2h4.3c3.2 0 5.2 1.9 4.9 4.9-.3 3.3-2.7 5.2-6 5.2H9.4L8.8 20.6c-.1.6-.6 1-1.2 1H5.4z" transform="translate(-1.6 -1.2) scale(.92)"/></svg>`,
  ),
  github: mark(
    "#1b1b1b",
    `<svg viewBox="0 0 24 24" fill="#f5f2ee" aria-hidden="true"><path d="M12 .5A11.5 11.5 0 0 0 .5 12c0 5.1 3.3 9.4 7.9 10.9.6.1.8-.2.8-.6v-2c-3.2.7-3.9-1.4-3.9-1.4-.5-1.3-1.3-1.7-1.3-1.7-1-.7.1-.7.1-.7 1.2.1 1.8 1.2 1.8 1.2 1 1.8 2.8 1.3 3.4 1 .1-.8.4-1.3.7-1.6-2.6-.3-5.3-1.3-5.3-5.7 0-1.3.4-2.3 1.2-3.1-.1-.3-.5-1.5.1-3.1 0 0 1-.3 3.2 1.2a11 11 0 0 1 5.8 0c2.2-1.5 3.2-1.2 3.2-1.2.6 1.6.2 2.8.1 3.1.7.8 1.2 1.8 1.2 3.1 0 4.4-2.7 5.4-5.3 1.3.4.4.8 1.1.8 2.3v3.4c0 .3.2.7.8.6A11.5 11.5 0 0 0 23.5 12 11.5 11.5 0 0 0 12 .5z" transform="scale(.96) translate(.5 .5)"/></svg>`,
  ),
  gitlab: mark(
    "#2a1608",
    `<svg viewBox="0 0 24 24" aria-hidden="true"><path fill="#FC6D26" d="M12 21.5 4.6 9.8a.8.8 0 0 1 .3-1L6.8 7 8.7 2.6a.7.7 0 0 1 1.3 0L12 7l2-4.4a.7.7 0 0 1 1.3 0L17.2 7l1.9 1.8a.8.8 0 0 1 .3 1z"/></svg>`,
  ),
  cloudflare: mark(
    "#2c1c0e",
    `<svg viewBox="0 0 24 24" aria-hidden="true"><path fill="#F6821F" d="M21.6 16.5c-.5 2-2 3.4-4 3.7H6.9a4.6 4.6 0 0 1-.8-9.1 6.8 6.8 0 0 1 13.2-1.6c1.9.4 3 2.2 2.6 4.2l-.3 2.8z"/><path fill="#FBAD41" d="M21.9 13.7c.4-2-.7-3.8-2.6-4.2a6.8 6.8 0 0 0-6.4-4.4l2.4 5.1c.2.5.7.8 1.2.8h4.1c.8 0 1.4.7 1.3 1.5v1.2z"/></svg>`,
  ),
  discord: mark(
    "#5865F2",
    `<svg viewBox="0 0 24 24" fill="#fff" aria-hidden="true"><path d="M18.6 5.3A16 16 0 0 0 14.6 4l-.2.4a13 13 0 0 1 3.6 1.8 12.6 12.6 0 0 0-11.6 0A13 13 0 0 1 10 4.4L9.8 4a16 16 0 0 0-4 1.3C3.2 9.2 2.6 13 2.9 16.7a16 16 0 0 0 4.9 2.5l.8-1.3a10 10 0 0 1-1.6-.8l.4-.3a11.5 11.5 0 0 0 9.6 0l.4.3c-.5.3-1 .6-1.6.8l.8 1.3a16 16 0 0 0 4.9-2.5c.4-4.3-.7-8-2.9-11.4zM8.7 14.9c-.8 0-1.4-.7-1.4-1.6s.6-1.6 1.4-1.6 1.4.7 1.4 1.6-.6 1.6-1.4 1.6zm6.6 0c-.8 0-1.4-.7-1.4-1.6s.6-1.6 1.4-1.6 1.4.7 1.4 1.6-.6 1.6-1.4 1.6z"/></svg>`,
  ),
  microsoft: mark(
    "#f5f2ee",
    `<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="2" width="9.5" height="9.5" fill="#F25022"/><rect x="12.5" y="2" width="9.5" height="9.5" fill="#7FBA00"/><rect x="2" y="12.5" width="9.5" height="9.5" fill="#00A4EF"/><rect x="12.5" y="12.5" width="9.5" height="9.5" fill="#FFB900"/></svg>`,
  ),
  amazon: mark(
    "#232F3E",
    `<svg viewBox="0 0 24 24" aria-hidden="true"><text x="12" y="15.5" text-anchor="middle" font-size="15" font-weight="800" fill="#f5f2ee" font-family="Arial, sans-serif">a</text><path d="M4 18.5c4.5 2.6 11 2.6 15.5-.4" stroke="#FF9900" stroke-width="1.9" fill="none" stroke-linecap="round"/><path d="M17.8 16.6l2 .9-1.2 1.9" stroke="#FF9900" stroke-width="1.9" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  ),
  aws: mark("#232F3E", letter("aws", "#FF9900", 10)),
  facebook: mark(
    "#1877F2",
    `<svg viewBox="0 0 24 24" fill="#fff" aria-hidden="true"><path d="M13.5 21v-7h2.4l.4-3h-2.8V9.1c0-.9.3-1.5 1.6-1.5h1.4V4.9c-.3 0-1.1-.1-2.1-.1-2.1 0-3.6 1.3-3.6 3.7V11H8.3v3h2.5v7h2.7z"/></svg>`,
  ),
  meta: mark("#0a2a5e", letter("∞", "#8fc0ff", 16)),
  instagram: mark(
    "#1b1b1b",
    `<svg viewBox="0 0 24 24" aria-hidden="true"><defs><linearGradient id="samrev-igg" x1="0" y1="1" x2="1" y2="0"><stop offset="0" stop-color="#FEDA75"/><stop offset=".5" stop-color="#D62976"/><stop offset="1" stop-color="#4F5BD5"/></linearGradient></defs><rect x="2.5" y="2.5" width="19" height="19" rx="5.5" fill="none" stroke="url(#samrev-igg)" stroke-width="2.2"/><circle cx="12" cy="12" r="4.4" fill="none" stroke="url(#samrev-igg)" stroke-width="2.2"/><circle cx="17.4" cy="6.6" r="1.5" fill="#D62976"/></svg>`,
  ),
  binance: mark(
    "#1E2329",
    `<svg viewBox="0 0 24 24" fill="#F0B90B" aria-hidden="true"><path d="M12 2l3 3-3 3-3-3zM5 9l3 3-3 3-3-3zM19 9l3 3-3 3-3-3zM12 16l3 3-3 3-3-3zM12 9.2 14.8 12 12 14.8 9.2 12z"/></svg>`,
  ),
  proton: mark(
    "#1c1830",
    `<svg viewBox="0 0 24 24" aria-hidden="true"><path fill="#8A6CFF" d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5z"/><path fill="#fff" d="M9.5 17.5v-11h3.4c2 0 3.4 1.3 3.4 3.1s-1.4 3.1-3.4 3.1h-1.2v4.8zm2.2-6.6h1c.8 0 1.3-.5 1.3-1.3s-.5-1.3-1.3-1.3h-1z"/></svg>`,
  ),
  apple: mark(
    "#1b1b1b",
    `<svg viewBox="0 0 24 24" fill="#f5f2ee" aria-hidden="true"><path d="M16.7 12.8c0-2.4 2-3.6 2.1-3.7-1.1-1.7-2.9-1.9-3.5-1.9-1.5-.2-2.9.9-3.7.9-.8 0-1.9-.9-3.2-.9-1.6 0-3.1 1-4 2.4-1.7 2.9-.4 7.3 1.2 9.7.8 1.2 1.8 2.5 3 2.4 1.2 0 1.7-.8 3.1-.8s1.9.8 3.2.8c1.3 0 2.2-1.2 3-2.4.9-1.4 1.3-2.7 1.3-2.8-.1 0-2.6-1-2.5-3.7zM14.2 5.4c.7-.8 1.1-1.9 1-3-1 0-2.1.6-2.8 1.4-.6.7-1.2 1.9-1 3 1 .1 2.1-.6 2.8-1.4z"/></svg>`,
  ),
  telegram: mark(
    "#229ED9",
    `<svg viewBox="0 0 24 24" fill="#fff" aria-hidden="true"><path d="M21.9 4.6 18.8 19.3c-.2 1-.8 1.3-1.7.8l-4.7-3.5-2.3 2.2c-.3.3-.5.5-1 .5l.4-4.8 8.7-7.9c.4-.3-.1-.5-.6-.2L6.8 13.2 2.2 11.7c-1-.3-1-1 .2-1.5l18-6.9c.8-.3 1.6.2 1.5 1.3z"/></svg>`,
  ),
  whatsapp: mark("#0e2e1f", letter("W", "#57d977", 14)),
  twitter: mark("#101010", letter("𝕏", "#f5f2ee", 13)),
  x: mark("#101010", letter("𝕏", "#f5f2ee", 13)),
  linkedin: mark("#0A66C2", letter("in", "#fff", 11)),
  youtube: mark(
    "#2a0e0e",
    `<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="5" width="20" height="14" rx="4" fill="#FF0000"/><path d="M10 9.2v5.6L15.2 12z" fill="#fff"/></svg>`,
  ),
  gmail: mark(
    "#f5f2ee",
    `<svg viewBox="0 0 24 24" aria-hidden="true"><path fill="#EA4335" d="M3 6.5v11A1.5 1.5 0 0 0 4.5 19H7V9.4L3 6.5z"/><path fill="#FBBC05" d="M21 6.5v11a1.5 1.5 0 0 1-1.5 1.5H17V9.4l4-2.9z"/><path fill="#34A853" d="M17 19h-2.5v-7.6L12 13.3l-2.5-1.9V19H7V9.4l5 3.7 5-3.7z" transform="translate(0 -1)"/><path fill="#4285F4" d="M17 5.6 12 9.3 7 5.6A2 2 0 0 1 8.2 5h7.6A2 2 0 0 1 17 5.6z" transform="translate(0 1.4)"/></svg>`,
  ),
  dropbox: mark("#0a2a5e", letter("◆", "#8fc0ff", 13)),
  spotify: mark(
    "#0e2e1f",
    `<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10" fill="#1DB954"/><path d="M7 9.6c3.2-1 6.8-.7 9.6.9M7.4 12.6c2.7-.8 5.7-.5 8.1.8M7.8 15.3c2.2-.6 4.5-.4 6.5.7" stroke="#0e2e1f" stroke-width="1.7" fill="none" stroke-linecap="round"/></svg>`,
  ),
  netflix: mark("#1b0505", letter("N", "#E50914", 15)),
  steam: mark("#171a21", letter("S", "#c7d5e0", 14)),
  twitch: mark("#2a1a4e", letter("T", "#bf94ff", 14)),
  reddit: mark("#2a1408", letter("◍", "#FF4500", 14)),
  slack: mark("#2a1020", letter("#", "#e8b4d8", 14)),
  zoom: mark("#0a2a5e", letter("Z", "#8fc0ff", 14)),
  adobe: mark("#2a0505", letter("A", "#ff6a4d", 14)),
  notion: mark("#f5f2ee", letter("N", "#111", 14)),
  figma: mark("#1b1b1b", letter("F", "#a259ff", 14)),
  vercel: mark(
    "#101010",
    `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 4 22 20H2z" fill="#f5f2ee"/></svg>`,
  ),
  netlify: mark("#0a2e2e", letter("N", "#57d9c9", 14)),
  supabase: mark("#0e2e1f", letter("S", "#57d977", 14)),
  firebase: mark("#2a1c08", letter("F", "#FFCA28", 14)),
  azure: mark("#0a2a5e", letter("A", "#8fc0ff", 14)),
  digitalocean: mark("#0a2a5e", letter("DO", "#8fc0ff", 10)),
  hetzner: mark("#2a0e0e", letter("H", "#ff6a4d", 14)),
  wordpress: mark("#12262e", letter("W", "#8fd0e8", 14)),
  shopify: mark("#12260e", letter("S", "#95bf47", 14)),
  stripe: mark("#2a2a6e", letter("S", "#b8b8ff", 14)),
  wise: mark("#0e2e1f", letter("W", "#9fe870", 14)),
  revolut: mark("#101010", letter("R", "#f5f2ee", 14)),
  coinbase: mark("#0a1e5e", letter("C", "#8fb0ff", 14)),
  kraken: mark("#2a1a4e", letter("K", "#bf94ff", 14)),
  okx: mark("#101010", letter("OKX", "#f5f2ee", 9)),
  bybit: mark("#2a2408", letter("B", "#f7d154", 14)),
  kucoin: mark("#0e2e24", letter("K", "#57d9a9", 14)),
  tiktok: mark("#101010", letter("♪", "#f5f2ee", 14)),
  snapchat: mark("#2a2a08", letter("S", "#f7f154", 14)),
  pinterest: mark("#2a0505", letter("P", "#ff6a7a", 14)),
  uber: mark("#101010", letter("U", "#f5f2ee", 14)),
  airbnb: mark("#2a0e14", letter("A", "#ff8a9a", 14)),
  ebay: mark("#f5f2ee", letter("e", "#e53238", 14)),
  aliexpress: mark("#2a0e08", letter("A", "#ff7a4d", 14)),
  samsung: mark("#0a1e5e", letter("S", "#8fb0ff", 14)),
  docker: mark("#0a2a5e", letter("D", "#8fc0ff", 14)),
  npm: mark("#2a0505", letter("npm", "#ff6a6a", 9)),
  atlassian: mark("#0a2a5e", letter("A", "#8fc0ff", 14)),
  jira: mark("#0a2a5e", letter("J", "#8fc0ff", 14)),
  bitbucket: mark("#0a2a5e", letter("B", "#8fc0ff", 14)),
  outlook: mark("#0a2a5e", letter("O", "#8fc0ff", 14)),
  hotmail: mark("#0a2a5e", letter("H", "#8fc0ff", 14)),
  yahoo: mark("#2a0e4e", letter("Y!", "#c9a7ff", 12)),
  icloud: mark("#12262e", letter("☁", "#8fd0e8", 13)),
  bitwarden: mark("#12262e", letter("B", "#8fd0e8", 14)),
  onepassword: mark("#0a2a5e", letter("1", "#8fc0ff", 14)),
  lastpass: mark("#2a0505", letter("L", "#ff6a6a", 14)),
  authy: mark("#2a0e0e", letter("A", "#ff8a7a", 14)),
  metamask: mark("#2a1c08", letter("M", "#f6851b", 14)),
  ledger: mark("#101010", letter("L", "#f5f2ee", 14)),
  trezor: mark("#0e2e1f", letter("T", "#57d977", 14)),
};

// Aliases that are not single issuer words.
const ALIASES: Record<string, string> = {
  protonmail: "proton",
  protonvpn: "proton",
  googlemail: "gmail",
  microsoftaccount: "microsoft",
  amazonaws: "aws",
  amazonwebservices: "aws",
  binanceus: "binance",
  coinbasepro: "coinbase",
  facebookmeta: "facebook",
  metaquest: "meta",
  xcom: "x",
  twitterx: "x",
  appleid: "apple",
  icloudmail: "icloud",
  digitaloceancloud: "digitalocean",
};

/** Normalize one issuer word for matching: lowercase alphanumeric. */
function normalizeWord(word: string): string {
  return word.toLowerCase().replace(/[^a-z0-9]/g, "");
}

/**
 * Bundled logo for an issuer, or null for the initials fallback.
 * Matching is whole-word ("Google Workspace" -> google) plus a small
 * alias table, so "MetaMask" never matches "meta" by substring.
 */
export function issuerLogo(issuer: string): IssuerLogo | null {
  const words = issuer.split(/[^A-Za-z0-9]+/).map(normalizeWord).filter(Boolean);
  const joined = words.join("");
  if (ALIASES[joined] && LOGOS[ALIASES[joined]]) return LOGOS[ALIASES[joined]];
  if (LOGOS[joined]) return LOGOS[joined];
  for (const word of words) {
    if (LOGOS[word]) return LOGOS[word];
    if (ALIASES[word] && LOGOS[ALIASES[word]]) return LOGOS[ALIASES[word]];
  }
  return null;
}

const INITIALS_PALETTE = [
  "#3a2410", "#12351f", "#14263d", "#3d1410", "#2a1a4e",
  "#0e2e2e", "#3d2408", "#2a1020", "#12262e", "#26221f",
];
const INITIALS_TEXT = [
  "#ffb37a", "#6fe08c", "#8fc0ff", "#ff9a86", "#bf94ff",
  "#57d9c9", "#ffd9a0", "#e8b4d8", "#8fd0e8", "#f5f2ee",
];

/** Colored initials fallback for unknown issuers (deterministic). */
export function issuerInitials(issuer: string): { bg: string; color: string; initials: string } {
  const words = issuer.trim().split(/\s+/).filter(Boolean);
  const initials = (words.slice(0, 2).map((w) => w[0]).join("") || "?").toUpperCase();
  let hash = 0;
  for (const ch of issuer.toLowerCase()) hash = (hash * 31 + ch.charCodeAt(0)) >>> 0;
  const idx = hash % INITIALS_PALETTE.length;
  return { bg: INITIALS_PALETTE[idx], color: INITIALS_TEXT[idx], initials };
}
