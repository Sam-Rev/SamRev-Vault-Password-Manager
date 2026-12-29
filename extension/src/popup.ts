// Popup UI. Talks to the background service worker only — it never holds a
// vault copy and never sees a password except a generated one the user asked
// for. Fill happens ONLY on an explicit Fill click here.
//
// Sample mode (?mock=matches|locked|not-running|no-vault|no-matches|
// generator|search, or chrome APIs absent) renders fake data with a
// SAMPLE DATA badge, for screenshots and design review.

import {
  clampGeneratorOptions,
  clampPassphraseOptions,
  clampUsernameOptions,
  DEFAULT_GENERATOR,
  DEFAULT_PASSPHRASE,
  DEFAULT_USERNAME,
  formatTotpCode,
  isTotpUrgent,
  strengthLabel,
  validateGeneratorOptions,
  validatePassphraseOptions,
  validateUsernameOptions,
} from "./pure.js";
import {
  mockGenerate,
  mockPassphrase,
  mockPopupState,
  mockSearch,
  mockTotp,
  mockUsername,
  type MockState,
} from "./mock.js";
import type {
  GeneratedPassphrase,
  GeneratorOptions,
  ItemMeta,
  NativeError,
  PassphraseOptions,
  PopupState,
  SearchItem,
  TotpCode,
  UsernameOptions,
} from "./types.js";

const params = new URLSearchParams(location.search);
const mockParam = params.get("mock") as MockState | null;
const inExtension = typeof chrome !== "undefined" && !!chrome.runtime?.id;
const SAMPLE = mockParam !== null || !inExtension;
const mockState: MockState = mockParam ?? "matches";

const view = document.getElementById("view")!;
const hostLine = document.getElementById("host-line")!;
const statusDot = document.getElementById("status-dot")!;
const tabVault = document.getElementById("tab-vault")!;
const tabGenerator = document.getElementById("tab-generator")!;
if (SAMPLE) document.getElementById("sample-badge")!.hidden = false;

let currentUrl = SAMPLE ? "https://example.com/login" : "";
let currentTabId = -1;
let popupState: PopupState | null = null;
let activeTab: "vault" | "generator" = mockState === "generator" ? "generator" : "vault";
type GenTab = "password" | "passphrase" | "username";
const gentabParam = params.get("gentab");
let genTab: GenTab =
  gentabParam === "passphrase" || gentabParam === "username" ? gentabParam : "password";
let generator: GeneratorOptions = { ...DEFAULT_GENERATOR };
let passphraseOptions: PassphraseOptions = { ...DEFAULT_PASSPHRASE };
let usernameOptions: UsernameOptions = { ...DEFAULT_USERNAME };
let generatedPassword = "";
let generatedPassphrase: GeneratedPassphrase | null = null;
let generatedUsername = "";
let notice = "";
let noticeKind: "ok" | "error" = "ok";

function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] ?? c,
  );
}

async function bg<T>(message: Record<string, unknown>): Promise<T> {
  const res = (await chrome.runtime.sendMessage(message)) as
    | T
    | { error: NativeError };
  if (res && typeof res === "object" && "error" in res) {
    throw (res as { error: NativeError }).error;
  }
  return res as T;
}

/* ---------------- vault view ---------------- */

const ICONS = {
  lock: '<svg viewBox="0 0 24 24" fill="none"><rect x="5" y="10" width="14" height="10" rx="2.5" fill="currentColor"/><path d="M8.5 10V7.5a3.5 3.5 0 0 1 7 0V10" stroke="currentColor" stroke-width="2.4"/></svg>',
  off: '<svg viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="8.5" stroke="currentColor" stroke-width="2.2"/><path d="M6 6l12 12" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/></svg>',
  vault: '<svg viewBox="0 0 24 24" fill="none"><rect x="4" y="4" width="16" height="16" rx="3" stroke="currentColor" stroke-width="2.2"/><circle cx="12" cy="12" r="3.4" stroke="currentColor" stroke-width="2.2"/></svg>',
  search:
    '<svg viewBox="0 0 24 24" fill="none"><circle cx="11" cy="11" r="7" stroke="currentColor" stroke-width="2.2"/><path d="m20 20-3.8-3.8" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/></svg>',
  refresh:
    '<svg viewBox="0 0 24 24" fill="none"><path d="M21 12a9 9 0 1 1-2.6-6.4M21 3v6h-6" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  copy:
    '<svg viewBox="0 0 24 24" fill="none"><rect x="9" y="9" width="12" height="12" rx="2.5" stroke="currentColor" stroke-width="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>',
};

function stateCard(icon: string, title: string, body: string, retry = true): string {
  return `<div class="state"><div class="ic">${icon}</div><h2>${title}</h2><p>${body}</p>${
    retry ? '<button class="btn orange" id="retry">Try again</button>' : ""
  }</div>`;
}

function itemCard(item: ItemMeta, fillable: boolean, why = ""): string {
  const initial = esc((item.title.trim()[0] ?? "?").toUpperCase());
  // The live code only shows for an exact-host match: the desktop would
  // refuse a code for any other site, so never offer one there.
  const totpRow =
    fillable && item.has_totp
      ? `<div class="totp-row" data-totp-for="${esc(item.id)}">
          <span class="totp-label">2FA code</span>
          <code class="totp-code" data-totp-code>··· ···</code>
          <span class="totp-ring" aria-hidden="true"><svg viewBox="0 0 24 24">
            <circle class="totp-ring-bg" cx="12" cy="12" r="10"/>
            <circle class="totp-ring-fg" cx="12" cy="12" r="10"/>
          </svg><span class="totp-secs" data-totp-secs>–</span></span>
          <span class="totp-bar" aria-hidden="true"><span class="totp-bar-fill" data-totp-bar></span></span>
          <button type="button" class="btn small" data-totp-copy="${esc(item.id)}" title="Copy code">Copy</button>
          <button type="button" class="btn small orange" data-totp-fill="${esc(item.id)}" title="Fill the one-time-code field on this page">Fill code</button>
        </div>`
      : "";
  return `
    <div class="item-wrap">
      <div class="item${fillable ? "" : " dim"}">
        <div class="tile${fillable ? "" : " alt"}">${initial}</div>
        <div class="meta">
          <div class="title">${esc(item.title)}${item.favorite ? ' <span class="star">&#9733;</span>' : ""}</div>
          <div class="sub">${esc(item.username)}</div>
          <div class="cat">${esc(item.category || "Login")}${item.has_totp ? ' · <span class="totp-cat">2FA</span>' : ""}</div>
        </div>
        <button class="btn orange" data-fill="${esc(item.id)}" ${fillable ? "" : "disabled"}>Fill</button>
      </div>
      ${totpRow}
    </div>
    ${why ? `<p class="why">${esc(why)}</p>` : ""}`;
}

/* ---------------- live TOTP codes in the popup ---------------- */
// One 250ms ticker paints every [data-totp-for] row (ring, bar, seconds)
// and refetches from the desktop when the window rolls over. Codes live
// only in the row's dataset while the popup is open.
let totpTicker: ReturnType<typeof setInterval> | undefined;

async function loadTotpInto(row: HTMLElement): Promise<void> {
  const itemId = row.dataset.totpFor as string;
  if (row.dataset.fetching) return;
  row.dataset.fetching = "1";
  try {
    const totp: TotpCode = SAMPLE
      ? mockTotp(itemId)
      : await bg<TotpCode>({ kind: "totp_code", itemId, url: currentUrl });
    if (!row.isConnected) return;
    row.dataset.code = totp.code;
    row.dataset.period = String(totp.period || 30);
    row.dataset.expiresAt = String(Date.now() + totp.seconds_remaining * 1000);
    const codeEl = row.querySelector("[data-totp-code]");
    if (codeEl) codeEl.textContent = formatTotpCode(totp.code);
    paintTotpRow(row);
  } catch (e) {
    if (row.isConnected) {
      const codeEl = row.querySelector("[data-totp-code]");
      if (codeEl) codeEl.textContent = "unavailable";
      const err = e as NativeError;
      if (err.code === "locked") {
        // Switch to the locked screen instead of retrying the code fetch.
        popupState = { state: "locked" };
        notice = "";
        renderVault(null);
      }
    }
  } finally {
    delete row.dataset.fetching;
  }
}

function paintTotpRow(row: HTMLElement): void {
  const period = Number(row.dataset.period || 30);
  const expiresAt = Number(row.dataset.expiresAt || 0);
  if (!expiresAt) return;
  const remainingMs = expiresAt - Date.now();
  if (remainingMs <= 0) {
    void loadTotpInto(row);
    return;
  }
  const secs = Math.ceil(remainingMs / 1000);
  const fraction = Math.min(1, remainingMs / (period * 1000));
  const secsEl = row.querySelector("[data-totp-secs]");
  if (secsEl) secsEl.textContent = String(secs);
  const bar = row.querySelector<HTMLElement>("[data-totp-bar]");
  if (bar) bar.style.width = `${(fraction * 100).toFixed(1)}%`;
  const ring = row.querySelector<SVGCircleElement>(".totp-ring-fg");
  if (ring) {
    const circumference = 2 * Math.PI * 10;
    ring.style.strokeDasharray = String(circumference);
    ring.style.strokeDashoffset = String(circumference * (1 - fraction));
  }
  row.classList.toggle("totp-urgent", isTotpUrgent(secs));
}

function wireTotp(): void {
  const rows = view.querySelectorAll<HTMLElement>("[data-totp-for]");
  if (rows.length === 0) return;
  rows.forEach((row) => {
    if (!row.dataset.code) void loadTotpInto(row);
  });
  view.querySelectorAll<HTMLButtonElement>("button[data-totp-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const row = btn.closest<HTMLElement>("[data-totp-for]");
      const code = row?.dataset.code;
      if (!code) return;
      await navigator.clipboard.writeText(code).catch(() => undefined);
      const original = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(() => {
        btn.textContent = original;
      }, 1600);
      // Best effort clear, same limit as the generator copy.
      setTimeout(() => {
        if (row?.dataset.code === code) void navigator.clipboard.writeText("").catch(() => undefined);
      }, 30_000);
    });
  });
  view.querySelectorAll<HTMLButtonElement>("button[data-totp-fill]").forEach((btn) => {
    btn.addEventListener("click", () => void onFillCode(btn.dataset.totpFill ?? "", btn));
  });
  if (totpTicker === undefined) {
    totpTicker = setInterval(() => {
      document.querySelectorAll<HTMLElement>("[data-totp-for]").forEach(paintTotpRow);
    }, 250);
  }
}

async function onFillCode(itemId: string, btn: HTMLButtonElement): Promise<void> {
  if (SAMPLE) {
    notice = "Sample mode — no code was filled.";
    noticeKind = "ok";
    renderVault(null);
    return;
  }
  btn.disabled = true;
  btn.textContent = "Filling…";
  try {
    const res = await bg<{ filled: boolean }>({
      kind: "fill_code",
      itemId,
      url: currentUrl,
      tabId: currentTabId,
    });
    if (res.filled) {
      notice = "Code filled. Check the page, then continue as usual.";
      noticeKind = "ok";
      renderVault(null);
      setTimeout(() => window.close(), 900);
    } else {
      notice = "No one-time-code field found on this page — copy the code instead.";
      noticeKind = "error";
      renderVault(null);
    }
  } catch (e) {
    const err = e as NativeError;
    notice =
      err.code === "host_mismatch"
        ? "Refused: this login belongs to a different site (exact-host only)."
        : err.code === "locked"
          ? "Vault locked — unlock SamRev in the desktop app."
          : (err.message ?? "Fill code failed.");
    noticeKind = "error";
    renderVault(null);
  }
}

function renderVault(searchResults: SearchItem[] | null = null): void {
  const s = popupState;
  if (!s) {
    view.innerHTML = '<div class="loading">Talking to the SamRev desktop app…</div>';
    return;
  }
  statusDot.className =
    "dot " + (s.state === "ready" ? "on" : s.state === "locked" ? "warn" : "off");

  if (s.state === "not_running") {
    hostLine.hidden = true;
    view.innerHTML = stateCard(
      ICONS.off,
      "Desktop app not running",
      "SamRev keeps your vault in the desktop app — the extension holds no copy. Start SamRev on this PC, unlock your vault, then try again.",
    );
  } else if (s.state === "locked") {
    hostLine.hidden = true;
    view.innerHTML = stateCard(
      ICONS.lock,
      "Vault is locked",
      "Unlock SamRev in the desktop app first. While it is locked, the extension cannot see or fill any login.",
    );
  } else if (s.state === "no_vault") {
    hostLine.hidden = true;
    view.innerHTML = stateCard(
      ICONS.vault,
      "No vault yet",
      "Create your vault in the SamRev desktop app first, then come back here to autofill.",
    );
  } else if (s.state === "unsupported_page") {
    hostLine.hidden = true;
    view.innerHTML = stateCard(
      ICONS.off,
      "Nothing to fill here",
      "Autofill works on http and https pages. This page cannot receive a login.",
      false,
    );
  } else if (s.state === "error") {
    hostLine.hidden = true;
    view.innerHTML = stateCard(ICONS.off, "Something went wrong", esc(s.message));
  } else {
    hostLine.hidden = false;
    hostLine.innerHTML = `Logins for <span class="host-chip">${esc(s.host)}</span>`;
    const searchBox = `
      <label class="search">${ICONS.search}
        <input id="search" type="search" placeholder="Search your vault…" autocomplete="off">
      </label>`;
    let body = "";
    if (searchResults !== null) {
      body =
        '<div class="section">Search results</div>' +
        (searchResults.length === 0
          ? '<p class="why">No logins match that search.</p>'
          : searchResults
              .map((item) =>
                itemCard(
                  item,
                  item.matches_current_site,
                  item.matches_current_site
                    ? ""
                    : "Different site — fill is disabled. SamRev only fills the exact host a login was saved for.",
                ),
              )
              .join(""));
    } else if (s.items.length === 0) {
      body =
        '<div class="section">This site</div>' +
        stateCard(
          ICONS.vault,
          "No login saved for this site",
          "Log in as usual and SamRev will offer to save it — or search your vault above.",
          false,
        );
    } else {
      body =
        '<div class="section">This site</div>' +
        s.items.map((item) => itemCard(item, true)).join("");
    }
    view.innerHTML =
      (notice
        ? `<div class="${noticeKind === "ok" ? "ok-note" : "error-note"}">${esc(notice)}</div>`
        : "") +
      searchBox +
      body;
    wireSearch();
  }
  document.getElementById("retry")?.addEventListener("click", () => void init());
  view.querySelectorAll<HTMLButtonElement>("button[data-fill]").forEach((btn) => {
    btn.addEventListener("click", () => void onFill(btn.dataset.fill ?? "", btn));
  });
  wireTotp();
}

let searchTimer: ReturnType<typeof setTimeout> | undefined;
function wireSearch(): void {
  const input = document.getElementById("search") as HTMLInputElement | null;
  if (!input) return;
  if (SAMPLE && mockState === "search") {
    input.value = "example";
    // Rendered below by init(); keep focus out of screenshots.
    return;
  }
  input.addEventListener("input", () => {
    clearTimeout(searchTimer);
    const query = input.value.trim();
    searchTimer = setTimeout(async () => {
      if (!query) {
        renderVault(null);
        document.getElementById("search")?.focus();
        return;
      }
      try {
        const items = SAMPLE
          ? mockSearch()
          : (await bg<{ items: SearchItem[] }>({ kind: "search", query, url: currentUrl })).items;
        const value = query;
        renderVault(items);
        const again = document.getElementById("search") as HTMLInputElement | null;
        if (again) {
          again.value = value;
          again.focus();
          again.setSelectionRange(value.length, value.length);
        }
      } catch (e) {
        notice = (e as NativeError).message ?? "Search failed.";
        noticeKind = "error";
        renderVault(null);
      }
    }, 220);
  });
}

async function onFill(itemId: string, btn: HTMLButtonElement): Promise<void> {
  if (SAMPLE) {
    notice = "Sample mode — nothing was filled.";
    noticeKind = "ok";
    renderVault(null);
    return;
  }
  btn.disabled = true;
  btn.textContent = "Filling…";
  try {
    await bg({ kind: "fill", itemId, url: currentUrl, tabId: currentTabId });
    notice = "Filled. Check the page, then log in as usual.";
    noticeKind = "ok";
    renderVault(null);
    setTimeout(() => window.close(), 900);
  } catch (e) {
    const err = e as NativeError;
    notice =
      err.code === "host_mismatch"
        ? "Refused: this login belongs to a different site (exact-host only)."
        : err.code === "locked"
          ? "Vault locked — unlock SamRev in the desktop app."
          : (err.message ?? "Fill failed.");
    noticeKind = "error";
    renderVault(null);
  }
}

/* ---------------- generator view ---------------- */

/** Digits blue, symbols orange-red, letters default (passphrase/username: digits only). */
function colorCoded(value: string, type: GenTab): string {
  return [...value]
    .map((ch) => {
      if (/[0-9]/.test(ch)) return `<span class="gen-digit">${esc(ch)}</span>`;
      if (type === "password" && /[^A-Za-z0-9]/.test(ch)) {
        return `<span class="gen-symbol">${esc(ch)}</span>`;
      }
      return esc(ch);
    })
    .join("");
}

function currentGenOutput(): string {
  return genTab === "password"
    ? generatedPassword
    : genTab === "passphrase"
      ? (generatedPassphrase?.value ?? "")
      : generatedUsername;
}

function currentGenError(): string | null {
  return genTab === "password"
    ? validateGeneratorOptions(generator)
    : genTab === "passphrase"
      ? validatePassphraseOptions(passphraseOptions)
      : validateUsernameOptions(usernameOptions);
}

function genNumField(id: string, label: string, value: number, min: number, max: number, hint = ""): string {
  return `<div class="gen-field"><label for="${id}">${esc(label)}</label>
    <input type="number" id="${id}" data-gen-input min="${min}" max="${max}" step="1" inputmode="numeric"
      value="${Number.isFinite(value) ? value : ""}">
    ${hint ? `<div class="gen-hint">${esc(hint)}</div>` : ""}</div>`;
}

function genCheck(id: string, label: string, checked: boolean): string {
  return `<label class="gen-check"><input type="checkbox" id="${id}" data-gen-input ${checked ? "checked" : ""}> ${esc(label)}</label>`;
}

function genToggle(id: string, label: string, checked: boolean): string {
  return `<label class="toggle"><input type="checkbox" id="${id}" data-gen-input ${checked ? "checked" : ""}> ${esc(label)}</label>`;
}

function genSeparatorField(id: string, value: string, allowNone: boolean, allowSpace: boolean): string {
  const options: [string, string][] = [
    ["-", "- (hyphen)"],
    ["_", "_ (underscore)"],
    [".", ". (dot)"],
  ];
  if (allowSpace) options.push([" ", "Space"]);
  if (allowNone) options.push(["", "None"]);
  return `<div class="gen-field"><label for="${id}">Separator</label>
    <select id="${id}" data-gen-input>${options
      .map(([v, label]) => `<option value="${esc(v)}"${v === value ? " selected" : ""}>${esc(label)}</option>`)
      .join("")}</select></div>`;
}

function passwordOptionsHtml(): string {
  return `
    ${genNumField("gen-length", "Length", generator.length, 12, 128, "Value must be between 12 and 128.")}
    <div class="gen-include-label">Include</div>
    <div class="gen-checks">
      ${genCheck("gen-upper", "A-Z", generator.include_uppercase)}
      ${genCheck("gen-lower", "a-z", generator.include_lowercase)}
      ${genCheck("gen-numbers", "0-9", generator.include_numbers)}
      ${genCheck("gen-symbols", "!@#$%^&*", generator.include_symbols)}
    </div>
    <div class="gen-mins">
      ${genNumField("gen-min-numbers", "Minimum numbers", generator.min_numbers, 0, 128)}
      ${genNumField("gen-min-special", "Minimum special", generator.min_special, 0, 128)}
    </div>
    ${genCheck("gen-ambiguous", "Avoid ambiguous characters", generator.exclude_ambiguous)}`;
}

function passphraseOptionsHtml(): string {
  return `
    <div class="gen-two">
      ${genNumField("gen-words", "Number of words", passphraseOptions.word_count, 3, 12, "Value must be between 3 and 12.")}
      ${genSeparatorField("gen-pass-sep", passphraseOptions.separator, false, true)}
    </div>
    <div class="toggles">
      ${genToggle("gen-pass-cap", "Capitalize", passphraseOptions.capitalize)}
      ${genToggle("gen-pass-number", "Include number", passphraseOptions.include_number)}
    </div>`;
}

function usernameOptionsHtml(): string {
  const modeTabs = `<div class="tabs gen-mode" role="tablist" aria-label="Username type">
      <button type="button" data-gen-mode="word" class="${usernameOptions.mode === "word" ? "on" : ""}">Word</button>
      <button type="button" data-gen-mode="random" class="${usernameOptions.mode === "random" ? "on" : ""}">Random</button>
    </div>`;
  const body =
    usernameOptions.mode === "word"
      ? `${genSeparatorField("gen-user-sep", usernameOptions.separator, true, false)}
         <div class="toggles">
           ${genToggle("gen-user-cap", "Capitalize", usernameOptions.capitalize)}
           ${genToggle("gen-user-number", "Include number", usernameOptions.include_number)}
         </div>`
      : `${genNumField("gen-user-len", "Length", usernameOptions.length, 8, 32, "Value must be between 8 and 32. Lowercase letters and digits.")}`;
  return `${modeTabs}${body}
    <p class="note">Usernames are not checked for uniqueness — the site decides if it is available.</p>`;
}

function renderGenerator(): void {
  statusDot.className =
    "dot " + (popupState?.state === "ready" ? "on" : popupState?.state === "locked" ? "warn" : "off");
  hostLine.hidden = true;
  const output = currentGenOutput();
  const error = currentGenError();
  const title =
    genTab === "password" ? "Password generator" : genTab === "passphrase" ? "Passphrase generator" : "Username generator";
  const subline =
    genTab === "password"
      ? output
        ? `<span class="strength">${esc(strengthLabel(output))}</span>`
        : ""
      : genTab === "passphrase"
        ? `<span class="gen-entropy">≈ ${(
            generatedPassphrase?.entropy_bits ??
            passphraseOptions.word_count * Math.log2(7776) +
              (passphraseOptions.include_number ? Math.log2(10) : 0)
          ).toFixed(1)} bits of entropy · EFF wordlist, 7,776 words</span>`
        : `<span class="gen-entropy">No uniqueness guarantee</span>`;
  const tabs: [GenTab, string][] = [
    ["password", "Password"],
    ["passphrase", "Passphrase"],
    ["username", "Username"],
  ];
  view.innerHTML = `
    ${notice ? `<div class="${noticeKind === "ok" ? "ok-note" : "error-note"}">${esc(notice)}</div>` : ""}
    <div class="tabs gen-subtabs" role="tablist" aria-label="Generator type">
      ${tabs.map(([id, label]) => `<button type="button" role="tab" data-gen-tab="${id}" class="${genTab === id ? "on" : ""}" aria-selected="${genTab === id}">${label}</button>`).join("")}
    </div>
    <div class="gen-card">
      <h3>${title}</h3>
      <p class="hint">Made locally by the desktop app. Nothing leaves this PC.</p>
      <div class="genout genout-flex">
        <code id="genout">${output ? colorCoded(output, genTab) : "Press generate"}</code>
        <span class="genout-actions">
          <button type="button" class="iconbtn" id="gen-refresh" title="Generate a new one" aria-label="Generate a new ${genTab}" ${error ? "disabled" : ""}>${ICONS.refresh}</button>
          <button type="button" class="iconbtn" id="copy-btn" title="Copy" aria-label="Copy generated ${genTab}" ${output ? "" : "disabled"}>${ICONS.copy}</button>
        </span>
      </div>
      <div class="gen-subline">${subline}</div>
      ${genTab === "password" ? passwordOptionsHtml() : genTab === "passphrase" ? passphraseOptionsHtml() : usernameOptionsHtml()}
      <div class="gen-error" id="gen-error" role="alert" ${error ? "" : "hidden"}>${esc(error ?? "")}</div>
      <div class="genrow">
        <button class="btn orange" id="gen-btn" ${error ? "disabled" : ""}>Generate</button>
      </div>
      <p class="note">Copy tries to clear the clipboard after 30 seconds — keep this popup open for that to work.</p>
    </div>`;

  const num = (id: string): number => {
    const el = document.getElementById(id) as HTMLInputElement | null;
    return !el || el.value === "" ? Number.NaN : Number(el.value);
  };
  const checked = (id: string): boolean =>
    (document.getElementById(id) as HTMLInputElement | null)?.checked ?? false;
  const selected = (id: string): string =>
    (document.getElementById(id) as HTMLSelectElement | null)?.value ?? "-";

  const readOptions = (): void => {
    if (genTab === "password") {
      generator = {
        length: num("gen-length"),
        include_uppercase: checked("gen-upper"),
        include_lowercase: checked("gen-lower"),
        include_numbers: checked("gen-numbers"),
        include_symbols: checked("gen-symbols"),
        min_numbers: num("gen-min-numbers"),
        min_special: num("gen-min-special"),
        exclude_ambiguous: checked("gen-ambiguous"),
      };
    } else if (genTab === "passphrase") {
      passphraseOptions = {
        word_count: num("gen-words"),
        separator: selected("gen-pass-sep") as PassphraseOptions["separator"],
        capitalize: checked("gen-pass-cap"),
        include_number: checked("gen-pass-number"),
      };
    } else if (usernameOptions.mode === "word") {
      usernameOptions = {
        ...usernameOptions,
        separator: selected("gen-user-sep") as UsernameOptions["separator"],
        capitalize: checked("gen-user-cap"),
        include_number: checked("gen-user-number"),
      };
    } else {
      usernameOptions = { ...usernameOptions, length: num("gen-user-len") };
    }
  };

  const syncValidation = (): void => {
    const err = currentGenError();
    const box = document.getElementById("gen-error");
    if (box) {
      box.hidden = !err;
      box.textContent = err ?? "";
    }
    for (const id of ["gen-btn", "gen-refresh"]) {
      const btn = document.getElementById(id) as HTMLButtonElement | null;
      if (btn) btn.disabled = !!err;
    }
  };

  view.querySelectorAll("[data-gen-input]").forEach((input) => {
    input.addEventListener("input", () => {
      readOptions();
      syncValidation();
      if (!currentGenError()) void saveGeneratorSettings();
    });
    input.addEventListener("change", () => {
      readOptions();
      syncValidation();
      if (!currentGenError()) void saveGeneratorSettings();
    });
  });
  view.querySelectorAll<HTMLButtonElement>("[data-gen-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      genTab = btn.dataset.genTab as GenTab;
      notice = "";
      renderGenerator();
      maybeAutoGenerate();
    });
  });
  view.querySelectorAll<HTMLButtonElement>("[data-gen-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      usernameOptions = { ...usernameOptions, mode: btn.dataset.genMode as UsernameOptions["mode"] };
      void saveGeneratorSettings();
      renderGenerator();
    });
  });
  document.getElementById("gen-btn")?.addEventListener("click", () => {
    readOptions();
    void generateCurrent();
  });
  document.getElementById("gen-refresh")?.addEventListener("click", () => {
    readOptions();
    void generateCurrent();
  });
  document.getElementById("copy-btn")?.addEventListener("click", async () => {
    const value = currentGenOutput();
    if (!value) return;
    await navigator.clipboard.writeText(value);
    notice = SAMPLE ? "Sample copied." : "Copied. Clearing in 30 seconds if the popup stays open.";
    noticeKind = "ok";
    renderGenerator();
    setTimeout(() => {
      // Best effort only: the popup (and this timer) dies when it closes,
      // and the clipboard API cannot read back what is currently there.
      if (currentGenOutput() === value) void navigator.clipboard.writeText("");
    }, 30_000);
  });
}

async function generateCurrent(): Promise<void> {
  if (currentGenError()) {
    renderGenerator(); // shows the inline error; never generate invalid options
    return;
  }
  void saveGeneratorSettings();
  notice = "";
  try {
    if (genTab === "password") {
      generatedPassword = SAMPLE
        ? mockGenerate(generator)
        : (await bg<{ password: string }>({ kind: "generate", options: generator })).password;
    } else if (genTab === "passphrase") {
      generatedPassphrase = SAMPLE
        ? mockPassphrase(passphraseOptions)
        : await bg<GeneratedPassphrase>({ kind: "generate_passphrase", options: passphraseOptions });
    } else {
      generatedUsername = SAMPLE
        ? mockUsername(usernameOptions)
        : (await bg<{ username: string }>({ kind: "generate_username", options: usernameOptions }))
            .username;
    }
  } catch (e) {
    const err = e as NativeError;
    notice =
      err.code === "desktop_not_running"
        ? "Desktop app not running — start SamRev to generate."
        : err.code === "locked"
          ? "Vault is locked — unlock SamRev in the desktop app first."
          : (err.message ?? "Generator failed.");
    noticeKind = "error";
    if (genTab === "password") generatedPassword = "";
    else if (genTab === "passphrase") generatedPassphrase = null;
    else generatedUsername = "";
  }
  renderGenerator();
}

/** First visit to a generator tab generates once (sample or unlocked vault). */
function maybeAutoGenerate(): void {
  if (currentGenOutput() || currentGenError()) return;
  if (!SAMPLE && popupState?.state !== "ready") return;
  void generateCurrent();
}

/* ---------------- settings: generator options ONLY ---------------- */

async function loadGeneratorSettings(): Promise<void> {
  if (!inExtension || SAMPLE) return;
  try {
    const stored = await chrome.storage.local.get([
      "generator",
      "passphraseGenerator",
      "usernameGenerator",
    ]);
    generator = clampGeneratorOptions((stored.generator as Partial<GeneratorOptions>) ?? {});
    passphraseOptions = clampPassphraseOptions(
      (stored.passphraseGenerator as Partial<PassphraseOptions>) ?? {},
    );
    usernameOptions = clampUsernameOptions(
      (stored.usernameGenerator as Partial<UsernameOptions>) ?? {},
    );
  } catch {
    generator = { ...DEFAULT_GENERATOR };
    passphraseOptions = { ...DEFAULT_PASSPHRASE };
    usernameOptions = { ...DEFAULT_USERNAME };
  }
}

async function saveGeneratorSettings(): Promise<void> {
  if (!inExtension || SAMPLE) return;
  // Settings only. Generated values and history are never written to storage.
  await chrome.storage.local
    .set({
      generator,
      passphraseGenerator: passphraseOptions,
      usernameGenerator: usernameOptions,
    })
    .catch(() => undefined);
}

/* ---------------- init / tabs ---------------- */

function render(): void {
  tabVault.classList.toggle("on", activeTab === "vault");
  tabGenerator.classList.toggle("on", activeTab === "generator");
  if (activeTab === "generator") renderGenerator();
  else renderVault(SAMPLE && mockState === "search" ? mockSearch() : null);
}

tabVault.addEventListener("click", () => {
  activeTab = "vault";
  notice = "";
  render();
});
tabGenerator.addEventListener("click", () => {
  activeTab = "generator";
  notice = "";
  render();
  maybeAutoGenerate();
});

async function init(): Promise<void> {
  notice = "";
  await loadGeneratorSettings();
  if (SAMPLE) {
    popupState = mockPopupState(mockState);
    if (mockState === "generator") {
      generatedPassword = mockGenerate(generator);
      generatedPassphrase = mockPassphrase(passphraseOptions);
      generatedUsername = mockUsername(usernameOptions);
    }
    render();
    return;
  }
  popupState = null;
  render();
  // activeTab: clicking the toolbar button grants access to this tab's URL.
  // No "tabs" permission needed.
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTabId = tab?.id ?? -1;
  currentUrl = tab?.url ?? "";
  try {
    popupState = await bg<PopupState>({ kind: "popup_init", url: currentUrl });
  } catch (e) {
    popupState = { state: "error", message: (e as NativeError).message ?? "Failed." };
  }
  render();
}

void init();
