// Background service worker.
//
// Owns the native-messaging port to the desktop app and the short-lived,
// memory-only cache of credentials captured at login submit. Holds NO vault
// copy and writes NO passwords to extension storage — ever. Autofill happens
// only after an explicit Fill click in the popup; the desktop re-validates
// host matching before releasing a password.

import {
  CAPTURE_TTL_MS,
  captureKey,
  hostOf,
  isDuplicateCapture,
  isExpired,
  promptDecision,
} from "./pure.js";
import {
  NATIVE_HOST,
  type BgRequest,
  type CheckLoginResult,
  type GeneratorOptions,
  type GeneratedPassphrase,
  type ItemMeta,
  type NativeError,
  type PassphraseOptions,
  type PopupState,
  type PromptInfo,
  type SearchItem,
  type TotpCode,
  type UsernameOptions,
  type VaultStatus,
} from "./types.js";

/* ---------------- Native port: connect, correlate, reconnect ---------------- */

interface Pending {
  resolve: (result: unknown) => void;
  reject: (err: NativeError) => void;
  timer: ReturnType<typeof setTimeout>;
}

let port: chrome.runtime.Port | null = null;
let nextId = 1;
const pending = new Map<number, Pending>();
const REQUEST_TIMEOUT_MS = 8000;

function failAllPending(err: NativeError): void {
  for (const [, p] of pending) {
    clearTimeout(p.timer);
    p.reject(err);
  }
  pending.clear();
}

function ensurePort(): chrome.runtime.Port {
  if (port) return port;
  const p = chrome.runtime.connectNative(NATIVE_HOST);
  port = p;
  p.onMessage.addListener((msg: unknown) => {
    const m = msg as { id?: number; ok?: boolean; result?: unknown; error?: NativeError };
    if (typeof m.id !== "number") return;
    const entry = pending.get(m.id);
    if (!entry) return;
    pending.delete(m.id);
    clearTimeout(entry.timer);
    if (m.ok) entry.resolve(m.result);
    else {
      entry.reject(
        m.error ?? { code: "internal", message: "Desktop returned an error." },
      );
    }
  });
  p.onDisconnect.addListener(() => {
    // Host exited or was never installed. Drop the port; the next request
    // reconnects lazily (no reconnect loop hammering a missing host).
    if (port === p) port = null;
    const lastError = chrome.runtime.lastError?.message ?? "";
    failAllPending({
      code: "desktop_not_running",
      message: lastError || "SamRev desktop is not running.",
    });
  });
  return p;
}

function nativeCall<T>(type: string, params: Record<string, unknown> = {}): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let p: chrome.runtime.Port;
    try {
      p = ensurePort();
    } catch {
      reject({ code: "desktop_not_running", message: "SamRev desktop is not running." } satisfies NativeError);
      return;
    }
    const id = nextId++;
    const timer = setTimeout(() => {
      pending.delete(id);
      reject({ code: "internal", message: "Desktop did not answer in time." } satisfies NativeError);
    }, REQUEST_TIMEOUT_MS);
    pending.set(id, {
      resolve: (r) => resolve(r as T),
      reject,
      timer,
    });
    try {
      p.postMessage({ type, ...params, id }); // id last: params can never overwrite correlation
    } catch {
      pending.delete(id);
      clearTimeout(timer);
      if (port === p) port = null;
      reject({ code: "desktop_not_running", message: "SamRev desktop is not running." } satisfies NativeError);
    }
  });
}

function asNativeError(e: unknown): NativeError {
  const err = e as Partial<NativeError>;
  return {
    code: err.code ?? "internal",
    message: err.message ?? "Something went wrong talking to the desktop app.",
  };
}

/* ---------------- Captured credentials: memory only, ~2 minutes ---------------- */

interface Captured {
  host: string;
  url: string;
  title: string;
  username: string;
  password: string;
  capturedAt: number;
  /** Set once check_login says new/changed; null while undecided/same. */
  prompt: PromptInfo | null;
  itemId: string | null;
}

const capturedByKey = new Map<string, Captured>();
const lastCaptureAt = new Map<string, number>();
/** host+username dismissed this browser session — memory only, no nagging. */
const dismissed = new Set<string>();

function sweepCaptured(now = Date.now()): void {
  for (const [key, c] of capturedByKey) {
    if (isExpired(c.capturedAt, now)) capturedByKey.delete(key);
  }
}

function findCapturedForHost(host: string): Captured | null {
  sweepCaptured();
  for (const c of capturedByKey.values()) {
    if (c.host === host && c.prompt) return c;
  }
  return null;
}

/* ---------------- Popup flows ---------------- */

async function popupInit(url: string): Promise<PopupState> {
  let status: VaultStatus;
  try {
    status = await nativeCall<VaultStatus>("status");
  } catch (e) {
    const err = asNativeError(e);
    if (err.code === "desktop_not_running") return { state: "not_running" };
    return { state: "error", message: err.message };
  }
  if (!status.running) return { state: "not_running" };
  if (!status.exists) return { state: "no_vault" };
  if (status.locked) return { state: "locked" };

  const host = hostOf(url);
  if (!host) return { state: "unsupported_page" };
  try {
    const res = await nativeCall<{ host: string; items: ItemMeta[] }>("matches_for_url", { url });
    return { state: "ready", host: res.host || host, items: res.items };
  } catch (e) {
    const err = asNativeError(e);
    if (err.code === "locked") return { state: "locked" };
    if (err.code === "desktop_not_running") return { state: "not_running" };
    if (err.code === "invalid_url") return { state: "unsupported_page" };
    return { state: "error", message: err.message };
  }
}

async function sendToTab(tabId: number, message: Record<string, unknown>): Promise<unknown> {
  try {
    return await chrome.tabs.sendMessage(tabId, message);
  } catch {
    // Content script not present (tab opened before install): inject it via
    // activeTab + scripting — allowed because the user just clicked in the
    // popup — then retry once.
    await chrome.scripting.executeScript({ target: { tabId }, files: ["content.js"] });
    return chrome.tabs.sendMessage(tabId, message);
  }
}

async function fill(itemId: string, url: string, tabId: number): Promise<{ ok: true }> {
  // Desktop re-validates exact-host matching before releasing the password.
  const res = await nativeCall<{ id: string; username: string; password: string }>(
    "fill_item",
    { item_id: itemId, url },
  );
  await sendToTab(tabId, { kind: "fill", username: res.username, password: res.password });
  return { ok: true };
}

async function totpCode(itemId: string, url: string): Promise<TotpCode> {
  // The desktop re-validates the exact host and refuses while locked;
  // only the current code crosses, never the secret.
  return nativeCall<TotpCode>("totp_code", { item_id: itemId, url });
}

async function fillCode(
  itemId: string,
  url: string,
  tabId: number,
): Promise<{ ok: true; filled: boolean }> {
  // Fetch a fresh code at click time (not the one the popup is showing),
  // so a window rollover between render and click cannot fill a stale code.
  const res = await totpCode(itemId, url);
  const reply = (await sendToTab(tabId, { kind: "fill_code", code: res.code })) as
    | { filled?: boolean }
    | undefined;
  return { ok: true, filled: reply?.filled === true };
}

/* ---------------- Login capture -> check -> prompt ---------------- */

async function onLoginSubmitted(
  req: Extract<BgRequest, { kind: "login_submitted" }>,
  tabId: number | undefined,
): Promise<{ ok: true }> {
  const host = hostOf(req.url);
  if (!host || !req.password) return { ok: true };
  const key = captureKey(host, req.username);
  const now = Date.now();
  if (isDuplicateCapture(lastCaptureAt.get(key), now)) return { ok: true };
  lastCaptureAt.set(key, now);
  if (dismissed.has(key)) return { ok: true };

  const captured: Captured = {
    host,
    url: req.url,
    title: req.title || host,
    username: req.username,
    password: req.password,
    capturedAt: now,
    prompt: null,
    itemId: null,
  };
  capturedByKey.set(key, captured);
  setTimeout(() => {
    if (capturedByKey.get(key) === captured) capturedByKey.delete(key);
  }, CAPTURE_TTL_MS);

  let check: CheckLoginResult;
  try {
    check = await nativeCall<CheckLoginResult>("check_login", {
      url: req.url,
      username: req.username,
      password: req.password,
    });
  } catch {
    // Locked / not running / any error: no prompt, and do not keep the
    // captured password around hoping the vault unlocks later.
    capturedByKey.delete(key);
    return { ok: true };
  }

  const decision = promptDecision(check.state);
  if (decision === "none") {
    capturedByKey.delete(key);
    return { ok: true };
  }
  captured.itemId = check.item_id;
  captured.prompt = {
    action: decision,
    host,
    username: req.username,
    title: check.title || captured.title,
  };

  // Same-page (SPA) logins: push the prompt now. Full-page logins navigate
  // away; the content script on the next page pulls it via pending_prompt.
  if (tabId !== undefined) {
    chrome.tabs
      .sendMessage(tabId, { kind: "show_prompt", prompt: captured.prompt })
      .catch(() => undefined);
  }
  return { ok: true };
}

async function onPromptAction(
  req: Extract<BgRequest, { kind: "prompt_action" }>,
): Promise<{ ok: true }> {
  const host = hostOf(req.url);
  if (!host) return { ok: true };
  const captured = findCapturedForHost(host);
  if (!captured || !captured.prompt) return { ok: true };
  const key = captureKey(host, captured.username);

  if (req.action === "dismiss") {
    dismissed.add(key);
    capturedByKey.delete(key);
    return { ok: true };
  }
  try {
    if (req.action === "save" || !captured.itemId) {
      await nativeCall("save_login", {
        url: captured.url,
        title: captured.title,
        username: captured.username,
        password: captured.password,
      });
    } else {
      await nativeCall("update_password", {
        item_id: captured.itemId,
        url: captured.url,
        password: captured.password,
      });
    }
  } finally {
    // Whatever happened, the captured password leaves memory now.
    capturedByKey.delete(key);
  }
  return { ok: true };
}

/* ---------------- Message router ---------------- */

chrome.runtime.onMessage.addListener(
  (req: BgRequest, sender, sendResponse: (r: unknown) => void) => {
    const respond = (p: Promise<unknown>) => {
      p.then(sendResponse).catch((e: unknown) =>
        sendResponse({ error: asNativeError(e) }),
      );
      return true; // async response
    };
    switch (req.kind) {
      case "popup_init":
        return respond(popupInit(req.url));
      case "search":
        return respond(
          nativeCall<{ items: SearchItem[] }>("search_items", {
            query: req.query,
            url: req.url,
          }),
        );
      case "fill":
        return respond(fill(req.itemId, req.url, req.tabId));
      case "totp_code":
        return respond(totpCode(req.itemId, req.url));
      case "fill_code":
        return respond(fillCode(req.itemId, req.url, req.tabId));
      case "generate":
        return respond(
          nativeCall<{ password: string }>("generate_password", {
            ...(req.options satisfies GeneratorOptions),
          }),
        );
      case "generate_passphrase":
        return respond(
          nativeCall<GeneratedPassphrase>("generate_passphrase", {
            ...(req.options satisfies PassphraseOptions),
          }),
        );
      case "generate_username":
        return respond(
          nativeCall<{ username: string }>("generate_username", {
            ...(req.options satisfies UsernameOptions),
          }),
        );
      case "login_submitted": {
        // Trust the sender's URL over the claimed one when available.
        const senderUrl = sender.url ?? req.url;
        return respond(onLoginSubmitted({ ...req, url: senderUrl }, sender.tab?.id));
      }
      case "pending_prompt": {
        const host = hostOf(sender.url ?? req.url);
        const captured = host ? findCapturedForHost(host) : null;
        sendResponse({ prompt: captured?.prompt ?? null });
        return false;
      }
      case "prompt_action":
        return respond(onPromptAction({ ...req, url: sender.url ?? req.url }));
      default:
        return false;
    }
  },
);
