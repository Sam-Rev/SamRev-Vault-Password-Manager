// Content script: login-field detection, fill on explicit popup click,
// login-submit capture, and the in-page save/update prompt (shadow DOM so
// page CSS cannot clash). It never fills on page load and never stores
// anything. Injected on http/https pages because submit detection must be
// listening before the user submits — see README permissions justification.

import { pickLoginFields, pickOtpFieldIndices, type FieldDescriptor } from "./pure.js";
import type { PromptInfo } from "./types.js";

declare global {
  interface Window {
    __samrevContentLoaded?: boolean;
  }
}

if (!window.__samrevContentLoaded) {
  window.__samrevContentLoaded = true;
  main();
}

function main(): void {
  const inExtension = typeof chrome !== "undefined" && !!chrome.runtime?.id;

  /* Demo hook for screenshots ONLY: a plain file:// page (no extension
     runtime) with ?samrev-demo=save|update shows the sample prompt.
     Inside the real extension chrome.runtime.id exists, so this never runs. */
  if (!inExtension) {
    const demo = new URLSearchParams(location.search).get("samrev-demo");
    if (demo === "save" || demo === "update") {
      showPrompt(
        {
          action: demo,
          host: "example.com",
          username: "samir@example.com",
          title: "Example (sample)",
        },
        true,
      );
    }
    return;
  }

  /* ---------------- field detection ---------------- */

  function describe(input: HTMLInputElement): FieldDescriptor {
    const rect = input.getBoundingClientRect();
    const style = getComputedStyle(input);
    const usable =
      !input.disabled &&
      !input.readOnly &&
      input.type !== "hidden" &&
      rect.width > 0 &&
      rect.height > 0 &&
      style.visibility !== "hidden" &&
      style.display !== "none";
    return {
      type: (input.getAttribute("type") ?? "text").toLowerCase(),
      name: input.name ?? "",
      id: input.id ?? "",
      autocomplete: input.autocomplete ?? "",
      placeholder: input.placeholder ?? "",
      ariaLabel: input.getAttribute("aria-label") ?? "",
      usable,
      maxLength: input.maxLength >= 0 ? input.maxLength : undefined,
      inputMode: (input.getAttribute("inputmode") ?? "").toLowerCase(),
    };
  }

  function findLoginFields(): {
    username: HTMLInputElement | null;
    password: HTMLInputElement | null;
  } {
    const inputs = Array.from(document.querySelectorAll<HTMLInputElement>("input"));
    const picked = pickLoginFields(inputs.map(describe));
    return {
      username:
        picked.usernameIndex >= 0 ? (inputs[picked.usernameIndex] ?? null) : null,
      password:
        picked.passwordIndex >= 0 ? (inputs[picked.passwordIndex] ?? null) : null,
    };
  }

  /* ---------------- fill (only on popup Fill click) ---------------- */

  function setValue(input: HTMLInputElement, value: string): void {
    // Native setter so React/Vue-style frameworks notice the change.
    const setter = Object.getOwnPropertyDescriptor(
      HTMLInputElement.prototype,
      "value",
    )?.set;
    if (setter) setter.call(input, value);
    else input.value = value;
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function fillCode(code: string): boolean {
    const inputs = Array.from(document.querySelectorAll<HTMLInputElement>("input"));
    const indices = pickOtpFieldIndices(inputs.map(describe));
    if (indices.length === 0) return false;
    if (indices.length === 1) {
      const input = inputs[indices[0] as number];
      if (!input) return false;
      setValue(input, code);
      input.focus();
      return true;
    }
    // Split one-box-per-digit form: one character per box.
    indices.forEach((inputIndex, i) => {
      const input = inputs[inputIndex];
      if (input && code[i]) setValue(input, code[i] as string);
    });
    inputs[indices[Math.min(code.length, indices.length) - 1] as number]?.focus();
    return true;
  }

  function fill(username: string, password: string): boolean {
    const fields = findLoginFields();
    if (!fields.password) return false;
    if (fields.username && username) setValue(fields.username, username);
    setValue(fields.password, password);
    fields.password.focus();
    return true;
  }

  /* ---------------- submit capture ---------------- */

  function captureSubmit(): void {
    const fields = findLoginFields();
    if (!fields.password || !fields.password.value) return;
    // A one-time-code submit is not a login submit: if the "password"
    // field we picked is actually the OTP field, stay silent.
    const inputs = Array.from(document.querySelectorAll<HTMLInputElement>("input"));
    const otpIndices = pickOtpFieldIndices(inputs.map(describe));
    if (otpIndices.some((i) => inputs[i] === fields.password)) return;
    const username = fields.username?.value.trim() ?? "";
    chrome.runtime
      .sendMessage({
        kind: "login_submitted",
        url: location.href,
        title: document.title || location.hostname,
        username,
        password: fields.password.value,
      })
      .catch(() => undefined);
  }

  // Capture phase: read the fields before the page clears/navigates.
  document.addEventListener("submit", captureSubmit, true);
  document.addEventListener(
    "keydown",
    (e) => {
      if (e.key !== "Enter") return;
      const target = e.target as HTMLElement | null;
      if (target instanceof HTMLInputElement && target.type === "password") {
        // Many SPAs submit on Enter without a form submit event. The
        // background dedupes if a real submit event follows.
        setTimeout(captureSubmit, 0);
      }
    },
    true,
  );
  document.addEventListener(
    "click",
    (e) => {
      const el = (e.target as HTMLElement | null)?.closest(
        'button[type="submit"], input[type="submit"], button:not([type])',
      );
      if (!el) return;
      const fields = findLoginFields();
      // Only when the click plausibly submits the login form (same form as
      // the password field, or no form at all — common in SPAs).
      if (
        fields.password &&
        (!fields.password.form || el.closest("form") === fields.password.form)
      ) {
        setTimeout(captureSubmit, 0);
      }
    },
    true,
  );

  /* ---------------- save / update prompt ---------------- */

  chrome.runtime.onMessage.addListener((msg: { kind?: string; username?: string; password?: string; code?: string; prompt?: PromptInfo }, _sender, sendResponse) => {
    if (msg.kind === "fill") {
      sendResponse({ filled: fill(msg.username ?? "", msg.password ?? "") });
      return false;
    }
    if (msg.kind === "fill_code") {
      // Only ever sent after an explicit "Fill code" click in the popup.
      sendResponse({ filled: fillCode(msg.code ?? "") });
      return false;
    }
    if (msg.kind === "show_prompt" && msg.prompt) {
      showPrompt(msg.prompt, false);
      sendResponse({ shown: true });
      return false;
    }
    return false;
  });

  // After a full-page login the browser navigates; pull any pending prompt
  // for this host (background keeps it ~2 minutes, memory only).
  chrome.runtime
    .sendMessage({ kind: "pending_prompt", url: location.href })
    .then((res: { prompt: PromptInfo | null }) => {
      if (res?.prompt) showPrompt(res.prompt, false);
    })
    .catch(() => undefined);
}

/* Prompt UI lives outside main() so the screenshot demo can use it too.
   Shadow DOM + inline styles: no page CSS in, no our CSS out. */
let promptHost: HTMLElement | null = null;

function showPrompt(prompt: PromptInfo, sample: boolean): void {
  promptHost?.remove();
  const host = document.createElement("div");
  host.id = "samrev-prompt-host";
  const shadow = host.attachShadow({ mode: "closed" });
  const verb = prompt.action === "save" ? "Save" : "Update";
  const heading =
    prompt.action === "save"
      ? "Save this login to SamRev?"
      : "Password changed — update SamRev?";
  shadow.innerHTML = `
    <style>
      :host{all:initial}
      .card{position:fixed;top:16px;right:16px;z-index:2147483647;width:320px;
        background:#101010;color:#f5f2ee;border:1px solid #2a2a2a;border-radius:16px;
        padding:14px 16px;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
        box-shadow:0 12px 40px rgba(0,0,0,.55)}
      .top{display:flex;align-items:center;gap:9px;margin-bottom:8px}
      .logo{width:28px;height:28px;border-radius:8px;background:#ff7a1a;color:#140a02;
        display:grid;place-items:center;font-size:15px;font-weight:900;flex:none}
      .brand{font-weight:800;font-size:14px}
      .sample{font-size:10px;font-weight:800;background:#3a2410;color:#ffb37a;
        border:1px solid #6b3d14;border-radius:999px;padding:2px 8px}
      .x{margin-left:auto;background:none;border:none;color:#8f8a82;font-size:16px;
        cursor:pointer;padding:2px 6px;line-height:1}
      .x:hover{color:#fff}
      h2{font-size:15px;margin:0 0 4px;font-weight:750}
      p{font-size:12.5px;color:#b9b3aa;margin:0 0 12px;line-height:1.45;word-break:break-all}
      p b{color:#f5f2ee}
      .row{display:flex;gap:8px}
      button.act{flex:1;border-radius:10px;padding:9px 12px;font-size:13px;font-weight:700;
        cursor:pointer;font-family:inherit}
      .save{background:#ff7a1a;border:1px solid #ff7a1a;color:#180b01}
      .save:hover{background:#ff8a38}
      .dismiss{background:#141414;border:1px solid #2e2e2e;color:#eee}
      .dismiss:hover{border-color:#3d3d3d}
      .note{font-size:11px;color:#8f8a82;margin:10px 0 0}
    </style>
    <div class="card" role="dialog" aria-label="SamRev ${verb.toLowerCase()} login prompt">
      <div class="top">
        <div class="logo">&#128274;</div>
        <div class="brand">SamRev</div>
        ${sample ? '<span class="sample">SAMPLE</span>' : ""}
        <button class="x" data-act="dismiss" aria-label="Dismiss">&times;</button>
      </div>
      <h2>${heading}</h2>
      <p><b>${escapeHtml(prompt.username || "(no username)")}</b> on <b>${escapeHtml(prompt.host)}</b></p>
      <div class="row">
        <button class="act save" data-act="${prompt.action}">${verb}</button>
        <button class="act dismiss" data-act="dismiss">Dismiss</button>
      </div>
      <p class="note">Stored only in your local desktop vault. Nothing is saved until you click ${verb}.</p>
    </div>`;
  document.documentElement.appendChild(host);
  promptHost = host;

  const close = () => {
    host.remove();
    if (promptHost === host) promptHost = null;
  };
  const timer = setTimeout(close, 60_000);
  shadow.querySelectorAll<HTMLButtonElement>("button[data-act]").forEach((btn) => {
    btn.addEventListener("click", () => {
      clearTimeout(timer);
      const action = btn.dataset.act as "save" | "update" | "dismiss";
      close();
      if (!sample && typeof chrome !== "undefined" && chrome.runtime?.id) {
        // The background uses its memory-cached credential; the password is
        // never re-sent from the page.
        chrome.runtime
          .sendMessage({ kind: "prompt_action", action, url: location.href })
          .catch(() => undefined);
      }
    });
  });
}

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] ?? c,
  );
}
