# SamRev Password Management — Browser Extension (v1.0.0)

Brave/Chromium MV3 extension that autofills from the local SamRev desktop
vault over native messaging. Approved design: near-black, orange `#ff7a1a`,
rounded cards (same language as the desktop app).

> **v1.0.0 (2026-12-28):** stable extension ID
> `lnmjggjahkpagcloodbhlmojfmgphgka` via the manifest public `key`
> (private key in ../.private/, never released), so the native-host
> installer needs no ID typed in. Load-unpacked zip + native-host
> binary + one-flow installer in ../releases/ (Brave Origin standalone
> path ~/.config/BraveSoftware/Brave-Origin/NativeMessagingHosts
> covered, plus Brave/Chromium/Chrome). Extension tests 29/29. The
> extension cannot see Authenticator-tab accounts. Not in the Chrome
> Web Store, not independently audited; the one-time 0.6.1 -> 1.0.0
> remove/re-add migration still needs Samir's real-browser confirmation.

## Security rules (not negotiable)

- The extension holds **no vault copy** and stores **no passwords** in
  extension storage. The only thing in `chrome.storage.local` is generator
  settings (length + toggles).
- Autofill happens **only on an explicit Fill click** in the popup. Never
  automatically on page load.
- The desktop app must be **running and unlocked**. Locked / not running /
  no vault are clear popup states with no data shown.
- After a login submit, a save/update prompt appears **only** when the
  desktop's `check_login` says the login is new or changed. Save / Update /
  Dismiss — never saved silently, and the prompt never blocks the page.
- Captured credentials live **only in service-worker memory** for ~2
  minutes, then are dropped. They are never written to storage. Dismissing
  a prompt snoozes that host+username for the browser session (memory only).
- **Exact-host matching only.** A login saved for `example.com` is never
  offered or filled on `login.example.com` (or vice versa). The Rust side
  re-validates host matching before releasing a password; the frontend only
  offers Fill for matches the desktop returned, and search results from
  other sites are shown with Fill disabled and an explanation.
- Local only: no cloud, no account, no telemetry, no network calls from the
  extension itself.

## Architecture

```
extension/
  manifest.json          MV3 manifest (source; copied into dist/)
  src/
    background.ts        service worker: native port, id correlation,
                         reconnect, captured-credential memory cache,
                         check_login + prompt decision
    content.ts           field detection, fill on message, submit capture,
                         shadow-DOM save/update prompt
    popup.ts/.html/.css  popup UI (approved design) + sample mode
    pure.ts              pure logic (heuristics, prompt decision, host
                         rules) — unit-tested, no chrome/DOM APIs
    mock.ts              SAMPLE data for screenshots (?mock=<state>)
    types.ts             protocol + message types
  install/               native host manifest templates + install.sh
  test/pure.test.mjs     node:test unit tests (15 tests)
  screenshots/           sample-mode screenshots + fake login page
  dist/                  built extension — this is the load-unpacked folder
```

Build: TypeScript + esbuild (no framework, same spirit as the desktop UI).

```sh
npm install
npm run build   # tsc --noEmit (strict) + esbuild -> dist/
npm test        # pure-logic unit tests
```

Sample mode for design work: open `dist/popup.html?mock=matches` (also
`locked`, `not-running`, `no-vault`, `no-matches`, `generator`, `search`)
in any browser. Fake items only, SAMPLE DATA badge always shown. The save
prompt can be previewed on `screenshots/demo-login.html?samrev-demo=save`.

## Native protocol

Transport: `chrome.runtime.connectNative("com.samrev.passwordmanagement")`,
JSON messages. Request `{id, type, ...params}`; response
`{id, ok:true, result}` or `{id, ok:false, error:{code, message}}`.
Error codes: `locked`, `host_mismatch`, `invalid_url`, `not_found`,
`already_exists`, `invalid_request`, `internal`, `desktop_not_running`.

| Type | Params | Result |
| --- | --- | --- |
| `status` | — | `{running, exists, locked, recovery_enabled}` |
| `matches_for_url` | `{url}` | `{host, items:[{id,title,username,url,category,favorite,has_totp}]}` |
| `search_items` | `{query, url}` | `{items:[{..., matches_current_site}]}` |
| `fill_item` | `{item_id, url}` | `{id, username, password}` |
| `totp_code` | `{item_id, url}` | `{code, period, seconds_remaining}` (host re-validated, locked refuses) |
| `check_login` | `{url, username, password}` | `{state:"new"\|"existing_same"\|"existing_changed", item_id, title}` |
| `save_login` | `{url, title, username, password}` | `{item}` |
| `update_password` | `{item_id, url, password}` | `{item}` |
| `generate_password` | `{length, include_symbols, include_numbers, exclude_ambiguous}` | `{password}` |

Item lists are metadata only — a password crosses to the extension only in
a `fill_item` response (explicit click) or as a freshly generated password.
The service worker correlates responses by `id`, times requests out after
8 s, and reconnects lazily on the next request after a disconnect (no
reconnect loop against a missing host).

### How fill works

Popup asks the background for `status` + `matches_for_url` for the active
tab. Clicking Fill → background calls `fill_item` (desktop re-validates the
exact host) → background messages the content script, which sets the
username/password fields via the native value setter and dispatches
`input`/`change` events so framework sites notice. If the content script is
missing (tab opened before install), the background injects it with
`activeTab` + `scripting` — allowed because the user just clicked — and
retries once.

### How save/update works

The content script listens (capture phase) for form submits, Enter in a
password field, and submit-button clicks, reads the login fields, and sends
them to the background. The background dedupes repeat events, calls
`check_login`, and only on `new`/`existing_changed` keeps the credential in
memory (~2 min) and shows the prompt: pushed immediately for SPA logins, or
pulled by the content script on the next page after a full-page navigation
(`pending_prompt`). Save/Update sends the memory-cached credential to the
desktop — the page never re-sends the password. Locked/not-running at
capture time means no prompt and the captured password is dropped at once.

Field detection heuristics (`src/pure.ts`, unit-tested): a visible
`type=password` field is required; the username field is scored by
`autocomplete`, input type, and name/id/placeholder/aria hints, preferring
the field just before the password; search/OTP/card fields are excluded;
on sign-up forms the first password field wins over "confirm password".

## Permissions — each one justified

Final manifest permissions: `activeTab`, `scripting`, `nativeMessaging`,
`storage`. **No `host_permissions`, no `tabs`, no `webRequest`, no
`cookies`, no `history`.**

- `nativeMessaging` — talk to the SamRev native host / desktop app. The
  whole point of the extension.
- `activeTab` — when Samir clicks the toolbar icon, read the current tab's
  URL (to ask the desktop for matches) and message/inject into that tab.
  This is why the broad `tabs` permission is not needed. Limit: the URL is
  only available for the tab the user just invoked the extension on, which
  is exactly the fill flow.
- `scripting` — fallback injection of the content script into a tab that
  was open before the extension was installed, only after a Fill click
  (gated by `activeTab`).
- `storage` — generator settings only (length/toggles). Never passwords,
  never vault data.
- Content script `matches: http://*/*, https://*/*` — the one broad grant,
  and it is required: save/update detection must already be listening on a
  login page *before* the user submits, and the prompt must be able to
  appear on the page after login. `activeTab`+`scripting` alone cannot do
  this (no user gesture on the extension happens at submit time). The
  content script is inert until a submit or an explicit fill message: it
  does not read page content, does not fill on load, and runs only in the
  top frame (`all_frames: false`). Trade-off accepted deliberately; the
  alternative (no save prompts) would remove a core feature.
- `incognito: not_allowed` — no filling or capture in private windows.

## Install on Brave (Linux Mint)

1. Build the extension: `npm install && npm run build` (produces `dist/`).
2. Build the native host binary (Rust, `extension/native-host/` — see its
   own README when present).
3. In Brave: open `brave://extensions`, enable **Developer mode**,
   **Load unpacked**, select the `extension/dist` folder.
4. Copy the **extension ID** shown on the SamRev card.
5. Register the native host:
   ```sh
   cd extension/install
   ./install.sh --host-binary /path/to/samrev-native-host --extension-id <ID>
   # add --browser brave to skip Chromium; --dry-run to preview only
   ```
   This writes
   `~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.samrev.passwordmanagement.json`
   (and the Chromium equivalent
   `~/.config/chromium/NativeMessagingHosts/...` unless `--browser brave`),
   backing up any existing manifest first.
6. **Restart Brave completely** (native hosts are read at startup).
7. Start the SamRev desktop app and **unlock the vault first**, then open a
   login page and click the SamRev toolbar icon to fill.

## Honest limits

- Exact-host only: no subdomain fill, no "related sites" — deliberate, may
  feel strict on sites that move login to a subdomain.
- Desktop must be running **and unlocked** for everything, including the
  generator and save prompts. If it is locked at submit time, the captured
  login is discarded, not queued.
- Field heuristics are best-effort: unusual login forms (multi-step
  username-then-password pages, iframes — top frame only) may not fill or
  capture. Multi-step flows are a known gap.
- Clipboard auto-clear for generated passwords is best-effort: the 30 s
  timer lives in the popup and dies if the popup closes.
- The service worker can be suspended by the browser; a captured credential
  does not survive that (by design — memory only).
- Not packaged (load-unpacked only), not audited, no Firefox build yet.
- **No real passwords until Phase 6 hardening passes.**

## Generator upgrade (2026-12-27, before Phase 5)

Popup generator now has Password / Passphrase / Username sub-tabs at parity
with the desktop options that fit the popup: length 12–128, include
checkboxes (A-Z, a-z, 0-9, !@#$%^&*), minimum numbers/special, avoid
ambiguous, color-coded output, refresh/copy icons, passphrase entropy line.
IPC types `generate_passphrase` and `generate_username` added;
`generate_password` accepts the new option fields (old clients still work:
absent minimums default from the include toggles). Rust re-validates every
option; invalid combinations return `invalid_request`. No generator history
in the popup, and generated values are never written to extension storage
(options only).

## Phase 5 additions — TOTP in the popup (2026-12-27)

Matching logins with `has_totp` show the live one-time code in the popup
(countdown ring + bar, urgent state in the last 5 s, refetched from the
desktop when the window rolls over) with Copy and **Fill code**. Fill code
only happens on that explicit click: the background fetches a fresh code
via `totp_code` (desktop re-validates the exact host, refuses while
locked) and the content script fills the page's one-time-code field
(`autocomplete="one-time-code"` first, then otp/totp/2fa wording; split
one-box-per-digit forms get one character per box). No code is ever shown
or filled for a non-matching site, and an OTP submit is never captured as
a login submit. Sample mode (`?mock=matches`) shows a mock code with the
SAMPLE DATA badge. OTP field detection lives in `pure.ts`
(`scoreOtpField`/`pickOtpFieldIndices`) with unit tests.
