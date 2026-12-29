# SamRev Password Management — Desktop (v1.0.0)

Tauri 2 desktop app wrapping the Phase 1 Rust vault core, with the approved
Kairo-style design (dark, orange, compact cards, Vault Pulse overview).

> **v1.0.0 (2026-12-28):** Authenticator tab + animated Vault Pulse,
> packaged as .deb + AppImage in ../releases/ with INSTALL.md,
> SHA256SUMS, extension zip, native host, install-extension.sh and
> samrev-update.sh. Sample screenshots of every tab in
> ../docs/screenshots/, demo GIF in ../docs/media/. Still not
> independently audited; v1.0.0 on Samir's Mint (incl. the one-time
> extension migration) remains to be verified with him.

## Architecture

```
desktop/
  src/                 TypeScript + Vite frontend (vanilla TS, no framework)
    main.ts            screens: Unlock/Create, Overview, Vault, Categories, Generator
    api.ts             Tauri invoke layer + SAMPLE mode (no Tauri bridge)
    charts.ts          SVG gauge / donut / heatmap / health chart
    types.ts, util.ts
  src-tauri/
    src/lib.rs         thin Tauri command wrappers + app state + IPC spawn
    command-core/      ALL command logic, Tauri-independent, fully tested
      src/extension.rs Phase 4 extension IPC (Unix socket, host matching)
    tauri.conf.json    window, CSP, bundle targets (appimage, deb)
  screenshots/         sample-mode screenshots of every screen
../vault-core/         Phase 1 encrypted vault (Argon2id + XChaCha20-Poly1305)
```

Why vanilla TS instead of a framework: the UI is a handful of screens with
custom SVG charts; vanilla keeps the bundle tiny (~52 KB JS) and the design
pixel-faithful to the approved preview. Vite + `tsc --noEmit` gate the build.

Why `command-core` is a separate crate: the security-relevant command logic
(metadata filtering, stats, save-on-mutation) compiles and tests without
webkit/gtk system libraries. The Tauri shell is a 1:1 wrapper over it.

## Security boundaries

- Secrets stay in Rust. `list_items` / `get_item_details` return metadata
  only — no password, and list view no notes. A password crosses to the
  frontend only on explicit `reveal_password` (reveal auto-hides after 15 s,
  copy auto-clears the clipboard after 30 s).
- Stats (weak / reused / old / score / age bands) are computed in Rust from
  the decrypted vault; the frontend only receives aggregates.
  Score = `100 − 40·weak_share − 35·reused_share − 25·old_share`.
- Vault file: OS app-data dir (`app_data_dir()/vault.samrev`; on Linux Mint
  that is `~/.local/share/com.samrev.passwordmanagement/`). Local only —
  no account, no cloud, no telemetry, no network calls in the app.
- Auto-lock: frontend idle timer (default 5 min, configurable 1/5/15/30/never
  in the top bar) + lock button; both call the Rust `lock_vault`, which
  zeroizes keys in the core.
- Clipboard: `navigator.clipboard` write + 30 s clear timer in the frontend.
  Limit: if the user copies something else within 30 s, the clear still
  fires (it writes an empty string unconditionally — the web clipboard API
  cannot read back what is currently there without permission). Phase 3 can
  move this to a native clipboard plugin with read-back comparison.
- Restrictive CSP in `tauri.conf.json` (`script-src 'self'`).
- Sample mode exists ONLY when no Tauri bridge is present (plain browser):
  fake items, SAMPLE DATA badge on every screen, nothing saved to disk.
  In the real Tauri app there is no sample data.

## Commands (frontend → Rust)

`vault_status`, `create_vault`, `unlock_vault`, `lock_vault`, `list_items`,
`get_item_details`, `reveal_password`, `add_item`, `update_item`,
`delete_item`, `list_categories`, `add_category`, `generate_password`,
`estimate_strength`, `vault_stats`. Mutations save the vault immediately
(atomic save in the core). Update with empty/null password keeps the existing
password. Health history is not fabricated: real mode shows the current
score with an honest "history builds up" note until history storage lands.

## Run it

Frontend only (sample mode, for design work):

```sh
npm install
npm run dev        # http://localhost:1420  (?screen=overview|vault|categories|generator|unlock|create)
npm run build      # tsc + vite -> dist/
```

Desktop app (Linux Mint):

```sh
# one-time system deps
sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev \
  libayatana-appindicator3-dev librsvg2-dev patchelf \
  build-essential curl wget file libssl-dev libxdo-dev
# Rust via rustup, Node 20+
export PATH="$HOME/.cargo/bin:$PATH"
npm install
npm run build
cd src-tauri && cargo run        # dev run
# packaging (Phase 6): cargo install tauri-cli --version '^2' && cargo tauri build
```

Tests:

```sh
cd src-tauri/command-core && cargo test   # command logic + extension IPC, 37 tests
cd ../../vault-core && cargo test         # vault core, 20 tests
cd ../extension/native-host && cargo test # native-messaging host, 7 tests
```

## Verified in Phase 2 (2026-12-27)

- `npm run build` passes (tsc clean, Vite bundle built).
- vault-core `cargo test`: 9 passed. command-core `cargo test`: 12 passed,
  clippy clean; metadata JSON asserted to contain no password.
- Tauri shell `cargo check` and debug `cargo build` pass with
  webkit2gtk-4.1 2.52.6 / gtk 3.24.41 installed via apt in the build VM;
  the binary launches under Xvfb (stays up, creates its app-data dir, only
  EGL/DRI3 warnings). Build artifacts were cleaned afterwards to keep the
  workspace small; rebuild with the commands above.
- Screenshots of Overview, Vault, Categories, Generator, Unlock, Create in
  sample mode (`screenshots/`), visually inspected.

## Not done yet (later phases)

Encrypted backup/restore + recovery kit, import, password history/trash
(Phase 3); browser extension (Phase 4); TOTP/notes/cards (Phase 5);
AppImage/deb packaging + hardening + audit checklist (Phase 6). The
"Encrypted backup" button on Overview is a placeholder until Phase 3.
Age is measured from `updated_at` (the core has no separate
password-changed timestamp yet).

## Phase 3 additions (2026-12-27)

Safety net, all local: encrypted backup export/restore dialogs (wired to the
Overview button, Security screen, and unlock/create screens), recovery kit
(generate → show once → retype a group to confirm → unlock-with-recovery
from the unlock screen, forcing a new master password), master-password
change, import (Bitwarden JSON / Chrome CSV / generic CSV with dedupe and an
added/skipped/failed report, plaintext-source warning), password history in
the item editor, and a Trash screen (soft delete, restore, delete forever,
empty trash). New Security + Trash nav items in the approved design.

Verified: vault-core 20/20 tests, command-core 24/24 tests, frontend build
(tsc clean), Tauri `cargo check`, phase3 sample-mode screenshots in
`screenshots/phase3-*.png` visually inspected.

Honest limits: file paths are typed (native picker comes with packaging);
last-backup info is session-only; a restored vault needs a fresh recovery
code; still not packaged or audited — no real passwords until Phase 6.

## Phase 4 additions — extension IPC, Rust side (2026-12-27)

The desktop app now serves the browser extension over a local Unix
socket. The extension frontend (popup/content script) is built separately
under `../extension/`; this section covers the Rust side: the IPC server
in `command-core/src/extension.rs`, the Tauri shell wiring, and the
native-messaging host in `../extension/native-host/`.

### How it fits together

```
Brave extension --native messaging--> samrev-native-host
                                        |  (frame proxy, no vault access)
                                        v
desktop app: ipc.sock (Unix socket) -> extension.rs -> VaultService
             ^ same Arc<Mutex<VaultService>> as the Tauri commands,
               so the extension always sees the real lock state
```

- Socket: `app_data_dir()/ipc.sock` — on Linux Mint
  `~/.local/share/com.samrev.passwordmanagement/ipc.sock`, chmod `0600`
  (same user only); the app-data dir itself is kept `0700`. A stale
  socket file is cleaned up on start; if another instance already owns
  the socket, IPC does not start but the desktop app still runs (the
  extension then reports the desktop as unavailable). Nothing is logged.
- Native host (`extension/native-host/`, binary `samrev-native-host`):
  reads native-messaging frames from stdin, forwards each frame
  unchanged to the Unix socket, writes the response frame to stdout. It
  links no vault code and stores/logs nothing. Socket path override:
  `SAMREV_IPC_SOCKET`; default
  `$HOME/.local/share/com.samrev.passwordmanagement/ipc.sock`. If the
  desktop is not running or dies mid-request, it answers with a
  structured `desktop_not_running` error, echoing the request id when
  parseable.

### Protocol

Length-prefixed JSON on both hops: 4-byte little-endian length + UTF-8
JSON, max 1 MiB per frame. Multiple requests per connection.

Request: `{"id": <optional string|number>, "type": "...", ...fields}`
Response: `{"id": <echoed or null>, "ok": true, "result": {...}}` or
`{"id": ..., "ok": false, "error": {"code": "...", "message": "..."}}`

Error codes: `locked`, `host_mismatch`, `invalid_url`, `not_found`,
`already_exists`, `invalid_request`, `internal`, and
`desktop_not_running` (native host only).

| type | fields | result |
|---|---|---|
| `status` | — | `{running, exists, locked, recovery_enabled}` |
| `matches_for_url` | `url` | `{host, items:[{id,title,username,url,category,favorite}]}` |
| `search_items` | `query`, `url` | `{items:[{...,matches_current_site}]}` |
| `fill_item` | `item_id`, `url` | `{id, username, password}` |
| `check_login` | `url`, `username`, `password` | `{state: new\|existing_same\|existing_changed, item_id, title}` |
| `save_login` | `url`, `title?`, `username`, `password` | `{item:{...}}` |
| `update_password` | `item_id`, `url`, `password` | `{item:{...}}` |
| `generate_password` | `length`, `include_symbols`, `include_numbers`, `exclude_ambiguous` | `{password}` |

Note: `id` is always the correlation id, echoed in the response;
`fill_item`/`update_password` carry the item in a separate `item_id`
field so the two never collide.

### Security rules (enforced in Rust, extension never trusted)

- The extension holds no vault copy and stores no passwords; fill
  happens only on explicit popup click (frontend) plus host
  re-validation here on every fill/save/update/check.
- Locked vault refuses everything except `status` — including
  `generate_password` over IPC.
- Fill/save/check/update/matches require an HTTPS page; HTTP is allowed
  only for `localhost` / `127.0.0.1` / `[::1]` (local dev).
  `search_items` is metadata-only, so it still answers on other pages
  with every `matches_current_site` flag false; filling from search
  still goes through `fill_item` host re-validation.
- Host matching is exact host with `www.`/bare equivalence only — no
  subdomain or base-domain wildcarding in either direction. Lookalikes
  (`example.com.evil.com`, `evil-example.com`), userinfo tricks
  (`https://example.com@evil.com`), and backslash tricks are rejected.
  Case-insensitive, ports ignored, trailing dot normalized. Item URLs
  may be bare hosts (`example.com`, treated as HTTPS) or full URLs; an
  item stored as `http://` on a non-localhost host never matches an
  HTTPS page.
- `check_login` compares passwords in Rust and never returns the stored
  password. The only IPC response containing a stored password is
  `fill_item`, after host re-validation.
- `save_login` rejects a duplicate host+username (`already_exists`;
  username comparison is trimmed/case-insensitive, same as import
  dedupe), defaults the title to the host, and stores the origin only
  (`https://host`) — never the page path/query, which can carry tokens.
- `update_password` preserves all other fields and goes through the
  normal update path, so the old password is archived into history.
- Malformed JSON frames get a structured `invalid_request` response and
  the connection stays usable; an oversized frame (>1 MiB) gets an
  error response and the connection is closed. No panics, no logging of
  payloads or secrets anywhere in the IPC path.

### Verified

- command-core: 37 tests (18 unit incl. 7 host-matching table tests,
  13 service, 6 extension IPC incl. real Unix-socket round-trip,
  locked-refusal, malformed/oversized frames), clippy clean.
- native-host: 7 tests (framing, verbatim proxy against a fake socket
  server, structured desktop-not-running), clippy clean; binary smoke
  test with no desktop running returns the structured error.
- vault-core: 20/20. Tauri shell `cargo check` passes (webkit2gtk-4.1 /
  gtk3 dev libraries installed via apt in the build VM).

Honest limits: not packaged yet (native-host manifest/install and
AppImage are packaging-phase work); IDN hosts must arrive as punycode
(as browsers supply them) — a vault item typed with a Unicode host will
not match; still not independently audited — no real passwords until
the Phase 6 hardening review passes.

## Generator upgrade (2026-12-27, before Phase 5)

Generator screen now has Password / Passphrase / Username pill tabs in the
approved design language, with color-coded output (digits blue, symbols
orange/red), refresh + copy icon buttons in the output box, and:
- Password: length numeric input 12–128 with hint, Include checkboxes
  (A-Z, a-z, 0-9, !@#$%^&*), Minimum numbers / Minimum special inputs,
  avoid-ambiguous checkbox, inline validation mirroring the Rust core.
- Passphrase: 3–12 words from the EFF large wordlist (7,776 words),
  separator, capitalize, include-number, entropy bits shown.
- Username: word-pair or random mode, separator/capitalize/number options.
- Generator history: session-only, cap 20, copy per entry, clear button;
  never persisted, cleared on lock. Sample screenshots:
  `screenshots/generator-{password,passphrase,username,history,extension-popup}.png`.

## Phase 5 additions — frontend (2026-12-27)

Item types everywhere: logins, secure notes, cards, identities. Vault has
type filter chips (All/Logins/Notes/Cards/Identities) beside the existing
category/favorites chips, per-type list rows (note preview line, card
brand + •••• last4 + expiry, identity name/email — previews come from
`get_item_details`, since the list DTO only adds `type`, `has_totp`,
`card_brand`, `card_last4`), and search across all types. Add/edit form has
a type picker (fixed after creation) with per-type fields; the login form
gains a TOTP secret field (base32 or `otpauth://` URI, "2FA set" state,
replace/remove). Live one-time codes with countdown ring + bar show in the
list, the new item detail modal, and the edit form (`totp_code` command;
copy auto-clears the clipboard in 30 s). Cards stay masked until explicit
`reveal_card` (auto-hides in 15 s). New **Health** nav screen: score gauge,
deduction breakdown (weak −40 share, reused −35, old −25, over logins;
missing 2FA listed, not scored), Weak/Reused/Old/No-TOTP sections with
Open / Generate replacement / Add 2FA actions and all-clear states, from
the `health_report` command. Sample mode mirrors all of it with fake data
(note, 4242 card, identity, 8 logins with 2FA; sample codes are
mock-computed per 30 s window, not real TOTP). Screenshots:
`screenshots/phase5-{totp,note,card,identity,health,extension-totp}.png`.
Sample screenshot hooks: `?screen=health`,
`?screen=vault&type=note|card|identity|login[&detail=<id>][&totp=<id>]`,
`?screen=vault[&type=…]&dialog=add`, `?screen=vault&dialog=edit&id=<id>`.

## Phase 5 additions — backend (2026-12-27)

Rust side of Phase 5 extras (the frontend screens are a separate
workstream; this section is the contract they build against):

- **Item types** `login | note | card | identity` end to end. List DTO
  gains `type`, `has_totp`, `card_brand` (`visa|mastercard|amex|other`,
  auto-detected from the prefix), `card_last4`. Details DTO adds
  `note_body`, `cardholder`, `expiry`, and the identity fields. No DTO
  ever carries a TOTP secret, a full card number, or a CVV — asserted
  on the serialized JSON in tests, like the password rule.
- **Add/update input** gains `type`, `totp` (raw base32 or otpauth URI),
  `clear_totp` (update only), and the note/card/identity fields. On
  update, empty `password`/`card_number`/`cvv`/`totp` keep the existing
  values; a missing `type` keeps the current type. Card numbers are
  stored digits-only (12-19), CVV 3-4 digits, expiry `MM/YY[YY]`.
- **New Tauri commands**: `totp_code` (`itemId`, also accepts `id`) ->
  `{code, period, seconds_remaining, digits}`; `reveal_card` ->
  `{card_number, cvv}`; `health_report` -> `{score, weak_count,
  reused_count, old_count, no_totp_count, total_logins, deductions:
  {weak, reused, old}, weak/reused/old/no_totp: [list DTO]}`.
  `vault_stats` gains `total_logins` and `no_totp_count`.
- **Health**: weak/reused/old/no-TOTP, strength buckets, and the score
  consider **logins only** (notes/cards/identities cannot dilute the
  score); `total`, categories, and age bands cover all types. Score
  formula unchanged: `100 - 40*weak_share - 35*reused_share -
  25*old_share` over logins, with the deduction components exposed.
  Overview stats and the health report share one computation in
  command-core, so they cannot disagree.
- **Import**: Bitwarden JSON now maps type 1 login (including
  `login.totp`, raw or otpauth; a broken TOTP is reported and dropped,
  the login still imports), 2 secure note, 3 card, 4 identity (extra
  identity fields like SSN/passport are preserved as labelled note
  lines; state rides with the address). CSV stays logins. Dedupe:
  logins by url+username as before, other types by type+title.
- **Extension IPC**: match/search summaries gain `has_totp`; new
  `totp_code` request `{item_id, url}` -> `{code, period,
  seconds_remaining}` under the same host re-validation and locked
  refusal as `fill_item`. Only logins ever match, fill, or appear in
  search results — notes/cards/identities are invisible to the
  extension, and `update_password` preserves the TOTP config.
- Verified: vault-core 41/41 tests (incl. all 18 RFC 6238 Appendix B
  TOTP vectors and old-payload migration), command-core 47/47
  (20 unit + 19 service + 8 extension IPC), native-host 7/7, clippy
  clean on all touched crates, Tauri `cargo check` passes.

## Authenticator tab (v1.0.0 work, 2026-12-28)

Standalone TOTP accounts as their own tab (nav: Overview, Vault,
Categories, Generator, Health, **Authenticator**, Security, Trash),
built to the approved `preview-authenticator.html`: 6 compact cards
per row (responsive 4/3/2), bundled local issuer logos matched by
issuer name (**never fetched** — favicon fetching would leak which
services the user has accounts with; ~70 issuers/aliases in
`src/logos.ts`, colored-initials fallback), edit/delete on every
card, 30 ticks extinguishing one per second, linear progress line,
odometer seconds, digit-roll stagger on refresh, last-5s pulse,
copy pill + 30s clipboard auto-clear, hover tilt, entrance stagger,
`prefers-reduced-motion` support, and off-screen pause
(IntersectionObserver; codes are dropped from memory on lock and
navigation). Search filters by issuer/account.

- **Model**: dedicated `AuthenticatorAccount` in the vault payload,
  not a new item type (see vault-core README). DTOs carry
  issuer/account/algorithm/digits/period + optional logo data URL —
  never the secret. Codes are computed in Rust
  (`authenticator_code` returns code + period + countdown only).
- **Add**: QR image upload (drag/drop or browse), manual secret, or
  otpauth paste. QR decoding is **in Rust** (`rqrr` over the `image`
  crate, PNG/JPEG/WebP only, 4 MiB / 4096px / allocation limits):
  the image goes in, only issuer/account preview metadata comes
  back, and the parsed config is held pending in Rust (wiped on
  confirm/cancel/lock/10-minute expiry) until the user confirms.
  The secret never reaches the frontend and the image is discarded.
  Exactly one otpauth QR per image; URL/HOTP/non-QR images are clear
  errors. Manual/otpauth reuse the core TOTP parsing/validation.
- **Edit/delete**: issuer/account/algorithm/digits/period, secret
  replacement, custom logo upload/remove; delete requires typing
  DELETE and moves the account to Trash (restore/permanent-delete
  there, unified empty-trash count and nav badge).
- **Custom logo**: raster only. SVG is rejected outright; PNG/JPEG/
  WebP uploads (2 MiB / 1024px limits) are decoded in Rust, shrunk
  to ≤256px, and **re-encoded as PNG** before storage in the
  encrypted vault, so only pixels survive — no script, metadata, or
  trailing payload can reach the DOM. Rendered as an `<img>` data
  URL (CSP already allows `img-src data:`).
- **Export/import**: encrypted `.samrevbk` authenticator-only export
  (same backup format/KDF/AEAD, marked authenticator-only; a
  full-vault restore refuses it) and merge-import from an
  authenticator export or a full backup (dedupe by
  issuer+account+secret, items untouched). Accounts are also in the
  full vault backup automatically. No plaintext export.
- **Sample mode**: the 12 preview accounts with fake codes;
  `?screen=authenticator`, `&dialog=auth-add|auth-export` screenshot
  hooks. QR upload in sample mode simulates the preview step.
  Screenshot: `screenshots/authenticator.png` (WebKitGTK under Xvfb,
  visually inspected; add/export modals checked the same way).
- **Verified**: vault-core 47/47, command-core 56/56 (23 unit incl.
  QR/logo helpers, 5 Authenticator integration with a locally
  generated QR PNG fixture through the production rqrr path, DTO
  secrecy asserted on serialized JSON), clippy `-D warnings` clean
  on touched crates, frontend `npm run build` (tsc) clean, Tauri
  shell `cargo check` clean. New dependencies: `rqrr`, `image`
  (png/jpeg/webp only), `base64` in command-core; `qrcode` as a
  dev-dependency for the test fixture. Extension unchanged and
  cannot see Authenticator accounts.
