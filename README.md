<p align="center">
  <img src="docs/logo.png" width="96" alt="SamRev Vault Password Manager logo">
</p>

<h1 align="center">SamRev Vault Password Manager</h1>

<p align="center">
  <strong>A local-only password manager and authenticator for Linux — no cloud, no telemetry.</strong><br>
  One encrypted vault file on your own PC. No account, no cloud, no telemetry.
</p>

<p align="center">
  <img alt="Version" src="https://img.shields.io/badge/version-1.0.0-orange">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Linux-black">
  <img alt="Tests" src="https://img.shields.io/badge/tests-139%20passing-brightgreen">
  <img alt="Cloud" src="https://img.shields.io/badge/cloud-none-blue">
</p>

![SamRev demo — Vault Pulse dashboard and Authenticator, sample data](docs/media/samrev-demo.gif)

![Vault Pulse overview — sample data](docs/screenshots/overview.png)

> All screenshots show clearly labelled **sample data**. No real vault is
> ever shown.

## Why local-only?

Cloud password managers are convenient, but they concentrate millions of
vaults in one place — and when a company is breached, your encrypted vault
can be taken and attacked offline. SamRev takes the opposite trade: your
vault is **one encrypted file on your own computer**. There is no server to
breach, no account to phish, and nothing phones home. The price of that
choice is real too: syncing between devices and recovery are your job
(encrypted backups + a paper recovery kit, both built in — see below).

## Features

- **Encrypted vault** — logins, TOTP two-factor codes, secure notes, payment
  cards and identities in one file (`vault.samrev`), with categories, tags,
  favorites, search, password history and a soft-delete trash.
- **Vault Pulse overview** — animated charts computed from your real
  vault: weak, reused and old passwords, password age by category,
  strength distribution and a security score with an explained deduction
  breakdown. Motion respects `prefers-reduced-motion`.
- **Authenticator tab** — standalone 2FA accounts as their own screen:
  add by QR-image upload (decoded locally in Rust), manual secret or
  otpauth paste; 6 compact cards per row with bundled local site logos
  (**never fetched** — favicon fetching would leak which services you
  use), 30-tick countdowns, copy with clipboard auto-clear, edit/delete
  (to Trash), and encrypted export/import. Secrets never reach the UI;
  codes are computed in Rust.
- **Health report** — weak / reused / older-than-a-year / no-2FA lists with
  one-click "generate replacement" actions, so cleanup is gradual, not a
  weekend project.
- **Strong generator** — three tabs (Password / Passphrase / Username):
  length 12–128, character-class toggles, exactly enforced minimum numbers
  and symbols, avoid-ambiguous, and passphrases from the embedded EFF large
  wordlist (7,776 words) with shown entropy. Desktop generator history is
  session-only and never written to disk.
- **TOTP** — otpauth URI or raw base32 secret, SHA1/SHA256/SHA512, 6 or 8
  digits, live code with countdown in the desktop app and the extension.
  All 18 RFC 6238 Appendix B test vectors pass.
- **Browser extension** (Brave / Brave Origin / Chromium, Manifest V3) —
  click-only autofill for logins and TOTP codes, save/update prompt after a
  login submit, generator in the popup. See the security rules below.
- **Encrypted backup & restore** — export an encrypted backup with its own
  backup password. There is deliberately **no plaintext export**.
- **Recovery kit** — a 160-bit recovery code shown once, confirmed by
  retyping, meant to live on paper offline.
- **Import** — Bitwarden JSON, Chrome CSV and generic CSV, with dedupe and
  an added / skipped / failed report.
- **Daily-use safety** — configurable auto-lock (5 minutes by default),
  revealed passwords hide after 15 seconds, copied passwords clear the
  clipboard after 30 seconds.

![Authenticator — sample data](docs/screenshots/authenticator.png)

![Health report — sample data](docs/screenshots/health.png)

| Vault | Categories |
|---|---|
| ![Vault — sample data](docs/screenshots/vault.png) | ![Categories — sample data](docs/screenshots/categories.png) |
| **Generator** | **Security** |
| ![Generator — sample data](docs/screenshots/generator.png) | ![Security — sample data](docs/screenshots/security.png) |
| **Trash** | **Extension popup** |
| ![Trash — sample data](docs/screenshots/trash.png) | ![Extension popup — sample data](docs/screenshots/extension-popup.png) |

## Security model

No custom cryptography. Established RustCrypto crates only.

- **Argon2id** (64 MiB memory, t=3, p=1 — above the OWASP baseline)
  stretches your master password into a key-encryption key that wraps a
  random 256-bit vault key. Parameters live in the file header so they can
  be raised later; changing your master password re-wraps the key instead
  of re-encrypting everything.
- **XChaCha20-Poly1305** AEAD encrypts the vault payload, with a fresh
  random nonce on every save. The whole header is AEAD associated data:
  flipping any bit makes unlock fail. Wrong password and tampered file
  deliberately produce the same error.
- Site passwords are **encrypted, not hashed** — a hash is one-way and
  could never be autofilled again.
- Randomness comes from the OS CSPRNG; the generator uses rejection
  sampling (no modulo bias). Secrets are zeroized where practical, nothing
  secret is logged, and the master password itself is never stored.
- The vault file is `0600`, the app-data directory `0700`, the local IPC
  socket `0600`. Saves are atomic.
- **The extension holds no vault copy and stores no passwords.** It talks
  to the desktop app through a small native-messaging host that has no
  vault access at all — it only proxies frames over a local Unix socket.
- **Fill is click-only and exact-host.** A login saved for `example.com`
  is never offered or filled on `login.example.com` or
  `example.com.evil.com`. The Rust side re-validates host matching before
  releasing a password, and everything refuses while the desktop app is
  locked or not running. Save/update after a login submit always asks
  first; captured credentials live only in service-worker memory for about
  two minutes.
- The extension never matches or fills secure notes, cards or identities —
  only logins and TOTP codes.
- No network code, no analytics, no telemetry, anywhere in the app or
  extension. The **only** network-touching piece is the optional
  `samrev-update.sh` terminal updater, and only when you run it yourself:
  it downloads a GitHub Release, verifies SHA-256 checksums (refusing
  anything unlisted), and installs. The app never checks for updates.
  The desktop
  webview runs under a tight CSP with minimal Tauri capabilities; the
  extension requests only `activeTab`, `scripting`, `nativeMessaging` and
  `storage` (generator settings only).

<p align="center">
  <img src="docs/screenshots/extension-popup.png" width="360" alt="Extension popup — sample data">
</p>

## Honest limits

Please read these before trusting SamRev with real passwords:

- **No independent security audit.** The app went through an internal
  hardening review (dependency audits at v1.0.0: no known vulnerabilities; see SECURITY.md for the two upstream unsound-code warnings via the QR decoder, permission/CSP
  tightening, clean-profile end-to-end tests, real-machine install and
  daily-use testing on Linux Mint), but that is not a substitute for an
  independent audit. See [SECURITY.md](SECURITY.md).
- **Linux only, for now.** .deb for Mint/Debian/Ubuntu, AppImage for
  other distributions (built on Ubuntu 24.04; needs glibc 2.38+, which
  is not bundled). The extension targets Brave / Brave Origin /
  Chromium. No Windows, macOS, Firefox or Android build yet.
- **Checksum-only releases.** `SHA256SUMS` ships with the release files,
  so it detects corruption, not a compromised release account. Signed
  releases (minisign) are planned before a wide public push.
- **QR decoding** uses the pure-Rust `rqrr` crate, which pulls in
  `lru 0.12.5` with two RUSTSEC *unsound-code* warnings (not known
  exploitable vulnerabilities; no compatible upgrade exists yet). It
  only ever processes a QR image you explicitly upload.
- **No sync.** One vault, one PC. Moving to another machine means carrying
  an encrypted backup yourself.
- **A restored vault needs a fresh recovery kit.** Restoring a backup
  creates a vault with no recovery slot; generate a new recovery code
  right after restoring and destroy the old paper.
- **Steam-style 5-digit TOTP is not supported** (standard RFC 6238 only).
- Exact-host matching is deliberately strict: sites that move login to a
  subdomain will not match until you update the item's URL.
- If you lose both the master password and the recovery code, the vault
  cannot be opened — not by anyone. That is the design, not a bug.

## Install

### From a release package (Linux)

See **[INSTALL.md](INSTALL.md)** for the full step-by-step guide: .deb or
AppImage, first-run vault creation, recovery kit, extension load-unpacked
plus native-host install, backups and uninstall.

Short version:

```sh
sudo apt install ./samrev-password-management_1.0.0_amd64.deb
# or: chmod +x SamRev-Password-Management_1.0.0_amd64.AppImage && ./SamRev-Password-Management_1.0.0_amd64.AppImage
```

Your vault lives at
`~/.local/share/com.samrev.passwordmanagement/vault.samrev`.

Updating later is one terminal command you run yourself
(checksum-verified, extension updated in place, vault untouched):

```sh
~/Apps/samrev/samrev-update.sh --dry-run   # preview
~/Apps/samrev/samrev-update.sh             # .deb update
~/Apps/samrev/samrev-update.sh --appimage  # AppImage update
```

One-time setup and details: [docs/UPDATE.md](docs/UPDATE.md).
Upgrading from 0.6.1 needs a one-time extension remove/re-add (the
extension ID became stable in 1.0.0) — see INSTALL.md.

### Build from source

Prerequisites: Rust (via [rustup](https://rustup.rs)), Node 20+, and on
Debian/Ubuntu-family systems the Tauri system libraries:

```sh
sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev \
  libayatana-appindicator3-dev librsvg2-dev patchelf \
  build-essential curl wget file libssl-dev libxdo-dev
```

Desktop app:

```sh
cd desktop
npm install
npm run build                 # typecheck + Vite bundle
cd src-tauri && cargo run     # dev run
# packaging: cargo install tauri-cli --version '^2' && cargo tauri build
```

Browser extension + native host:

```sh
cd extension
npm install
npm run build                 # -> extension/dist/ (the load-unpacked folder)
cd native-host && cargo build --release
```

Then load `extension/dist/` via your browser's extensions page
(Developer mode → Load unpacked) and install the native host. The
manifest carries a public key, so the extension ID is always
`lnmjggjahkpagcloodbhlmojfmgphgka` — nothing to copy:

```sh
extension/install/install.sh \
  --host-binary extension/native-host/target/release/samrev-native-host
```

Restart the browser completely afterwards. Do not move the extension
folder afterwards: the browser tracks an unpacked extension by path
(the ID itself no longer depends on the folder).

## Importing from another manager

In the app: **Security → Import logins**. Supported: Bitwarden JSON
(including notes, cards, identities and TOTP), Chrome CSV, generic CSV.
Duplicates are skipped and reported.

⚠️ Export files from other managers are **plaintext**. Import, then delete
the source file immediately and empty the system trash.

## Backups and recovery — read this

- **Security → Encrypted backup → Export backup** after big changes. Keep
  at least one copy off this computer (USB stick or another disk).
- **Security → Recovery kit → Generate recovery code** immediately after
  creating your vault. Write it on **paper**, store it offline. Never
  screenshot it, never put it in cloud notes or chat. Anyone with this
  code can open your vault.
- After restoring a backup, generate a **fresh** recovery code — the old
  one does not carry over.

## Project structure

```
vault-core/    Rust vault library: crypto, vault format, generator, TOTP
desktop/       Tauri 2 desktop app (vanilla TypeScript frontend, no framework)
  src-tauri/command-core/   all command logic + extension IPC, Tauri-independent
extension/     Brave/Chromium MV3 extension (TypeScript + esbuild)
  native-host/ Rust native-messaging host (frame proxy, no vault access)
  install/     native-host manifest templates + install.sh
docs/          logo, sample-data screenshots, demo GIF, UPDATE.md
scripts/       samrev-update.sh — explicit terminal updater
INSTALL.md     end-user install guide (Linux)
SECURITY.md    threat model and how to report vulnerabilities
```

Design notes worth knowing: the frontend is vanilla TypeScript with
hand-built SVG charts (tiny bundle, pixel-faithful design); `command-core`
is a separate crate so the security-relevant logic compiles and tests
without webkit/gtk system libraries; the native host deliberately does
not depend on the vault crates, so it can never read the vault.

## Tests

139 tests, all passing at v1.0.0:

```sh
cd vault-core && cargo test                    # 47 tests
cd desktop/src-tauri/command-core && cargo test # 56 tests
cd extension/native-host && cargo test          # 7 tests
cd extension && npm install && npm test         # 29 tests
```

Coverage includes wrong-password and tampered-file rejection, locked-vault
refusal, host-matching attack cases (`example.com.evil.com`,
`example.com@evil.com`, subdomain confusion), RFC 6238 TOTP vectors, and a
clean-profile end-to-end run (create → all item types + Authenticator
account → backup → restore → recovery kit → import → locked IPC
refusal), Authenticator QR/logo/export rules, and DTO secrecy (secrets
never appear in anything sent to the UI).

## Roadmap

- Independent security audit (the big one).
- Signed releases (minisign) with the public key pinned in the updater.
- Android app, after the desktop v1.0.0 has run stably.
- Chrome Web Store / Firefox builds, if the native-host story allows it
  without weakening the model.
- Optional user-carried sync guidance (encrypted backup on your own
  storage) — still no server.
- More Linux packaging (Flatpak) and, later, other platforms.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports go through
[SECURITY.md](SECURITY.md), never public issues with exploit details.

## License

SamRev Vault Password Manager is free software licensed under the
**GNU Affero General Public License v3.0** (AGPL-3.0). See
[LICENSE](LICENSE) for the full text. In short: you may use, study,
modify and share this software, and if you distribute a modified version
— including running it as a network service — you must offer its source
code under the same license.

## Keywords

password-manager, authenticator, totp, 2fa, linux, rust, tauri,
local-first, privacy, security, brave, chromium-extension, appimage,
argon2id, xchacha20-poly1305, offline, open-source
