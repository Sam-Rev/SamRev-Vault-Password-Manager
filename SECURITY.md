# Security Policy

SamRev Password Management is a local-only password manager. There is no
server, no account system and no telemetry — the entire security surface is
the code in this repository running on the user's own machine.

## Reporting a vulnerability

Please report security issues **privately**, not as a public issue with
exploit details:

- Preferred: GitHub private vulnerability reporting on this repository
  (Security tab → "Report a vulnerability"), once the repository is public.
- Include: affected version, component (vault-core / desktop / extension /
  native-host), steps to reproduce with **sample data only**, and impact.

Never send a real vault file, master password, backup password or recovery
code in a report. A proof of concept built on a throwaway sample vault is
always enough.

You can expect an acknowledgement within a few days. Fixes for confirmed
issues are prioritised over features, and credit is given in the release
notes unless you prefer otherwise.

## Supported versions

Only the latest release receives security fixes. At the time of writing
that is **v1.0.0**.

## Audit status — read this first

This project has had an **internal hardening review**, not an independent
security audit. At v1.0.0 that review covered: 139 automated tests
(vault-core 47, command-core 56, native-host 7, extension 29) including a
clean-profile end-to-end run with an Authenticator account; `cargo audit`
on all four Rust lockfiles (no known vulnerabilities; two RUSTSEC
*unsound-code* warnings for `lru 0.12.5` pulled in by the `rqrr` QR
decoder — no compatible upgrade yet — and one yanked `field-offset`
via GTK/Tauri); an OSV check of the 83 unique locked JS packages (clean;
the official `npm audit` endpoint was unreachable from the build
environment, so that verdict is still outstanding); clippy
`-D warnings` clean on all Rust crates; CSP/capabilities/extension
permissions re-review; file/socket permission checks (vault `0600`,
app-data dir `0700`, IPC socket `0600`); and a secrets-hygiene grep (no
secret logging, no plaintext export, no network code in the app or
extension — the only network code is the explicit, user-run
`scripts/samrev-update.sh`). The app is also in daily real use by its
author on Linux Mint.

None of that is a substitute for an independent audit, and no security
claim in this repository should be read as one.

## Threat model summary

**Protected against**

- Theft of the vault file or an encrypted backup (Argon2id 64 MiB/t=3
  wrapping a random vault key; XChaCha20-Poly1305 payload; header bound as
  AEAD associated data, so tampering is detected).
- A malicious or compromised website trying to harvest credentials:
  fill is click-only, exact-host only (with/without `www`), re-validated
  in Rust before any password is released; lookalike hosts
  (`example.com.evil.com`, `example.com@evil.com`, subdomains) never match.
- A locked or absent desktop app: the extension shows no data and every
  IPC request refuses while locked.
- The browser extension itself being compromised or inspected: it holds
  no vault copy, stores no passwords (generator settings only), and the
  native-messaging host it talks to has no vault access — it only proxies
  frames to the desktop app's local Unix socket.
- Shoulder-surfing basics: auto-lock, reveal auto-hide (15 s), clipboard
  auto-clear (30 s), masked cards (brand + last 4).

**Not protected against**

- Malware or another process running as your user while the vault is
  unlocked. A local password manager cannot defend against a compromised
  machine; keep your system clean and lock the vault when away.
- A weak master password. Argon2id slows guessing; it cannot save
  `password123`. Use a long passphrase.
- Losing both the master password and the paper recovery code. There is
  no reset and no backdoor, by design.
- Plaintext export files from other managers during import. Delete them
  immediately after importing (the app warns about this).
- Physical access to an unlocked session.

## Design rules that will not change silently

- No custom cryptography — established RustCrypto crates only.
- No network code, analytics or telemetry in any component.
- No plaintext export of the vault.
- No autofill without an explicit user click; no non-exact-host fill.
- The extension and native host never gain vault access.

Any change to these rules is a breaking security decision and will be
called out prominently in release notes.
