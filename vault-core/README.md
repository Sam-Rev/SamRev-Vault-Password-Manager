# SamRev Vault Core (v1.0.0)

The security heart of SamRev Password Management: a local-only, encrypted
vault library in Rust. A later Tauri desktop app (Phase 2) will wrap this
crate; there is no UI here yet.

> **Honest limit:** this code has not been independently audited. Use sample
> data only. No real passwords until the Phase 6 hardening review passes.

## Crypto design

No custom cryptography. Established RustCrypto crates only:

- **Argon2id** (`argon2` crate) stretches the master password into a
  key-encryption key. Default parameters: **64 MiB memory, t=3, p=1** —
  stronger than the OWASP baseline (19 MiB, t=2). Random 16-byte salt.
  Parameters are stored in the file header so they can be raised later.
  Measured unlock time in a release build: ~255 ms on the build VM.
- A random **256-bit vault key** is generated at creation and *wrapped*
  (encrypted) with the key-encryption key. This is what makes a future
  master-password change cheap: re-wrap the vault key, don't re-encrypt
  everything.
- The vault payload is encrypted with **XChaCha20-Poly1305** AEAD
  (`chacha20poly1305` crate), a fresh random 24-byte nonce on every save.
- The **whole header is AEAD associated data** for the payload, and the
  header prefix is associated data for the wrapped key. Flipping any bit
  in the header or ciphertext makes unlock fail — tampering is detected,
  never silently accepted. Wrong password and tampered file deliberately
  produce the same error.
- Randomness comes from the OS CSPRNG via `getrandom`. The password
  generator uses rejection sampling (no modulo bias).
- Secrets are zeroized where practical (`zeroize`): keys on lock/drop,
  plaintext buffers after use, item passwords on delete/lock. The master
  password itself is never stored; only the derived key is held, and only
  while unlocked. Nothing secret is ever logged; `Debug` for `Vault` is
  redacted.

Site passwords are **encrypted, not hashed** — a hash is one-way and could
never be autofilled again.

## Vault file format (v1)

All integers little-endian:

```
magic "SAMREVPM" (8) | format version u32 | Argon2id m/t/p (3 x u32)
salt (16) | wrap nonce (24) | wrapped vault key (48 = 32 + 16 tag)
payload nonce (24) | payload length u64 | payload ciphertext (JSON + tag)
```

The payload is the JSON serialization of items + categories, encrypted as
a whole. Header KDF parameters are sanity-checked before use, so a crafted
file cannot force a huge allocation on unlock.

Saves are **atomic**: write a `0600` temp file in the same directory, fsync,
rename over the vault, fsync the directory. A crash mid-save leaves the old
or the new vault, never a half-written one.

## API sketch

```rust
use samrev_vault_core::{Vault, NewItem};

let mut vault = Vault::create("vault.samrev", master_password)?;
vault.add_item(NewItem { title: "GitHub".into(), /* ... */ ..Default::default() })?;
vault.save()?;
vault.lock();                       // keys zeroized, access refused
vault.unlock(master_password)?;
let hits = vault.search("git")?;    // title/username/url/category/tags
```

Plus: `update_item`, `delete_item`, `categories`, `add_category`,
`generate_password` (length, symbols/numbers toggles, exclude ambiguous),
and `estimate_strength` for the UI meter.

## Run it

Rust toolchain lives in `~/.cargo` (rustup, minimal profile + rustfmt/clippy).

```sh
export PATH="$HOME/.cargo/bin:$PATH"
cargo test              # 9 integration tests
cargo run --release --bin demo   # sample-data end-to-end demo, temp dir, cleans up
```

Tests cover: create/unlock round-trip, wrong password rejected, tampered
ciphertext rejected, tampered header rejected, CRUD + search + categories,
save/load persistence, locked vault refuses access, generator
length/charset rules, strength ordering.

The demo uses **fake sample data only**, in a temp directory, and deletes
it afterwards. No sample vault is left in the project folder.

## What Phase 2 needs from this core

- Tauri commands wrapping: create/unlock/lock, item CRUD, search,
  categories, generator, strength — the API above maps 1:1.
- Decide the on-disk vault location on Linux Mint (e.g. XDG data dir) and
  pass that path to `Vault::create` / `Vault::open_locked`.
- Auto-lock timer and clipboard clearing live in the app layer; they call
  `vault.lock()`.
- Not yet in the core (later phases): master-password change, encrypted
  backup/restore + recovery kit, import, password history/trash, TOTP and
  other item types, extension native messaging.

## Phase 3 additions (2026-12-27)

- **Vault format v2**: master slot at the same offsets as v1, then a recovery
  flag and, when enabled, a recovery slot (own Argon2id params/salt/nonce,
  vault key wrapped under a key derived from the recovery code), then the
  payload. v1 files still open; the first save upgrades them to v2 with an
  empty recovery slot. The payload AEAD binds the whole header, so tampering
  with either slot is detected. The recovery wrap is slot-local by design so
  master-password changes and per-save re-wrapping never break recovery.
- **Recovery code**: 8 groups of 4, Crockford base32, 160 bits from the OS
  CSPRNG. Input is normalized (case/dashes/spaces, O→0, I/L→1). Only the
  wrapped slot is stored — never the code. Regenerating invalidates the old
  code once the new one is confirmed. Recovery unlock forces setting a new
  master password; the code stays valid until regenerated.
- **Encrypted backup**: separate versioned format (`SAMREVBK`), Argon2id
  (64 MiB/t=3) + XChaCha20-Poly1305, header as associated data. Contains all
  items including trash and history, plus categories. There is **no
  plaintext export**. Restore validates fully before writing anything, so a
  wrong backup password or tampered backup leaves the existing vault
  untouched. A restored vault gets a fresh vault key and no recovery slot —
  generate a fresh recovery code after restoring.
- **Master-password change**: verifies the current password, re-wraps the
  vault key with a fresh salt; the old password stops working and the
  recovery slot keeps working.
- **Password history + trash**: changing a password archives the previous
  one (cap 20, inside the encrypted payload); delete is a soft delete to
  trash, excluded from lists/search/stats, with restore and permanent
  delete. New fields are `#[serde(default)]`, so pre-Phase-3 payloads load.
- Tests: 20 integration tests (backup round-trip/wrong password/tamper,
  recovery unlock/wrong code/regeneration, master change, history, trash,
  hand-built v1 file compatibility, old-payload defaults), clippy clean.

## Generator upgrade (2026-12-27, before Phase 5)

- Password: length 12–128, include toggles for A-Z / a-z / 0-9 / symbols
  (symbol set exactly `!@#$%^&*`), minimum numbers and minimum special
  enforced exactly, avoid-ambiguous option. Invalid combinations (no class
  enabled, a minimum whose class is off, minimums that cannot fit the
  length including guaranteed class slots) are rejected with clear errors,
  never silently ignored. CSPRNG rejection sampling throughout.
- Passphrase: EFF large wordlist (7,776 words, Electronic Frontier
  Foundation, CC BY 3.0 US; attribution in `src/eff_large_wordlist.txt`),
  3–12 words, separator `-`/`_`/`.`/space, optional capitalization and one
  appended digit. Entropy reported honestly: words × log2(7776) ≈ 12.92
  bits/word, plus log2(10) when the digit is included.
- Username: adjective+noun word mode (separator, capitalize, optional
  2-digit suffix) or random-characters mode (8–32). No uniqueness claim.
- Tests: 31 total in this crate (generator rules incl. minimums over many
  samples, invalid combos, wordlist size/uniqueness, passphrase/username
  shapes).

## Phase 5 additions — item types + TOTP (2026-12-27)

- **Item types**: `login | note | card | identity` (`ItemType`, payload
  field `"type"`). One flat `Item` struct; type-specific fields
  (`note_body`; `cardholder`/`card_number`/`expiry`/`cvv`; identity
  `full_name`/`email`/`phone`/`address`/`city`/`postal_code`/`country`)
  and the login `totp` config are all `#[serde(default)]`, and a missing
  `type` defaults to login — so pre-Phase-5 vaults and backups load
  unchanged (migration test with an old payload shape). Trash, backup,
  and restore carry the new types as-is; password history is logins-only.
- **TOTP** (`src/totp.rs`): RFC 6238 with RustCrypto `hmac` over
  `sha1`/`sha2` (SHA1/SHA256/SHA512) and base32 via `data-encoding` — no
  hand-rolled HMAC or base32. Parses `otpauth://totp/...` URIs
  (algorithm/digits 6-or-8/period/issuer/account) and raw base32 secrets
  (spaces/hyphens/case/padding normalized, too-short or malformed
  secrets rejected with clear, secret-free errors). The secret is stored
  normalized, only inside the encrypted payload. All 18 RFC 6238
  Appendix B vectors (6 times x 3 algorithms, 8 digits) pass in tests.
- **Cards**: brand is derived from the number prefix, never stored
  (`visa`/`mastercard` incl. the 2221-2720 range/`amex`/`other`);
  last-4 is derived for display. Full number and CVV are payload-only
  secrets, wiped with the item.
- **Search** crosses types on title/category/tags/type name plus
  type-specific non-secret fields (login username/url; card
  cardholder/brand/last-4/expiry; identity contact fields). Passwords,
  TOTP secrets, note bodies, notes, full card numbers, and CVVs are
  never searched.
- Tests: 41 total in this crate (11 unit incl. RFC vectors and brand
  detection, 30 integration incl. old-payload migration and a
  types/TOTP/card/identity round-trip through save, trash, and encrypted
  backup/restore), clippy clean.

## Authenticator tab — standalone TOTP accounts (v1.0.0 work, 2026-12-28)

- **Dedicated model, not a new item type**: `AuthenticatorAccount`
  (issuer, account, `TotpConfig`, optional custom logo, timestamps,
  trash timestamp) lives beside `items` in the encrypted payload as
  `authenticator_accounts`. A dedicated model keeps standalone 2FA
  accounts out of vault search, stats/health, categories, and the
  browser extension by construction, and avoids reworking every
  item-type consumer. The top-level issuer/account are authoritative;
  the copies inside `TotpConfig` are cleared on add/update.
- **Migration-safe**: the new payload field is `#[serde(default)]`, so
  a v0.6.1-shaped payload (items + categories only) loads with an
  empty Authenticator list; vault file format, master slot, and
  recovery slot are untouched. A test hand-builds a v0.6.1-shaped v2
  vault **with a recovery slot**, unlocks with master and recovery,
  adds an account, saves, and proves both still work. Old backups
  (no `kind`, no `authenticator_accounts`) restore as full backups
  with an empty list. Note the reverse is not true: an older app
  restoring a new full backup would ignore (lose) the accounts —
  upgrade, don't downgrade, once accounts exist.
- **CRUD + trash + search**: add/update (issuer required, TOTP
  validated by the existing parser rules: SHA1/256/512, 6/8 digits,
  period), soft-delete to trash, restore, permanent delete, and
  `empty_trash` now empties items and accounts together. Search hits
  issuer/account only, never the secret.
- **Custom logo**: optional `custom_logo_png_base64` stored inside
  the encrypted vault. The core shape-checks it (PNG base64 magic,
  size cap ~128 KiB); the command layer does the real work (raster
  only, decode + shrink + re-encode to PNG — SVG rejected).
- **Backups**: the full encrypted backup now includes Authenticator
  accounts (including trashed ones) and restore carries them.
  `export_authenticator_backup` writes the same encrypted format
  marked `"kind": "authenticator"` with no items/categories;
  `restore_backup` **refuses** such a file before writing anything,
  so it can never replace a real vault with an empty one.
  `import_authenticator_backup` merges accounts from an
  authenticator-only or full backup into an unlocked vault, skipping
  duplicates (issuer+account+secret) and never touching items.
  There is still no plaintext export.
- Tests: 47 total in this crate (11 unit, 31 vault integration, 5
  Authenticator integration incl. the v0.6.1-shaped payload with
  recovery, old-backup restore, export/import merge + dedupe, and
  full-restore refusal), clippy clean.
