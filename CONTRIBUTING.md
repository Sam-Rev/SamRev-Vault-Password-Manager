# Contributing

Thanks for your interest in SamRev Password Management. This is a small,
security-first project; the rules below keep it that way.

## Before you start

- Read the security model and honest limits in [README.md](README.md) and
  [SECURITY.md](SECURITY.md). The design rules listed there (no custom
  crypto, no network code, no plaintext export, click-only exact-host
  fill, extension holds no vault, no fetched favicons/logos, Authenticator
  secrets never reach the UI) are not negotiable in a pull request —
  open an issue to discuss first if you think one should change.
- Security vulnerabilities go through [SECURITY.md](SECURITY.md), never a
  public issue with exploit details.
- **Sample data only**, always: in tests, screenshots, issues and pull
  requests. Never attach a real vault, backup, password or recovery code.

## Development setup

Prerequisites: Rust (rustup), Node 20+, and the Tauri system libraries on
Debian/Ubuntu-family systems (see README "Build from source").

```sh
cd vault-core && cargo test                     # 47 tests
cd desktop/src-tauri/command-core && cargo test # 56 tests
cd extension/native-host && cargo test          # 7 tests
cd extension && npm install && npm test         # 29 tests
cd desktop && npm install && npm run build      # frontend typecheck + bundle
```

All tests must pass, and Rust code must be `cargo clippy`-clean, before a
change is merged. New behaviour needs new tests — especially anything
touching crypto, host matching, import parsing, Authenticator QR/logo handling or the IPC protocol.

## Pull requests

- Keep changes small and focused; explain the *why*, not just the *what*.
- Match the existing style: vanilla TypeScript (no framework) in the
  frontends, security logic in Rust (`vault-core` / `command-core`), thin
  wrappers in the Tauri shell and extension.
- Do not add dependencies lightly. Every new crate/package is attack
  surface in a password manager; justify it in the PR description.
- UI changes: include a sample-mode screenshot (the SAMPLE DATA badge must
  be visible) so the design can be reviewed without a real vault.
