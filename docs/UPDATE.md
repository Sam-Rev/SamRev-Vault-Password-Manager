# Updating SamRev Password Management

The app itself is fully offline. It never checks for updates, never phones
home, and has no telemetry. Updating is one command **you** run in a
terminal, when you decide to. Nothing updates silently.

## One-time setup (after the GitHub repo exists)

The updater deliberately has no built-in download source yet, because the
public repo does not exist at packaging time and a guessed default would be
worse than a clear error. Once the repo is created, set it once:

```sh
echo 'export SAMREV_REPO=Sam-Rev/SamRev-Vault-Password-Manager' >> ~/.bashrc
```

Open a new terminal afterwards.
(Or pass `--repo Sam-Rev/SamRev-Vault-Password-Manager` on every run instead.)

Keep the updater somewhere permanent, for example:

```sh
mkdir -p ~/Apps/samrev
cp samrev-update.sh ~/Apps/samrev/
chmod +x ~/Apps/samrev/samrev-update.sh
```

## Update to the latest version (.deb, Linux Mint)

```sh
~/Apps/samrev/samrev-update.sh --dry-run   # preview: downloads/writes nothing
~/Apps/samrev/samrev-update.sh             # the real update
```

It will: ask GitHub for the latest release, download the .deb, extension
zip, native host and `SHA256SUMS` to a temp folder, verify every checksum
(`sha256sum -c`, nothing installs on failure), ask you to confirm, install
the .deb with `sudo apt install` (your password), update the extension
folder in place, re-run the native-host installer, and remind you to
**restart the browser completely**. Your vault file is never touched.

Useful variants:

```sh
~/Apps/samrev/samrev-update.sh --version 1.0.0   # a specific version (also rollback)
~/Apps/samrev/samrev-update.sh --yes             # skip the confirm prompt
~/Apps/samrev/samrev-update.sh --help            # all options
```

Already downloaded a release folder by hand? Same checks, no network:

```sh
~/Apps/samrev/samrev-update.sh --from-dir ~/Downloads/samrev-1.0.0 --version 1.0.0
```

## Update the AppImage instead

```sh
~/Apps/samrev/samrev-update.sh --appimage
```

No sudo. The AppImage is replaced at the stable path
`~/Applications/SamRev-Password-Management.AppImage` (so shortcuts keep
working), after checksum verification. The extension and native host are
updated the same way. Rollback: re-run with `--appimage --version <older>`.

First AppImage install: run the same command once — it creates
`~/Applications/` and puts the AppImage there — then launch it:

```sh
~/Applications/SamRev-Password-Management.AppImage
```

## The extension folder rule

- The extension lives in **one permanent folder**, default
  `~/samrev-extension` (an existing `~/Apps/samrev-extension` is detected
  and kept). The updater replaces its **contents in place** and keeps a
  timestamped backup next to it (`~/samrev-extension.bak-...`).
- **Do not move or rename that folder** after loading it in the browser:
  the browser tracks the unpacked extension by path, and moving it makes
  the browser lose it. (You would have to Load unpacked again.)
- The extension ID itself no longer depends on the folder: the manifest
  carries a public key that fixes the ID to
  `lnmjggjahkpagcloodbhlmojfmgphgka` on every machine. That is why the
  native-host installer needs no ID typed in anymore:

  ```sh
  ./install-extension.sh            # stable ID is the default
  ./install-extension.sh --dry-run  # preview only
  ```

- First time only: `brave://extensions` → Developer mode → **Load
  unpacked** → select the extension folder, then restart the browser.
- **Upgrading from 0.6.1 (one-time):** the 0.6.1 extension had no fixed
  key, so its ID came from its folder path. The v1.0.0 extension has the
  fixed ID above, so the browser sees it as a **new** extension: remove
  the old SamRev card on `brave://extensions`, Load unpacked from the same
  folder, re-pin the toolbar icon, restart the browser. Generator settings
  stored in the old extension do not carry over; your vault is unaffected.

## First install (summary)

```sh
sha256sum -c SHA256SUMS                                   # verify downloads
sudo apt install ./samrev-password-management_1.0.0_amd64.deb
mkdir -p ~/samrev-extension
unzip samrev-extension-1.0.0.zip -d ~/samrev-extension
./install-extension.sh                                    # no ID needed
```

Then Load unpacked from `~/samrev-extension`, restart the browser, create
your vault, and write the recovery code on paper (full steps in
INSTALL.md). After that, updates are the one command above.

## Checksums and signing — honest status

v1.0.0 is **checksum-only**: `SHA256SUMS` comes from the same GitHub
Release as the files, so it proves downloads are not corrupted, but not
that a compromised GitHub account could not replace both. Minisign signing
was evaluated and deliberately deferred until there is an offline signing
key, a public key pinned in the updater, and a release process that always
signs — worth adding before a wide public release. Until then, only run an
updater copy you trust, against a repo you trust.

## Maintainer note (not for end users)

The extension **private** key lives at `.private/extension-key.pem` in the
project folder (permissions 600, covered by `.gitignore`). **Never commit
it, never put it in a release.** It is only needed later for web-store
(.crx) packaging. The public key in `extension/manifest.json` is safe to
publish — it is what fixes the extension ID. Losing the private key does
not break installed extensions; it only means a future store package would
need a new key and therefore a new ID.
