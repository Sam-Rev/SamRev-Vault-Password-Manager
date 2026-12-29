# SamRev Password Management — Install guide (Linux)

Version 1.0.0 — first public version. Local only: no account, no cloud,
no telemetry. Your vault is one encrypted file on your own PC. The app
itself never checks for updates and never touches the network; updating
is one terminal command **you** run when you decide to (see
[docs/UPDATE.md](docs/UPDATE.md)).

> Honest note: this app was built and tested carefully (139 automated
> tests), but it has **not** had an independent security audit. Keep an
> encrypted backup (step 6) and your recovery code on paper (step 4).

## What's new in 1.0.0

- **Authenticator tab**: standalone 2FA accounts (QR upload, manual
  secret, or otpauth paste), 6 compact cards per row, bundled local site
  logos (never fetched from the network), edit/delete, encrypted
  export/import. Codes are computed in Rust; secrets never reach the UI.
- **Animated Vault Pulse dashboard**: count-ups, chart draw-ins, gauge,
  heatmap and bars — all respecting `prefers-reduced-motion`.
- **Stable extension ID**: the extension manifest now carries a public
  key, so its ID is always `lnmjggjahkpagcloodbhlmojfmgphgka`, on every
  machine and from any folder. The native-host installer needs no ID
  typed in anymore.
- **Terminal updater** (`samrev-update.sh`): checksum-verified updates
  from GitHub Releases, or offline from a downloaded folder. Nothing
  updates silently.
- Sample/demo data is richer (39 sample items, 18 sample authenticator
  accounts) and clearly labelled SAMPLE DATA.

## Upgrading from 0.6.1

Your vault is preserved — 1.0.0 reads the 0.6.1 vault format (the new
Authenticator accounts simply start empty). Two things to do:

1. Install the new app over the old one:
   `sudo apt install ./samrev-password-management_1.0.0_amd64.deb`
   (or replace your AppImage file).
2. **One-time extension migration.** The 0.6.1 extension had no fixed
   key, so its ID came from its folder path. The 1.0.0 extension has the
   fixed ID above, so the browser sees it as a **new** extension:
   - Unzip `samrev-extension-1.0.0.zip` over your existing extension
     folder (same folder as before).
   - Run `./install-extension.sh` (no ID needed now).
   - In `brave://extensions`: **remove the old SamRev card**, then
     **Load unpacked** and select the same extension folder, re-pin the
     toolbar icon, and **restart the browser completely**.
   - Generator settings stored in the old extension do not carry over.
     Your vault and logins are unaffected.

After that, future updates are the one terminal command in
[docs/UPDATE.md](docs/UPDATE.md) — no more removing/re-adding the
extension, and its folder stays put.

Release files: the `.deb`, the AppImage, `samrev-extension-1.0.0.zip`,
`samrev-native-host`, `install-extension.sh`, `samrev-update.sh`,
`INSTALL.md`, `UPDATE.md` and `SHA256SUMS`. The convenience bundle
`samrev-install-bundle-1.0.0.zip` contains everything **except the
AppImage** (kept separate so the bundle stays small; download the
AppImage on its own if you want the portable build).

## 0. Verify the downloads (recommended)

In the folder with the release files:

```sh
sha256sum -c SHA256SUMS
```

Every line should say `OK`. If one says `FAILED`, do not install that
file. (Inside the install bundle, which has no AppImage, use
`sha256sum -c --ignore-missing SHA256SUMS`.) Honest limit: `SHA256SUMS` ships in the same GitHub Release as the
files, so it proves the downloads are not corrupted — it is not a
signature and cannot prove a compromised GitHub account did not replace
both. Signing is planned before a wide public release.

## 1. Install the desktop app — pick ONE

### Option A: .deb (best for Linux Mint / Debian / Ubuntu)

```sh
sudo apt install ./samrev-password-management_1.0.0_amd64.deb
```

Then launch **SamRev Password Management** from the Mint menu. Needs
`libwebkit2gtk-4.1-0` and `libgtk-3-0` (apt pulls them in automatically).

### Option B: AppImage (portable, other distributions)

```sh
chmod +x SamRev-Password-Management_1.0.0_amd64.AppImage
./SamRev-Password-Management_1.0.0_amd64.AppImage
```

The AppImage bundles its WebKitGTK/GTK libraries, so no install is
needed. Honest baseline: it was built on Ubuntu 24.04 (glibc 2.39), and
glibc itself is **not** bundled, and the bundled libraries need
glibc 2.38 or newer (Linux Mint 22+, Ubuntu 24.04+, Debian 13+,
Fedora 39+, Arch, …; Debian 12 / Mint 21 are too old for the
AppImage). On older systems use the .deb or build from
source. If it complains about FUSE on Mint, install it once:
`sudo apt install libfuse2t64` (older Mint: `libfuse2`). Without FUSE
you can still run it with `--appimage-extract-and-run`.

## 2. First run — create your vault

1. Choose a **master password**: long is strong. A passphrase of 5–6
   random words beats a short complicated one. This password unlocks
   everything; there is no "forgot password" email reset — by design.
2. Click **Create vault**.

Your vault file lives at:

```
~/.local/share/com.samrev.passwordmanagement/vault.samrev
```

It is encrypted (Argon2id + XChaCha20-Poly1305), readable only by your
user account (0600, in a 0700 folder). You never need to open it by hand.

## 3. Recovery kit — do this immediately

In the app: **Security → Recovery kit → Generate recovery code**.

- Write the code on **paper**. Store it somewhere safe and offline.
- Never screenshot it, never put it in cloud notes or chat.
- Anyone with this code can open your vault. If you lose both the master
  password and this code, the vault cannot be opened — not even by us.

## 4. Browser extension (Brave Origin / Brave / Chromium)

1. Unzip `samrev-extension-1.0.0.zip` somewhere permanent, for example
   `~/samrev-extension/`. Do not move or rename that folder afterwards;
   the browser tracks the unpacked extension by path.
2. In Brave Origin open `brave://extensions`, turn on **Developer mode**
   (top right), click **Load unpacked**, and select the unzipped folder
   (the one containing `manifest.json`). Its ID will be
   `lnmjggjahkpagcloodbhlmojfmgphgka` — that is expected and fixed.
3. Install the native host (the small bridge between browser and app).
   From the release folder:

   ```sh
   ./install-extension.sh            # stable ID is the default
   ./install-extension.sh --dry-run  # preview only
   ```

   This copies `samrev-native-host` to `~/.local/bin/` and writes the
   native-messaging manifest for Brave Origin, Brave, and Chromium
   (whichever config folders exist; `--browser` to pick one). Existing
   manifests are backed up first.
4. **Restart the browser completely**, start the SamRev desktop app,
   unlock your vault, open a login page, and click the SamRev toolbar
   icon.

The extension never stores passwords, holds no vault copy, and never
fills without your click. It only works while the desktop app is running
and unlocked, and only on the exact site a login was saved for.

## 5. Authenticator (2FA codes)

**Authenticator → Add account**: upload a QR image, type the secret
manually, or paste an `otpauth://` link. QR decoding happens locally in
Rust; the secret never reaches the UI and the image is discarded. Site
logos come from a bundled local set — nothing is fetched, so the app
never reveals which services you use. Export is encrypted-only
(`.samrevbk`); there is deliberately no plaintext export.

## 6. Backups — your safety net

In the app: **Security → Encrypted backup → Export backup**. Pick a
place with **Browse…** (a USB stick or another disk is best — not only
this PC) and set a backup password. The full backup includes your
Authenticator accounts. Do this after big changes, and keep at least one
copy off this computer.

To restore: **Security → Encrypted backup → Restore backup**, pick the
file, enter the backup password, and choose a new master password.
After restoring, generate a **fresh recovery code** (step 3) — the old
one does not carry over.

Importing from Bitwarden/Chrome: **Security → Import logins → Browse…**.
Export files from other managers are plaintext — delete the source file
right after importing, and empty the system trash.

## 7. Updating later (terminal)

```sh
~/Apps/samrev/samrev-update.sh --dry-run   # preview, writes nothing
~/Apps/samrev/samrev-update.sh             # checksum-verified update
~/Apps/samrev/samrev-update.sh --appimage  # AppImage instead of .deb
```

One-time setup (telling the updater which GitHub repo to use) and all
options are in [docs/UPDATE.md](docs/UPDATE.md). Your vault file is
never touched by an update, and the extension folder is updated in
place — afterwards just restart the browser.

## 8. Daily use

- **Auto-lock** defaults to 5 minutes idle (change it in the top bar).
- Copying a password or 2FA code clears the clipboard after 30 seconds.
- Revealed passwords hide again after 15 seconds.
- The **Health** tab lists weak, reused, and old passwords to fix first.

## 9. Uninstall

```sh
sudo apt remove sam-rev-password-management   # if you used the .deb
```

For the AppImage, just delete the file. To remove the extension: delete
it from `brave://extensions`, then delete `~/.local/bin/samrev-native-host`
and `com.samrev.passwordmanagement.json` from your browser's
`NativeMessagingHosts` folder.

Uninstalling does **not** delete your vault. To erase everything, also
delete `~/.local/share/com.samrev.passwordmanagement/` — only after you
are sure you have a backup, because there is no undo.
