#!/usr/bin/env bash
# SamRev Password Management — terminal updater (Linux).
#
# Explicit, user-run only. The app itself stays fully offline: no silent
# auto-update, no update check in the app, no telemetry. This script is the
# ONLY part that touches the network, and only when you run it yourself.
#
# What it does, in order:
#   1. Resolves the target version (latest GitHub Release, or --version).
#   2. Downloads the .deb (or AppImage with --appimage), the extension zip,
#      the native host, install-extension.sh and SHA256SUMS to a temp dir.
#   3. Verifies every downloaded file against SHA256SUMS (sha256sum -c).
#      Nothing is installed if a checksum fails or a file is unlisted.
#   4. Asks for confirmation, then installs the .deb with sudo apt install
#      (or replaces the AppImage file; no sudo needed for AppImage).
#   5. Updates the extension folder IN PLACE (same path, stable ID), then
#      re-runs the native-host installer (stable extension ID is its
#      default; nothing to copy or type).
#   6. Reminds you to restart the browser completely.
# Your vault is never touched by this script.
#
# Usage:
#   SAMREV_REPO=owner/name ./samrev-update.sh
#   ./samrev-update.sh --repo owner/name
#   ./samrev-update.sh --repo owner/name --version 1.0.0
#   ./samrev-update.sh --repo owner/name --appimage
#   ./samrev-update.sh --repo owner/name --dry-run
#   ./samrev-update.sh --from-dir /path/to/downloaded/release   # offline
#
# Options:
#   --repo owner/name     GitHub repo hosting releases. Or set SAMREV_REPO.
#                         Default: Sam-Rev/SamRev-Vault-Password-Manager.
#                         Override once, e.g. in ~/.bashrc:
#                           export SAMREV_REPO=Sam-Rev/SamRev-Vault-Password-Manager
#   --version X.Y.Z       Install this version instead of the latest.
#   --appimage            Update the AppImage instead of the .deb.
#   --extension-dir DIR   Extension folder to update in place.
#                         Default: ~/samrev-extension if it exists, else
#                         ~/Apps/samrev-extension if that exists, else
#                         ~/samrev-extension (created; Load unpacked once).
#                         Or set SAMREV_EXTENSION_DIR.
#   --appimage-dir DIR    Where the AppImage lives (default ~/Applications).
#   --from-dir DIR        Use already-downloaded release files from DIR
#                         instead of GitHub (checksums still verified).
#   --yes                 Skip the confirmation prompt (sudo may still ask
#                         for your password in .deb mode).
#   --dry-run             Print exactly what would happen; write nothing,
#                         download nothing.
#   -h, --help            This help.
#
# Signing — honest status (v1): checksum-only. SHA256SUMS is downloaded from
# the same GitHub Release as the files, so it proves the downloads are not
# corrupted, but it does NOT prove authenticity if the GitHub account or
# release were compromised. Minisign signing was evaluated and deliberately
# deferred: it needs an offline signing key, a public key pinned in this
# script, and a release process that always signs — worth adding before a
# wide public release, not half-added now. Until then: only run this script
# from a copy you trust, against a repo you trust.
set -euo pipefail

# Stable extension identity (public key in extension/manifest.json fixes the
# ID across folders/machines). The downloaded extension must carry this exact
# public key, otherwise the native host would allow-list the wrong ID.
STABLE_EXTENSION_ID="lnmjggjahkpagcloodbhlmojfmgphgka"
STABLE_PUBLIC_KEY="MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu5MdkYqSHzAIS2WNO3+3Ze1fGjYfdtp5TT+P2llQZsGhXZXdMCC5eLK8e6CCYpd9IQnaQYdOXsz0gjySTTDD6bMXpmHWk2L1PG4B0oTlVM7Or+zwYFnPULLKGC5JXeXI1OohmKaKNtxyl9iwBynAjltjcx2XwUrNqCtrnvF5/dw9NSm/iT3mleKJiQbcZYl8pDd3nUdvnUiPBunT2iJWmQQGIRb/gevQW1yneWZbwiGqfrS59V9tReEGfd0mlWbNrsh4eyhhV+vx1mjsBqlNYYH6+0Url8l3swSo2QCXixa0a0sBthE7QS9HGbT8lHkThDRfenQT9wc1j9B9fFOc+wIDAQAB"

REPO="${SAMREV_REPO:-Sam-Rev/SamRev-Vault-Password-Manager}"
VERSION=""
USE_APPIMAGE=0
EXTENSION_DIR="${SAMREV_EXTENSION_DIR:-}"
APPIMAGE_DIR="$HOME/Applications"
FROM_DIR=""
ASSUME_YES=0
DRY_RUN=0

usage() {
  sed -n '2,60p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

die() { echo "ERROR: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --appimage) USE_APPIMAGE=1; shift ;;
    --extension-dir) EXTENSION_DIR="${2:-}"; shift 2 ;;
    --appimage-dir) APPIMAGE_DIR="${2:-}"; shift 2 ;;
    --from-dir) FROM_DIR="${2:-}"; shift 2 ;;
    --yes) ASSUME_YES=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage 0 ;;
    *) echo "Unknown argument: $1" >&2; usage 1 ;;
  esac
done

# --- validate inputs -------------------------------------------------------
if [ -n "$VERSION" ]; then
  VERSION="${VERSION#v}"
  printf '%s' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.-]+)?$' \
    || die "--version must look like X.Y.Z (got: $VERSION)"
fi

if [ -z "$FROM_DIR" ]; then
  if [ -z "$REPO" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "WARNING: no repo set. A real run would stop here." >&2
      echo "Set SAMREV_REPO=owner/name or pass --repo owner/name." >&2
      REPO="<owner/name>"
    else
      die "no GitHub repo configured. Pass --repo owner/name or set SAMREV_REPO=owner/name (see --help). Refusing to guess a download source for a password manager."
    fi
  elif ! printf '%s' "$REPO" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'; then
    die "--repo must look like owner/name (got: $REPO)"
  fi
fi

if [ -z "$EXTENSION_DIR" ]; then
  if [ -f "$HOME/samrev-extension/manifest.json" ]; then
    EXTENSION_DIR="$HOME/samrev-extension"
  elif [ -f "$HOME/Apps/samrev-extension/manifest.json" ]; then
    EXTENSION_DIR="$HOME/Apps/samrev-extension"
  else
    EXTENSION_DIR="$HOME/samrev-extension"
  fi
fi
case "$EXTENSION_DIR" in
  /*) ;;
  *) EXTENSION_DIR="$(pwd)/$EXTENSION_DIR" ;;
esac

for tool in curl sha256sum unzip; do
  command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
done

# --- resolve version -------------------------------------------------------
if [ -z "$VERSION" ]; then
  if [ -n "$FROM_DIR" ]; then
    die "--from-dir needs --version X.Y.Z so the right asset names are used."
  elif [ "$DRY_RUN" -eq 1 ]; then
    VERSION="<latest>"
    echo "[version] dry-run: would query https://api.github.com/repos/$REPO/releases/latest"
  else
    echo "[version] asking GitHub for the latest release of $REPO ..."
    latest_json="$(curl -fsSL --proto '=https' --tlsv1.2 \
      -H 'Accept: application/vnd.github+json' \
      "https://api.github.com/repos/$REPO/releases/latest")" \
      || die "could not query GitHub releases for $REPO (network? repo name? no release yet?)"
    VERSION="$(printf '%s' "$latest_json" \
      | grep -o '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' | head -n1 \
      | sed 's/.*"\([^"]*\)"$/\1/')"
    VERSION="${VERSION#v}"
    [ -n "$VERSION" ] || die "could not read tag_name from the GitHub response."
    echo "[version] latest release: $VERSION"
  fi
fi

# --- asset names (must match the release packaging) -------------------------
if [ "$USE_APPIMAGE" -eq 1 ]; then
  APP_ASSET="SamRev-Password-Management_${VERSION}_amd64.AppImage"
else
  APP_ASSET="samrev-password-management_${VERSION}_amd64.deb"
fi
EXT_ASSET="samrev-extension-${VERSION}.zip"
ASSETS=("$APP_ASSET" "$EXT_ASSET" "samrev-native-host" "install-extension.sh" "SHA256SUMS")
BASE_URL="https://github.com/$REPO/releases/download/v$VERSION"

echo "[plan] version:        $VERSION"
if [ -n "$FROM_DIR" ]; then
  echo "[plan] source:         local folder $FROM_DIR"
else
  echo "[plan] source:         $BASE_URL/"
fi
echo "[plan] app asset:      $APP_ASSET"
echo "[plan] extension:      $EXT_ASSET -> $EXTENSION_DIR (in place, ID $STABLE_EXTENSION_ID)"
if [ "$USE_APPIMAGE" -eq 1 ]; then
  echo "[plan] app install:    replace $APPIMAGE_DIR/SamRev-Password-Management.AppImage (no sudo)"
else
  echo "[plan] app install:    sudo apt install ./$APP_ASSET"
fi
echo "[plan] native host:    re-run install-extension.sh (stable ID default)"
echo "[plan] vault:          untouched"

if [ "$DRY_RUN" -eq 1 ]; then
  echo
  echo "Dry run only — nothing downloaded, nothing written."
  echo "Checksums would be verified with: sha256sum -c SHA256SUMS (subset)"
  exit 0
fi

# --- download / collect into a temp dir ------------------------------------
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/samrev-update.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

for asset in "${ASSETS[@]}"; do
  if [ -n "$FROM_DIR" ]; then
    [ -f "$FROM_DIR/$asset" ] || die "missing in $FROM_DIR: $asset"
    cp "$FROM_DIR/$asset" "$WORK_DIR/$asset"
    echo "[get] $asset (local copy)"
  else
    echo "[get] $BASE_URL/$asset"
    curl -fL --proto '=https' --tlsv1.2 --retry 2 \
      -o "$WORK_DIR/$asset" "$BASE_URL/$asset" \
      || die "download failed: $asset"
  fi
done

# --- verify checksums (every asset must be listed AND match) ---------------
echo "[verify] checking SHA256SUMS ..."
for asset in "${ASSETS[@]}"; do
  [ "$asset" = "SHA256SUMS" ] && continue
  awk -v a="$asset" '$2 == a || $2 == "*" a { found=1 } END { exit !found }' \
    "$WORK_DIR/SHA256SUMS" \
    || die "$asset is not listed in SHA256SUMS — refusing to install it."
done
# --ignore-missing: SHA256SUMS also lists files we did not download
# (the other app format, INSTALL.md). Listed-but-absent is fine;
# downloaded-but-unlisted was already rejected above.
(cd "$WORK_DIR" && sha256sum -c --ignore-missing SHA256SUMS) \
  || die "checksum verification FAILED — nothing was installed."
echo "[verify] all checksums OK."

# --- verify the extension really carries the stable key --------------------
mkdir -p "$WORK_DIR/extension"
unzip -q -o "$WORK_DIR/$EXT_ASSET" -d "$WORK_DIR/extension" \
  || die "could not unzip $EXT_ASSET"
[ -f "$WORK_DIR/extension/manifest.json" ] \
  || die "extension zip has no manifest.json at its root — refusing."
grep -Fq "$STABLE_PUBLIC_KEY" "$WORK_DIR/extension/manifest.json" \
  || die "extension manifest does not carry the stable public key (ID would not be $STABLE_EXTENSION_ID) — refusing."
echo "[verify] extension carries the stable key (ID $STABLE_EXTENSION_ID)."

# --- confirm ----------------------------------------------------------------
if [ "$ASSUME_YES" -ne 1 ]; then
  printf 'Install SamRev %s now? [y/N] ' "$VERSION"
  read -r answer
  case "$answer" in
    y|Y|yes|YES) ;;
    *) echo "Cancelled — nothing was installed."; exit 0 ;;
  esac
fi

# --- install the desktop app -------------------------------------------------
if [ "$USE_APPIMAGE" -eq 1 ]; then
  mkdir -p "$APPIMAGE_DIR"
  target="$APPIMAGE_DIR/SamRev-Password-Management.AppImage"
  cp "$WORK_DIR/$APP_ASSET" "$target.new"
  chmod 755 "$target.new"
  mv "$target.new" "$target"
  echo "[app] AppImage updated: $target"
  echo "[app] rollback: re-run with --version <previous> --appimage"
else
  echo "[app] running: sudo apt install $WORK_DIR/$APP_ASSET"
  sudo apt install -y "$WORK_DIR/$APP_ASSET" \
    || die "apt install failed — extension/native host were NOT updated, so app and extension stay in sync. Fix the error above and re-run."
  echo "[app] .deb installed."
fi

# --- update the extension folder in place ------------------------------------
# Same path as before, so the browser keeps the unpacked extension; the
# stable key means the ID is identical even if the folder ever moves.
# Contents are replaced wholesale so files removed in a new version do not
# linger. The previous contents are kept as a timestamped sibling backup.
if [ -f "$EXTENSION_DIR/manifest.json" ]; then
  backup_dir="${EXTENSION_DIR}.bak-$(date +%Y%m%d%H%M%S)"
  cp -a "$EXTENSION_DIR" "$backup_dir"
  echo "[extension] previous version backed up -> $backup_dir"
  find "$EXTENSION_DIR" -mindepth 1 -delete
else
  mkdir -p "$EXTENSION_DIR"
  echo "[extension] new folder: $EXTENSION_DIR"
  echo "[extension] one-time step: brave://extensions -> Developer mode ->"
  echo "            Load unpacked -> select $EXTENSION_DIR"
fi
cp -a "$WORK_DIR/extension/." "$EXTENSION_DIR/"
echo "[extension] updated in place: $EXTENSION_DIR"

# --- re-run the native-host installer -----------------------------------------
chmod 755 "$WORK_DIR/samrev-native-host" "$WORK_DIR/install-extension.sh"
"$WORK_DIR/install-extension.sh" --host-binary "$WORK_DIR/samrev-native-host"

echo
echo "Done. SamRev $VERSION is installed."
echo "IMPORTANT: restart the browser completely (all windows) so it picks up"
echo "the updated extension and native host, then start the desktop app and"
echo "unlock your vault. Your vault file was not touched."
