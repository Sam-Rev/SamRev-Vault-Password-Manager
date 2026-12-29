#!/usr/bin/env bash
# SamRev Password Management — extension native-host installer (Linux).
#
# One flow: copies the samrev-native-host binary to ~/.local/bin/ and writes
# the native-messaging manifest so Brave Origin / Brave / Chromium can launch
# it. The host only bridges the extension to the local desktop app over a
# Unix socket. Local only: no network, no telemetry. Existing manifests are
# backed up before being replaced.
#
# Usage:
#   ./install.sh
#   ./install.sh --browser brave-origin
#   ./install.sh --host-binary /path/to/samrev-native-host
#   ./install.sh --dry-run
#   ./install.sh --extension-id <id>   # override, only for a non-standard build
#
# No ID to copy: the extension manifest carries a public "key", so its ID is
# fixed (lnmjggjahkpagcloodbhlmojfmgphgka) no matter which folder it is
# loaded from or which machine it is on. That stable ID is the default here.
# --extension-id exists only to override it for a differently-keyed build.
# Safe to re-run: identical binary/manifests are left untouched (no new
# backup); a manifest that would change is backed up first.
# Default browser selection: every supported browser whose config folder
# already exists on this PC. --browser forces one (creating folders).
set -euo pipefail

HOST_BINARY=""
# Stable ID from the public "key" in extension/manifest.json. Do not change
# casually: every installed native-host manifest allow-lists this ID.
EXTENSION_ID="lnmjggjahkpagcloodbhlmojfmgphgka"
BROWSER="auto"
DRY_RUN=0
NO_COPY=0
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --host-binary) HOST_BINARY="${2:-}"; shift 2 ;;
    --extension-id) EXTENSION_ID="${2:-}"; shift 2 ;;
    --browser) BROWSER="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --no-copy) NO_COPY=1; shift ;;
    -h|--help) usage 0 ;;
    *) echo "Unknown argument: $1" >&2; usage 1 ;;
  esac
done

case "$BROWSER" in
  auto|all|brave-origin|brave|chromium|chrome) ;;
  *) echo "--browser must be auto, all, brave-origin, brave, chromium, or chrome" >&2; exit 1 ;;
esac

# Chromium extension IDs are 32 characters from a-p.
if ! printf '%s' "$EXTENSION_ID" | grep -Eq '^[a-p]{32}$'; then
  echo "Extension ID does not look valid (expected 32 characters, a-p): $EXTENSION_ID" >&2
  exit 1
fi

# Find the host binary: explicit flag, next to this script (release layout),
# one level up (extension/ layout), or the current directory.
if [ -z "$HOST_BINARY" ]; then
  for candidate in \
    "$SCRIPT_DIR/samrev-native-host" \
    "$SCRIPT_DIR/../samrev-native-host" \
    "$(pwd)/samrev-native-host"; do
    if [ -x "$candidate" ]; then HOST_BINARY="$candidate"; break; fi
  done
fi

if [ -z "$HOST_BINARY" ] || [ ! -x "$HOST_BINARY" ]; then
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "WARNING (dry-run): host binary not found; pass --host-binary /path/to/samrev-native-host" >&2
    HOST_BINARY="${HOST_BINARY:-/path/to/samrev-native-host}"
  else
    echo "Native host binary not found. Pass --host-binary /path/to/samrev-native-host" >&2
    echo "(In the release folder it sits next to this script.)" >&2
    exit 1
  fi
fi

case "$HOST_BINARY" in
  /*) ;;
  *) HOST_BINARY="$(cd "$(dirname "$HOST_BINARY")" && pwd)/$(basename "$HOST_BINARY")" ;;
esac

# Install the binary to ~/.local/bin so the manifest path stays stable even
# if the release folder is moved or deleted.
INSTALL_PATH="$HOME/.local/bin/samrev-native-host"
if [ "$NO_COPY" -eq 1 ]; then
  INSTALL_PATH="$HOST_BINARY"
  echo "[host] using in place: $INSTALL_PATH"
elif [ "$DRY_RUN" -eq 1 ]; then
  echo "[host] dry-run: would copy $HOST_BINARY -> $INSTALL_PATH (chmod 755)"
else
  mkdir -p "$HOME/.local/bin"
  if [ "$HOST_BINARY" = "$INSTALL_PATH" ] || cmp -s "$HOST_BINARY" "$INSTALL_PATH" 2>/dev/null; then
    echo "[host] already up to date: $INSTALL_PATH"
  else
    cp "$HOST_BINARY" "$INSTALL_PATH"
    echo "[host] installed: $INSTALL_PATH"
  fi
  chmod 755 "$INSTALL_PATH"
fi

json_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

manifest_json() {
  cat <<EOF
{
  "name": "com.samrev.passwordmanagement",
  "description": "SamRev Password Management native host (local desktop vault bridge)",
  "path": "$(json_escape "$INSTALL_PATH")",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://$EXTENSION_ID/"
  ]
}
EOF
}

install_for() {
  local label="$1" dir="$2"
  local target="$dir/com.samrev.passwordmanagement.json"
  echo "[$label] $target"
  local desired
  desired="$(manifest_json)"
  if [ -f "$target" ] && [ "$(cat "$target")" = "$desired" ]; then
    echo "  already up to date, left untouched."
    return
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "  dry-run: would create directory $dir (if missing)"
    if [ -f "$target" ]; then
      echo "  dry-run: would back up existing manifest to $target.bak-<timestamp>"
    fi
    echo "  dry-run: would write:"
    printf '%s\n' "$desired" | sed 's/^/    /'
    return
  fi
  mkdir -p "$dir"
  if [ -f "$target" ]; then
    local backup="$target.bak-$(date +%Y%m%d%H%M%S)"
    cp -a "$target" "$backup"
    echo "  backed up existing manifest -> $backup"
  fi
  printf '%s\n' "$desired" > "$target"
  chmod 644 "$target"
  echo "  written."
}

# label|config-base|manifest-dir
BROWSERS=(
  "Brave Origin|$HOME/.config/BraveSoftware/Brave-Origin|$HOME/.config/BraveSoftware/Brave-Origin/NativeMessagingHosts"
  "Brave|$HOME/.config/BraveSoftware/Brave-Browser|$HOME/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts"
  "Chromium|$HOME/.config/chromium|$HOME/.config/chromium/NativeMessagingHosts"
  "Chrome|$HOME/.config/google-chrome|$HOME/.config/google-chrome/NativeMessagingHosts"
)

slug() { printf '%s' "$1" | tr '[:upper:] ' '[:lower:]-'; }

INSTALLED=0
for entry in "${BROWSERS[@]}"; do
  IFS='|' read -r label base dir <<<"$entry"
  case "$BROWSER" in
    auto)
      [ -d "$base" ] || continue
      ;;
    all) ;;
    *)
      [ "$(slug "$label")" = "$BROWSER" ] || continue
      ;;
  esac
  install_for "$label" "$dir"
  INSTALLED=$((INSTALLED + 1))
done

if [ "$INSTALLED" -eq 0 ]; then
  echo "No supported browser config folder found under ~/.config." >&2
  echo "Open your browser once so it creates its profile, or force one:" >&2
  echo "  $0 --browser brave-origin" >&2
  exit 1
fi

echo
if [ "$DRY_RUN" -eq 1 ]; then
  echo "Dry run only — nothing was written."
else
  echo "Done. Next steps:"
  echo "  1. Restart the browser completely (native hosts are read at startup)."
  echo "  2. Start the SamRev desktop app and unlock your vault."
  echo "  3. Open a login page and click the SamRev toolbar icon to fill."
fi
