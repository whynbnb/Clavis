#!/usr/bin/env bash
#
# Build Clavis with ad-hoc signing, then re-sign it with Hardened Runtime.
#
# The repository intentionally contains no developer certificate or Team ID.
# Ad-hoc signing is enough for local use; this script adds the protections that
# Xcode skips for ad-hoc builds (Hardened Runtime) and applies the Clavis
# entitlements explicitly.
#
# Usage:
#   scripts/self-sign.sh                     # build Release, then sign
#   scripts/self-sign.sh --debug             # build Debug, then sign
#   scripts/self-sign.sh /path/to/Clavis.app # sign an existing app
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG="Release"
APP=""

usage() {
    cat <<EOF
Usage: $(basename "$0") [--debug|--release] [APP_PATH]

  --debug             Build the Debug configuration (default: Release).
  --release           Build the Release configuration.
  -h, --help          Show this help.

With no APP_PATH the script builds Clavis into ./build and signs the result.
With APP_PATH it signs that existing .app bundle instead.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --debug)   CONFIG="Debug"; shift ;;
        --release) CONFIG="Release"; shift ;;
        -h|--help) usage; exit 0 ;;
        -*)        echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
        *)         APP="$1"; shift ;;
    esac
done

if pgrep -x Clavis >/dev/null 2>&1; then
    echo "Clavis is running. Quit it before re-signing." >&2
    exit 1
fi

if [[ -z "$APP" ]]; then
    echo "==> Building Clavis ($CONFIG, ad-hoc)..."
    BUILD_ARGS=(
        -project "$ROOT/Clavis.xcodeproj"
        -scheme Clavis
        -configuration "$CONFIG"
        -destination "platform=macOS"
        -derivedDataPath "$ROOT/build"
    )
    if [[ "$CONFIG" == "Debug" ]]; then
        # Xcode's debug dylib is rejected by Hardened Runtime when the main
        # binary is ad-hoc signed (library validation cannot match Team IDs).
        BUILD_ARGS+=(ENABLE_DEBUG_DYLIB=NO)
    fi
    xcodebuild "${BUILD_ARGS[@]}" build
    APP="$ROOT/build/Build/Products/$CONFIG/Clavis.app"
fi

APP="${APP%/}"
if [[ ! -d "$APP" ]]; then
    echo "App bundle not found: $APP" >&2
    exit 1
fi

if [[ -e "$APP/Contents/MacOS/Clavis.debug.dylib" ]]; then
    echo "This bundle contains Xcode's debug dylib, which is incompatible with" >&2
    echo "Hardened Runtime under ad-hoc signing. Rebuild and sign with:" >&2
    echo "  scripts/self-sign.sh --debug" >&2
    echo "or use a Release build." >&2
    exit 1
fi

ENTITLEMENTS="$ROOT/Clavis/Resources/Clavis.entitlements"
if [[ ! -f "$ENTITLEMENTS" ]]; then
    echo "Entitlements not found: $ENTITLEMENTS" >&2
    exit 1
fi

# A real signing identity gives SMAppService a stable launch requirement
# (signing identifier + team). Ad-hoc signatures have no team, so on newer
# macOS versions launchd can reject the background agent with a launch
# constraint violation. Prefer Developer ID, then Apple Development, and fall
# back to ad-hoc only when no identity is available.
IDENTITY="${CODESIGN_IDENTITY:-}"
if [[ -z "$IDENTITY" && "${CLAVIS_ADHOC:-0}" != "1" ]]; then
    IDENTITIES="$(security find-identity -v -p codesigning 2>/dev/null || true)"
    if grep -q '"Developer ID Application:' <<<"$IDENTITIES"; then
        IDENTITY="$(sed -n 's/.*"\(Developer ID Application: [^"]*\)".*/\1/p' <<<"$IDENTITIES" | head -1)"
    elif grep -q '"Apple Development:' <<<"$IDENTITIES"; then
        IDENTITY="$(sed -n 's/.*"\(Apple Development: [^"]*\)".*/\1/p' <<<"$IDENTITIES" | head -1)"
    fi
fi
if [[ -z "$IDENTITY" ]]; then
    IDENTITY="-"
fi

echo "==> Signing with ${IDENTITY} ($( [[ "$IDENTITY" == "-" ]] && echo ad-hoc || echo hardened runtime ))"
codesign \
    --force \
    --deep \
    --sign "$IDENTITY" \
    --options runtime \
    --timestamp=none \
    --entitlements "$ENTITLEMENTS" \
    "$APP"

echo "==> Verifying signature"
codesign --verify --deep --strict --verbose=2 "$APP"

FLAGS="$(codesign -dv "$APP" 2>&1 | grep 'CodeDirectory' || true)"
if [[ "$FLAGS" != *"runtime"* ]]; then
    echo "Hardened Runtime flag is missing from the signature." >&2
    exit 1
fi

if codesign -d --entitlements :- "$APP" 2>/dev/null | grep -q 'get-task-allow'; then
    echo "The signature still contains get-task-allow; refusing to continue." >&2
    exit 1
fi

# A copied/downloaded ad-hoc app is blocked by Gatekeeper while quarantined.
xattr -dr com.apple.quarantine "$APP" 2>/dev/null || true

echo
echo "==> Signature"
codesign -dv --verbose=4 "$APP" 2>&1 \
    | grep -E '^(Identifier|Format|CodeDirectory|Signature|TeamIdentifier|Timestamp|Runtime Version)' || true

echo
echo "==> Entitlements"
codesign -d --entitlements :- "$APP" 2>/dev/null || true

echo
echo "Signed: $APP"
echo "Open:   open \"$APP\""
if [[ "$IDENTITY" == "-" ]]; then
    echo "Note:   ad-hoc identity changes on every rebuild, so macOS may ask for"
    echo "        your login keychain password the first time the new build signs."
else
    echo "Note:   signing with a stable identity keeps login items working"
    echo "        across rebuilds."
fi
