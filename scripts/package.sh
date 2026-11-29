#!/usr/bin/env bash
#
# Build a distributable Clavis.app and place it in ./dist.
#
# The app is built with the Release configuration, re-signed ad-hoc with
# Hardened Runtime and the Clavis entitlements (see scripts/self-sign.sh), then
# zipped for distribution.
#
# Usage:
#   scripts/package.sh                 # build, sign, and zip into ./dist
#   scripts/package.sh --no-zip        # only dist/Clavis.app
#   scripts/package.sh --output /path  # use a different output directory
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
ZIP=1

usage() {
    cat <<EOF
Usage: $(basename "$0") [options]

  --no-zip            Do not create the zip archive.
  --output DIR        Output directory (default: ./dist).
  -h, --help          Show this help.

The built app is signed by scripts/self-sign.sh, so Clavis must not be running.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-zip)  ZIP=0; shift ;;
        --output)  DIST="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *)         echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

if [[ -n "${SKIP_RUNNING_CHECK:-}" ]]; then
    :
elif pgrep -x Clavis >/dev/null 2>&1; then
    echo "Clavis is running. Quit it before packaging." >&2
    exit 1
fi

DERIVED="$ROOT/build/package"
BUILT_APP="$DERIVED/Build/Products/Release/Clavis.app"
DIST_APP="$DIST/Clavis.app"

echo "==> Building Clavis (Release)"
rm -rf "$DERIVED"
xcodebuild \
    -project "$ROOT/Clavis.xcodeproj" \
    -scheme Clavis \
    -configuration Release \
    -destination "platform=macOS" \
    -derivedDataPath "$DERIVED" \
    build

if [[ ! -d "$BUILT_APP" ]]; then
    echo "Build finished but the app bundle is missing: $BUILT_APP" >&2
    exit 1
fi

VERSION="$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "$BUILT_APP/Contents/Info.plist")"
BUILD="$(/usr/libexec/PlistBuddy -c "Print :CFBundleVersion" "$BUILT_APP/Contents/Info.plist")"

mkdir -p "$DIST"
echo "==> Copying $(basename "$BUILT_APP") ($VERSION ($BUILD)) to $DIST"
rm -rf "$DIST_APP"
ditto "$BUILT_APP" "$DIST_APP"

# Re-sign with Hardened Runtime (Xcode's ad-hoc signature does not enable it).
"$ROOT/scripts/self-sign.sh" "$DIST_APP"

echo "==> Checking the packaged bundle"
PACKAGED_VERSION="$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "$DIST_APP/Contents/Info.plist")"
PACKAGED_BUILD="$(/usr/libexec/PlistBuddy -c "Print :CFBundleVersion" "$DIST_APP/Contents/Info.plist")"
if [[ "$PACKAGED_VERSION" != "$VERSION" || "$PACKAGED_BUILD" != "$BUILD" ]]; then
    echo "Version mismatch after packaging: $PACKAGED_VERSION ($PACKAGED_BUILD)" >&2
    exit 1
fi
plutil -lint "$DIST_APP/Contents/Info.plist" >/dev/null
codesign --verify --deep --strict "$DIST_APP"

ARCHIVE=""
if [[ "$ZIP" == "1" ]]; then
    ARCHIVE="$DIST/Clavis-$VERSION.zip"
    echo "==> Creating $(basename "$ARCHIVE")"
    rm -f "$ARCHIVE"
    ditto -c -k --sequesterRsrc --keepParent "$DIST_APP" "$ARCHIVE"
fi

echo
echo "==> Package"
echo "    App:     $DIST_APP"
echo "    Version: $VERSION ($BUILD)"
[[ -n "$ARCHIVE" ]] && echo "    Zip:     $ARCHIVE"
echo "    SHA-256: $(shasum -a 256 "$DIST_APP/Contents/MacOS/Clavis" | awk '{print $1}') (executable)"
[[ -n "$ARCHIVE" ]] && echo "             $(shasum -a 256 "$ARCHIVE" | awk '{print $1}') (zip)"
echo
echo "Open:   open \"$DIST_APP\""
echo "Note:   ad-hoc identity changes on every rebuild, so macOS may ask for"
echo "        your login keychain password the first time the new build signs."
