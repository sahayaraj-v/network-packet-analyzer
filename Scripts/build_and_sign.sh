#!/usr/bin/env bash
set -euo pipefail

# Developer ID signing & notarization pipeline for macOS 14+ Direct Distribution.
# Usage:
#   DEVELOPER_ID="Developer ID Application: Your Name (TEAMID)" \
#   NOTARY_PROFILE="PacketCraftNotary" \
#   ./Scripts/build_and_sign.sh

: "${DEVELOPER_ID:?Set DEVELOPER_ID='Developer ID Application: Name (TEAMID)'}"
: "${NOTARY_PROFILE:?Set NOTARY_PROFILE (configured via xcrun notarytool store-credentials)}"

BUILD_DIR="$(pwd)/build"
ARCHIVE_PATH="${BUILD_DIR}/PacketCraft.xcarchive"
APP_PATH="${BUILD_DIR}/PacketCraft.app"
ZIP_PATH="${BUILD_DIR}/PacketCraft.zip"

rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}"

echo "[1/5] Generating Xcode project..."
xcodegen generate

echo "[2/5] Building Release archive..."
xcodebuild archive \
  -project PacketCraft.xcodeproj \
  -scheme PacketCraft \
  -configuration Release \
  -archivePath "${ARCHIVE_PATH}" \
  CODE_SIGN_IDENTITY="${DEVELOPER_ID}" \
  OTHER_CODE_SIGN_FLAGS="--timestamp --options runtime"

cp -R "${ARCHIVE_PATH}/Products/Applications/PacketCraft.app" "${APP_PATH}"

echo "[3/5] Signing embedded SMAppService helper and frameworks..."
codesign --force --options runtime --timestamp --sign "${DEVELOPER_ID}" \
  "${APP_PATH}/Contents/Library/HelperTools/com.packetcraft.helper"
codesign --force --deep --options runtime --timestamp \
  --entitlements Sources/PacketCraftApp/Resources/PacketCraft.entitlements \
  --sign "${DEVELOPER_ID}" "${APP_PATH}"

codesign --verify --deep --strict --verbose=2 "${APP_PATH}"

echo "[4/5] Submitting for Apple Notarization..."
ditto -c -k --keepParent "${APP_PATH}" "${ZIP_PATH}"
xcrun notarytool submit "${ZIP_PATH}" --keychain-profile "${NOTARY_PROFILE}" --wait

echo "[5/5] Stapling notarization ticket..."
xcrun stapler staple "${APP_PATH}"
echo "Notarized build ready at: ${APP_PATH}"
