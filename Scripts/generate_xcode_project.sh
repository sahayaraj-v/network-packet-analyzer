#!/usr/bin/env bash
set -euo pipefail

if ! command -v xcodegen >/dev/null 2>&1; then
  echo "XcodeGen not found. Install via Homebrew:"
  echo "  brew install xcodegen"
  exit 1
fi

echo "Generating PacketCraft.xcodeproj (macOS 14+)..."
xcodegen generate
echo "Done! Open PacketCraft.xcodeproj in Xcode and select the 'PacketCraft' scheme."
