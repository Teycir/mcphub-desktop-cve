#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
name="mcphub-desktop-cve-$(date -u +%Y%m%d)"
zip -qr "$name.zip" . -x '.git/*' -x "$name.zip"
sha256sum "$name.zip"
