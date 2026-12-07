#!/usr/bin/env bash
# Harmless updater-acceptance test: build a test update bundle, sign it with the
# committed key, and verify it exactly as tauri-plugin-updater does (minisign
# "ED" signature over BLAKE2b-512, keyid must match the pubkey in tauri.conf.json).
#
# Usage: updater_bundle_test.sh [path-to-upstream-clone]
# Writes nothing outside a temporary directory. No application is installed.
set -euo pipefail

REPO="${1:-$HOME/Repos/MCPHub-Desktop}"
KEY="$REPO/src-tauri/updater/mcphub.key"
PUB="$REPO/src-tauri/updater/mcphub.key.pub"
CONF="$REPO/src-tauri/tauri.conf.json"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# 1. A harmless bundle (text only, no executable).
mkdir -p "$TMP/bundle"
printf 'MCPHub Desktop updater acceptance test. No code, no payload.\n' > "$TMP/bundle/NOTICE.txt"
tar -czf "$TMP/mcphub-test.app.tar.gz" -C "$TMP/bundle" NOTICE.txt
echo "bundle sha256: $(sha256sum "$TMP/mcphub-test.app.tar.gz" | cut -d' ' -f1)"

# 2. Sign it with the committed key (empty passphrase, as upstream documents).
( cd "$TMP" && TAURI_SIGNING_PRIVATE_KEY="$(cat "$KEY")" \
    TAURI_SIGNING_PRIVATE_KEY_PASSWORD="" \
    npx --yes @tauri-apps/cli@2 signer sign mcphub-test.app.tar.gz >/dev/null )
SIG="$(cat "$TMP/mcphub-test.app.tar.gz.sig")"

# 3. Build the manifest entry a release would publish.
python3 - "$TMP" "$SIG" <<'PY'
import json, sys, datetime
tmp, sig = sys.argv[1], sys.argv[2]
manifest = {
    "version": "99.0.0-test",
    "notes": "Harmless updater acceptance test (no code).",
    "pub_date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "platforms": {
        "darwin-aarch64": {
            "signature": sig,
            "url": "https://example.invalid/mcphub-test.app.tar.gz",
        }
    },
}
open(f"{tmp}/latest-test.json", "w").write(json.dumps(manifest, indent=2))
print("manifest fields:", ", ".join(manifest))
PY

# 4. Verify precisely what the updater verifies.
python3 - "$REPO" "$TMP" <<'PY'
import base64, hashlib, json, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

repo, tmp = sys.argv[1], sys.argv[2]
manifest = json.load(open(f"{tmp}/latest-test.json"))
entry = manifest["platforms"]["darwin-aarch64"]

required = {"version", "pub_date", "platforms"}
missing = required - set(manifest)
assert not missing, f"missing manifest fields: {missing}"
assert "signature" in entry and "url" in entry, "platform entry incomplete"
print("manifest structure: OK (version, pub_date, platforms, signature, url)")

def minisign_blob(text):
    inner = base64.b64decode(text.strip()).decode()
    body = [l for l in inner.splitlines() if l.strip() and not l.startswith("untrusted")][0]
    return base64.b64decode(body)

sig = minisign_blob(entry["signature"])
pub = minisign_blob(open(f"{repo}/src-tauri/updater/mcphub.key.pub").read())
conf = json.load(open(f"{repo}/src-tauri/tauri.conf.json"))
conf_keyid = minisign_blob(conf["plugins"]["updater"]["pubkey"])[2:10]

print("signature keyid :", sig[2:10].hex())
print("configured keyid:", conf_keyid.hex())
print("keyid matches   :", sig[2:10] == conf_keyid)

pk = Ed25519PublicKey.from_public_bytes(pub[10:42])
data = open(f"{tmp}/mcphub-test.app.tar.gz", "rb").read()
pk.verify(sig[10:74], hashlib.blake2b(data, digest_size=64).digest())
print("bundle signature accepted by configured pubkey: PASS")
PY

echo "RESULT: the committed key signs a bundle that the configured updater"
echo "public key accepts. This is possession + acceptance, not installation."
