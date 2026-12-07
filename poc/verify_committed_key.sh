#!/usr/bin/env bash
# Prove that the updater key committed in skrstop/MCPHub-Desktop is the
# production signing key: sign a payload with it, then verify the signature
# against the public key embedded in tauri.conf.json and against the live
# latest.json keyids.
#
# Usage: verify_committed_key.sh [path-to-upstream-clone]
set -euo pipefail

REPO="${1:-$HOME/Repos/MCPHub-Desktop}"
KEY="$REPO/src-tauri/updater/mcphub.key"
PUB="$REPO/src-tauri/updater/mcphub.key.pub"
CONF="$REPO/src-tauri/tauri.conf.json"

for f in "$KEY" "$PUB" "$CONF"; do
  [ -f "$f" ] || { echo "missing $f (clone skrstop/MCPHub-Desktop first)" >&2; exit 1; }
done

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
printf 'MCPHub Desktop updater-key proof payload\n' > "$TMP/payload.bin"

echo "key sha256: $(sha256sum "$KEY" | cut -d' ' -f1)"
echo "signing with the committed key (empty passphrase, as documented)..."
( cd "$TMP" && TAURI_SIGNING_PRIVATE_KEY="$(cat "$KEY")" \
    TAURI_SIGNING_PRIVATE_KEY_PASSWORD="" \
    npx --yes @tauri-apps/cli@2 signer sign payload.bin >/dev/null )

python3 - "$REPO" "$TMP" <<'PY'
import base64, hashlib, json, sys, urllib.request

repo, tmp = sys.argv[1], sys.argv[2]

def minisign_blob(path):
    txt = base64.b64decode(open(path).read().strip()).decode()
    body = [l for l in txt.splitlines() if l.strip() and not l.startswith("untrusted")][0]
    return base64.b64decode(body)

sig = minisign_blob(f"{tmp}/payload.bin.sig")
pub = minisign_blob(f"{repo}/src-tauri/updater/mcphub.key.pub")
print("signature keyid :", sig[2:10].hex())
print("pubkey keyid    :", pub[2:10].hex())
print("match           :", sig[2:10] == pub[2:10])

lat = json.load(urllib.request.urlopen(
    "https://github.com/skrstop/MCPHub-Desktop/releases/latest/download/latest.json"))
live = {base64.b64decode(base64.b64decode(v["signature"].strip()).decode()
                         .splitlines()[1])[2:10].hex()
        for v in lat["platforms"].values()}
print("live keyids     :", ", ".join(sorted(live)))
print("live uses key   :", live == {sig[2:10].hex()})

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
pk = Ed25519PublicKey.from_public_bytes(pub[10:42])
pk.verify(sig[10:74],
          hashlib.blake2b(open(f"{tmp}/payload.bin", "rb").read(), digest_size=64).digest())
print("Ed25519 verify  : PASS")
PY
