#!/usr/bin/env bash
# Verify the package: required files present, SHA256SUMS matches, no private key material.
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
for f in README.md report.md INDEX.md SECURITY.md PRIORITY.md CVE-SUBMISSION.md \
         advisory/upstream-notice.md disclosure/contact-log.md disclosure/timeline.md \
         cve-submission/attack-path-simple.md cve-submission/attacker-cost.md \
         cve-submission/range-verification.txt evidence/01-committed-key.txt \
         evidence/02-signature-forgery.txt evidence/04-http-surface-source.txt \
         evidence/09-updater-bundle.txt evidence/10-novelty-expanded.txt \
         evidence/11-affected-versions.txt evidence/12-runtime-http-proof.txt evidence/13-remote-client.txt evidence/14-novelty-02.txt evidence/15-kali-lan-client.txt \
         poc/updater_bundle_test.sh \
         upstream-snapshot/COMMIT.txt upstream-snapshot/SHA256SUMS \
         poc/verify_committed_key.sh poc/http_exposure_probe.sh poc/lan_client_probe.sh poc/payload.bin \
         submission/vulncheck/details.md SHA256SUMS; do
  if [ ! -f "$f" ]; then echo "MISSING $f"; fail=1; fi
done

if [ -f SHA256SUMS ]; then
  if sha256sum -c SHA256SUMS >/tmp/check-archive.log 2>&1; then
    echo "SHA256SUMS: OK ($(wc -l < SHA256SUMS) files)"
  else
    echo "SHA256SUMS: FAIL"; grep -v ': OK$' /tmp/check-archive.log || true; fail=1
  fi
fi

if ( cd upstream-snapshot && sha256sum -c SHA256SUMS >/dev/null 2>&1 ); then
  echo "upstream snapshot: OK"
else
  echo "upstream snapshot: FAIL"; fail=1
fi

keyhits=$(grep -rIl --exclude-dir=.git --exclude='check-archive.sh' \
  -e 'BEGIN [A-Z ]*PRIVATE KEY' -e 'dW50cnVzdGVkIGNvbW1lbnQ6IHJzaWduIGVuY3J5cHRlZCBzZWNyZXQga2V5' . || true)
if [ -n "$keyhits" ]; then
  echo "PRIVATE KEY MATERIAL PRESENT:"; echo "$keyhits"; fail=1
else
  echo "private key scan: OK (no key material)"
fi

if grep -q 'WROTE 24 bytes to /tmp/mcphub-kali-proof.txt' evidence/15-kali-lan-client.txt; then
  echo "kali LAN proof: OK"
else
  echo "kali LAN proof: MISSING"; fail=1
fi

if grep -q 'WROTE 42 bytes to /tmp/mcphub-remote-proof.txt' evidence/13-remote-client.txt; then
  echo "remote-client proof: OK"
else
  echo "remote-client proof: MISSING"; fail=1
fi

if grep -q 'WROTE 49 bytes to /tmp/mcphub-unauth-proof.txt' evidence/12-runtime-http-proof.txt; then
  echo "runtime HTTP proof: OK"
else
  echo "runtime HTTP proof: MISSING"; fail=1
fi

if grep -q 'bundle signature accepted by configured pubkey: PASS' evidence/09-updater-bundle.txt; then
  echo "bundle acceptance evidence: OK"
else
  echo "bundle acceptance evidence: MISSING"; fail=1
fi

if grep -q '9cadccb9c9881edc' evidence/02-signature-forgery.txt; then
  echo "keyid in forgery evidence: OK"
else
  echo "keyid in forgery evidence: MISSING"; fail=1
fi

if grep -qi 'PASS' evidence/02-signature-forgery.txt; then
  echo "Ed25519 verification line: OK"
else
  echo "Ed25519 verification line: MISSING"; fail=1
fi

[ "$fail" -eq 0 ] && echo "ARCHIVE OK" || { echo "ARCHIVE FAILED"; exit 1; }
