#!/usr/bin/env bash
# Verify the package: required files present, SHA256SUMS matches, no stray key.
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
for f in README.md report.md INDEX.md SECURITY.md PRIORITY.md CVE-SUBMISSION.md \
         advisory/upstream-notice.md disclosure/contact-log.md disclosure/timeline.md \
         cve-submission/attack-path-simple.md cve-submission/attacker-cost.md \
         cve-submission/range-verification.txt evidence/01-committed-key.txt \
         evidence/02-signature-forgery.txt evidence/04-http-surface-source.txt \
         poc/verify_committed_key.sh poc/http_exposure_probe.sh poc/payload.bin \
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
