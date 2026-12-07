# Index

| File | Purpose |
|------|---------|
| `README.md` | Overview, findings table, quick verification, limitations |
| `report.md` | Full technical report (both findings, code refs, CVSS, remediation) |
| `CVE-SUBMISSION.md` | CVE request text ready for a CNA |
| `SECURITY.md` | Package disclosure policy |
| `PRIORITY.md` | Fix order for the maintainer |
| `LICENSE` | MIT for this package |
| `SHA256SUMS` | Hashes of every packaged file |
| `advisory/upstream-notice.md` | Notice text for the maintainer |
| `disclosure/contact-log.md` | Who was contacted, when, through which channel |
| `disclosure/timeline.md` | Chronological disclosure record |
| `cve-submission/mc-2026-02-secondary.md` | HTTP finding kept separate from the CVE request |
| `poc/lan_client_probe.sh` | Probe for an independent physical LAN client |
| `cve-submission/attack-path-simple.md` | Attack narrative for a CNA |
| `cve-submission/attacker-cost.md` | What the attacker needs and spends |
| `cve-submission/range-verification.txt` | Version/asset verification |
| `cve-submission/MANIFEST.txt` | Bundle manifest |
| `evidence/01-committed-key.txt` | Key location, hashes, history, CI usage |
| `evidence/02-signature-forgery.txt` | Forged signature, keyid match, Ed25519 PASS |
| `evidence/03-release-artifacts.txt` | Release assets, live manifest, deb hash |
| `evidence/04-http-surface-source.txt` | Bind, auth gates, defaults (code excerpts) |
| `evidence/05-fresh-install-defaults.txt` | Migration defaults, admin seed, UI defaults |
| `evidence/06-runtime-attempt.txt` | Headless run, migration abort, no listener |
| `evidence/07-novelty.txt` | Advisories/CVE search results |
| `evidence/08-poc-run.txt` | End-to-end run of the shipped verification script |
| `evidence/09-updater-bundle.txt` | Harmless signed bundle accepted by the configured public key |
| `evidence/10-novelty-expanded.txt` | Expanded novelty research |
| `evidence/11-affected-versions.txt` | Affected version range |
| `evidence/12-runtime-http-proof.txt` | Unauthenticated HTTP/MCP requests served at runtime |
| `evidence/13-remote-client.txt` | Remote-client proof from a separate network namespace |
| `evidence/14-novelty-02.txt` | Documented expectations and novelty for MC-2026-02 |
| `evidence/15-kali-lan-client.txt` | Unauthenticated tool call from a bridged Kali VM on the LAN |
| `evidence/key-artifacts-SHA256SUMS.txt` | Hashes of captured upstream key/artifacts |
| `poc/updater_bundle_test.sh` | Builds and verifies a harmless signed update bundle |
| `upstream-snapshot/` | Pinned copies of the cited upstream files, `COMMIT.txt` and its own `SHA256SUMS` |
| `poc/verify_committed_key.sh` | Signs a payload with the repo key and verifies it |
| `poc/http_exposure_probe.sh` | Unauthenticated requests against an exposed instance |
| `poc/stdio_server.py` | Minimal MCP stdio server used for the exposure test |
| `poc/payload.bin`, `poc/payload.bin.sig` | Test payload and signature |
| `submission/vulncheck/details.md` | VulnCheck submission text |
| `submission/vulncheck/timeline.md` | Case timeline (case not yet assigned) |
| `scripts/check-archive.sh` | Verifies SHA256SUMS and required files |
| `scripts/make-dist.sh` | Builds a distributable zip |
