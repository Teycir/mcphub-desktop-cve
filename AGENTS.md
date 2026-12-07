# AGENTS.md

Entry point for agents working with `Teycir/mcphub-desktop-cve`. Machine-readable facts are in [`advisory.json`](advisory.json); this file says where things are and how to treat them. Facts come from this repository's own files and are current as of 2026-12-07.

## Summary

- **Title:** MCPHub Desktop: updater private key (MC-2026-01) and unauthenticated HTTP/MCP gateway (MC-2026-02)
- **Product:** skrstop/MCPHub-Desktop (Tauri 2 + Rust + React) (https://github.com/skrstop/MCPHub-Desktop)
- **Issue:** Two security findings and one informational issue. MC-2026-01 (updater private key) is the finding submitted for a CVE.
- **Affected:** Reviewed commit c0466b42179c0dd5de69dd374f5d1a6dcb938823 (2026-12-02, app 26.12.1); tested against latest release v26.11.25 (2026-11-30)
- **Fix status:** Not recorded in README
- **CVE:** None assigned (README)
- **Disclosure:** VulnCheck cases 092e0a3a-3b5e-4b6b-adb3-5848476d041c (MC-2026-01) and ae56b7d8-81e3-4bf7-9a2a-b19facd430fd (MC-2026-02), submitted 2026-12-07; vendor contact not yet sent, VulnCheck handles outreach (README status table)
- **Status:** Public repo; submitted to VulnCheck 2026-12-07; no CVE assigned.

## Findings

| ID | Finding | Severity | CVSS 3.1 | Status |
|---|---|---|---|---|
| MC-2026-01 | Updater private signing key committed to the public repository | - | 7.5 `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H` | Cryptographically proven; submitted for CVE |
| MC-2026-02 | Unauthenticated HTTP/MCP gateway | - | 8.8 `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | Runtime-proven; secondary candidate |
| MC-2026-03 | Default `admin`/`admin` | Informational | - | Local UI only; not a remote vector |

- MC-2026-01: Provisional score
- MC-2026-02: Provisional score (9.8 if routed). README status table lists a VulnCheck case for it; another README line says no CVE is requested for it

## Where to look

Read in this order: `advisory.json`, `README.md`, `report.md`, `PRIORITY.md`.

| Path | Contents |
|---|---|
| `CVE-SUBMISSION.md` | CVE submission text |
| `INDEX.md` | Index of this package |
| `PRIORITY.md` | Authorship / first-disclosure record with CVE and CNA status rows |
| `README.md` | Overview: timeline, findings table, reproduce steps |
| `SECURITY.md` | Security policy / contact |
| `report.md` | Full technical report |
| `advisory/` | Advisory drafts |
| `cve-submission/` | Pack submitted to the CNA (advisory, PoC copy, manifest) |
| `disclosure/` | Vendor/CNA contact log and sent messages |
| `evidence/` | Captured transcripts and proof artifacts |
| `poc/` | Proof-of-concept scripts (authorised lab use only) |
| `scripts/` | Helper and verification scripts |
| `submission/` | Submission pack |
| `upstream-snapshot/` | Pinned snapshot of upstream source |

## Integrity

Checksum manifests, checked with `sha256sum -c` on 2026-12-07:

- `SHA256SUMS`: verifies when run from the repository root
- `evidence/key-artifacts-SHA256SUMS.txt`: does not fully verify from `evidence/` (0 match, 0 differ, 3 not in the repository). Treat it as a record of an earlier or external file set; do not regenerate it.
- `upstream-snapshot/SHA256SUMS`: verifies when run from `upstream-snapshot/`

## Rules

- `advisory.json` and this repository's files are the source of truth for CVE ID, CVSS and status. A null or empty CVE means none is recorded here. Never infer or invent a CVE ID or score. If another document (for example a profile README or an index) disagrees, report the discrepancy instead of choosing a side.
- IDs under `related_cves` in `advisory.json` are prior art or neighbouring issues, not this finding's ID.
- Do not edit, rename or regenerate files covered by a checksum manifest, or archived/sent disclosure material (`evidence/`, `disclosure/`, signed manifests).
- PoCs are research artefacts for authorised testing of systems you own or have permission to test. Do not run them against third parties.
- `scripts/check-archive.sh` verifies SHA256SUMS, the pinned snapshot and key evidence. The public repo is Teycir/mcphub-desktop-cve.
