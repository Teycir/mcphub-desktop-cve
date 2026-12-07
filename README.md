# MCPHub Desktop — security findings package

Two security findings (plus an informational default-credential issue) in [skrstop/MCPHub-Desktop](https://github.com/skrstop/MCPHub-Desktop) (Tauri 2 + Rust + React desktop app, ~1.1k stars), reviewed at commit
`c0466b42179c0dd5de69dd374f5d1a6dcb938823` (2026-12-02, app version 26.12.1) and against the latest public release **v26.11.25**.

| ID | Finding | CWE | CVSS 3.1 | Evidence level |
|----|---------|-----|----------|----------------|
| **MC-2026-01** | Tauri updater **private signing key is committed to the public repository**, with an empty passphrase and used by CI to sign releases | CWE-321 | **7.5** `AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H` | **Proven (cryptographic)**: forged signature verified against the shipped public key and the live update manifests |
| **MC-2026-02** | When HTTP exposure is enabled, the MCP/REST surface binds `0.0.0.0:23333` while **bearer auth and OAuth default to off** (and `skipAuth` opens the management gate), so any host on the network can list and call every configured MCP tool | CWE-306 / CWE-1188 | **8.8 provisional** `AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | **Source-confirmed only** (runtime blocked, see §Limitations) |
| MC-2026-03 | Default `admin`/`admin` account seeded and pre-filled in the login form | CWE-1392 | informational (local) | Source-confirmed |

## Why MC-2026-01 is the primary report

The updater key is not merely present: the repository's own documentation says it is committed on purpose, the CI workflow reads it from the checkout and signs release artifacts with an **empty password**, and the public key embedded in `tauri.conf.json` has keyid `9cadccb9c9881edc` — exactly the keyid of signatures produced with the committed key and of the signatures in the **live** `latest.json` served for v26.11.25.

That means anyone who can read the public repository can produce an update bundle that the installed application will accept as authentic. The remaining step is delivery (see the attack-path discussion), which is why the score is 7.5 rather than 9+.

## Quick verification (one minute)

```bash
git clone --depth 1 https://github.com/skrstop/MCPHub-Desktop
cd MCPHub-Desktop
sha256sum src-tauri/updater/mcphub.key      # 010036f9764da9c9d52fa8ca52a91e690565c07e0bf6bf719b15115c27d0c63f
cat src-tauri/updater/README.md             # "private key ... committed to the repository", "password: none"
grep -n TAURI_SIGNING_PRIVATE_KEY .github/workflows/release.yml
```

Full forgery reproduction: [`poc/verify_committed_key.sh`](poc/verify_committed_key.sh) (demands no secret — the key is in the repo).

## Contents

| Path | What |
|------|------|
| [`report.md`](report.md) | Full technical report: both findings, code references, impact, CVSS, remediation |
| [`INDEX.md`](INDEX.md) | File index |
| [`SECURITY.md`](SECURITY.md) | Disclosure policy for this package |
| [`PRIORITY.md`](PRIORITY.md) | What to fix first, and why |
| [`CVE-SUBMISSION.md`](CVE-SUBMISSION.md) | Ready-to-send CVE request text |
| [`evidence/`](evidence/) | Captured command transcripts (key, forgery, source review, release manifests, runtime attempt, novelty) |
| [`poc/`](poc/) | Reproduction scripts and the signed test payload |
| [`cve-submission/`](cve-submission/) | CNA-oriented attack path, attacker cost, range verification |
| [`submission/vulncheck/`](submission/vulncheck/) | VulnCheck submission bundle (case not yet assigned) |
| [`disclosure/`](disclosure/) | Contact log and timeline |
| [`advisory/upstream-notice.md`](advisory/upstream-notice.md) | Maintainer notice |
| [`scripts/check-archive.sh`](scripts/check-archive.sh) | Integrity check for this package |

## Limitations (read before citing)

- **MC-2026-02 is not runtime-proven.** The official Linux build (v26.11.25 `.deb`, sha256 `bc3c3912…180fce`) aborts on a fresh database during migration v2→v3 with an `sqlx` row-index panic, before the config row or HTTP listener exists. In two headless runs under `xvfb` no listener on 23333 was ever created, so the exposure path could not be exercised end-to-end here. Details and logs: [`evidence/06-runtime-attempt.txt`](evidence/06-runtime-attempt.txt).
- **MC-2026-02 requires the operator to enable HTTP exposure** (`exposeHttp`). Fresh installs migrate `exposeHttp=false` (schema default 0 → `migrate_v3`), so the server does not autostart on a new install. The exposure applies once the toggle is switched on — a normal step for users who want to serve remote MCP clients — and to installations upgraded from a version where `expose_http` was already 1.
- MC-2026-01's impact requires the attacker to get the forged update accepted (see [`cve-submission/attack-path-simple.md`](cve-submission/attack-path-simple.md)); no claim is made that this was achieved on a victim machine.

## Status

Research and packaging: 2026-12-07. No advisory exists upstream (GitHub security advisories: 0; issues mentioning CVE: 0). VulnCheck case: not yet assigned. Maintainer contact: not yet sent.

## License

Package text and scripts: MIT (see `LICENSE`). Quoted upstream code and documentation remain under the upstream project's terms.
