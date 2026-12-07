# MCPHub Desktop — security findings package

Two security findings (plus an informational default-credential issue) in [skrstop/MCPHub-Desktop](https://github.com/skrstop/MCPHub-Desktop) (Tauri 2 + Rust + React desktop app, ~1.1k stars), reviewed at commit
`c0466b42179c0dd5de69dd374f5d1a6dcb938823` (2026-12-02, app version 26.12.1) and against the latest public release **v26.11.25**.

| ID | Finding | CWE | CVSS 3.1 | Evidence level |
|----|---------|-----|----------|----------------|
| **MC-2026-01** | Tauri updater **private signing key is committed to the public repository**, with an empty passphrase and used by CI to sign releases | CWE-321 | **7.5** (provisional) `AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H` | **Proven (cryptographic)**: forged signature verified against the shipped public key and the live update manifests |
| **MC-2026-02** | When HTTP exposure is enabled, the MCP/REST surface binds `0.0.0.0:23333` while **bearer auth and OAuth default to off** (and `skipAuth` opens the management gate), so any host on the network can list and call every configured MCP tool | CWE-306 / CWE-1188 | **8.8** (provisional) `AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (9.8 if routed) | **Runtime-proven** on v26.11.25 from a separate network namespace and from a bridged Kali guest on the LAN (`192.168.1.101`): unauthenticated `/servers`, tool listing, tool invocation and `/mcp` initialize over the LAN address |
| MC-2026-03 | Default `admin`/`admin` account seeded and pre-filled in the login form | CWE-1392 | informational (local) | Source-confirmed |

## On this page

- [Why MC-2026-01 is the primary report](#why-mc-2026-01-is-the-primary-report)
- [Quick verification (one minute)](#quick-verification-one-minute)
- [Affected versions](#affected-versions)
- [Index — every packaged file](#index)
- [Timeline (UTC)](#timeline-utc)
- [Limitations](#limitations-read-before-citing)
- [Status](#status)
- [License](#license)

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

Full forgery reproduction: [`poc/verify_committed_key.sh`](poc/verify_committed_key.sh) (demands no secret — the key is in the repo). Bundle-acceptance test: [`poc/updater_bundle_test.sh`](poc/updater_bundle_test.sh) signs a harmless text bundle and verifies it with an independent implementation of the same minisign check the updater uses — cryptographic acceptance, not an executed application install.

## Index

**Summary and reports**

| File | Contents |
|------|----------|
| [`README.md`](README.md) | This file: findings, verification, index, timeline, limitations |
| [`report.md`](report.md) | Full technical report: both findings, code references, CVSS, remediation |
| [`INDEX.md`](INDEX.md) | Index of the package |
| [`PRIORITY.md`](PRIORITY.md) | Fix order for the maintainer |
| [`SECURITY.md`](SECURITY.md) | Disclosure policy for this package |
| [`CVE-SUBMISSION.md`](CVE-SUBMISSION.md) | CVE request text ready for a CNA |
| [`LICENSE`](LICENSE) | MIT licence for this package |
| [`SHA256SUMS`](SHA256SUMS) | SHA-256 of every packaged file |

**Evidence transcripts** (`evidence/`)

| File | Contents |
|------|----------|
| [`01-committed-key.txt`](evidence/01-committed-key.txt) | Key location, hashes, commit history, CI usage |
| [`02-signature-forgery.txt`](evidence/02-signature-forgery.txt) | Forged signature, keyid comparison, Ed25519 PASS |
| [`03-release-artifacts.txt`](evidence/03-release-artifacts.txt) | Release assets, live manifest, Linux `.deb` hash |
| [`04-http-surface-source.txt`](evidence/04-http-surface-source.txt) | Bind address, auth gates, code excerpts |
| [`05-fresh-install-defaults.txt`](evidence/05-fresh-install-defaults.txt) | Migration defaults, admin seed, UI defaults |
| [`06-runtime-attempt.txt`](evidence/06-runtime-attempt.txt) | Headless run, `sqlx` panic, no listener |
| [`07-novelty.txt`](evidence/07-novelty.txt) | Advisories/CVE search results |
| [`08-poc-run.txt`](evidence/08-poc-run.txt) | End-to-end run of the shipped verification script |
| [`09-updater-bundle.txt`](evidence/09-updater-bundle.txt) | Harmless signed bundle accepted by the configured public key |
| [`10-novelty-expanded.txt`](evidence/10-novelty-expanded.txt) | Expanded novelty research and the CVE-2023-46115 distinction |
| [`11-affected-versions.txt`](evidence/11-affected-versions.txt) | First/latest affected release and fixed-version status |
| [`12-runtime-http-proof.txt`](evidence/12-runtime-http-proof.txt) | Unauthenticated HTTP/MCP requests served by the real v26.11.25 build |
| [`13-remote-client.txt`](evidence/13-remote-client.txt) | Same, from a separate Docker network namespace with exact request bodies |
| [`14-novelty-02.txt`](evidence/14-novelty-02.txt) | Documented expectations and novelty for MC-2026-02 |
| [`15-kali-lan-client.txt`](evidence/15-kali-lan-client.txt) | Unauthenticated tool call from a bridged Kali VM on the LAN |
| [`key-artifacts-SHA256SUMS.txt`](evidence/key-artifacts-SHA256SUMS.txt) | Hashes of the upstream key, public key and config |

**Reproduction** (`poc/`)

| File | Contents |
|------|----------|
| [`verify_committed_key.sh`](poc/verify_committed_key.sh) | Signs a payload with the repo key and verifies it against the shipped public key and live manifests |
| [`http_exposure_probe.sh`](poc/http_exposure_probe.sh) | Unauthenticated requests against an exposed instance |
| [`stdio_server.py`](poc/stdio_server.py) | Minimal MCP stdio server used for the exposure test |
| [`payload.bin`](poc/payload.bin), [`payload.bin.sig`](poc/payload.bin.sig) | Test payload and its signature |

**Disclosure and submission**

| File | Contents |
|------|----------|
| [`advisory/upstream-notice.md`](advisory/upstream-notice.md) | Notice text for the maintainer |
| [`disclosure/contact-log.md`](disclosure/contact-log.md) | Who was contacted, when, through which channel |
| [`disclosure/timeline.md`](disclosure/timeline.md) | Chronological disclosure record |
| [`cve-submission/mc-2026-02-secondary.md`](cve-submission/mc-2026-02-secondary.md) | HTTP finding, kept out of the CVE request |
| [`poc/lan_client_probe.sh`](poc/lan_client_probe.sh) | Probe to run from an independent physical LAN host |
| [`cve-submission/attack-path-simple.md`](cve-submission/attack-path-simple.md) | Attack narrative for a CNA |
| [`cve-submission/attacker-cost.md`](cve-submission/attacker-cost.md) | Attacker cost breakdown |
| [`cve-submission/range-verification.txt`](cve-submission/range-verification.txt) | Version and asset verification |
| [`cve-submission/MANIFEST.txt`](cve-submission/MANIFEST.txt) | Bundle manifest |
| [`submission/vulncheck/details.md`](submission/vulncheck/details.md) | VulnCheck submission text (case pending) |
| [`submission/vulncheck/timeline.md`](submission/vulncheck/timeline.md) | VulnCheck case timeline |

**Tooling** (`scripts/`)

| File | Contents |
|------|----------|
| [`check-archive.sh`](scripts/check-archive.sh) | Verifies required files, `SHA256SUMS` and key evidence |
| [`make-dist.sh`](scripts/make-dist.sh) | Builds a distributable zip |

**Pinned upstream source** (`upstream-snapshot/`)

| File | Contents |
|------|----------|
| [`COMMIT.txt`](upstream-snapshot/COMMIT.txt) | Repository, commit and capture date for the snapshot |
| `src-tauri/...`, `frontend/...`, `.github/...` | The exact files cited in the report (13 files, `SHA256SUMS` inside) |

## Timeline (UTC)

| Time | Event |
| 2026-06-17 / 2026-06-18 | Initial commits add `src-tauri/updater/mcphub.key` to the public repository |
| 2026-11-30 | Release `v26.11.25` shipped; its updater artifacts and live `latest.json` use keyid `9cadccb9c9881edc` |
| 2026-12-02 | Source reviewed at `c0466b42179c0dd5de69dd374f5d1a6dcb938823` (app 26.12.1) |
| 2026-12-07T18:24Z | Official Linux `.deb` (v26.11.25) downloaded for a runtime test |
| 2026-12-07T18:29Z | Headless run: fresh-DB migration v2→v3 aborts (`sqlx` panic); no listener on 23333 |
| 2026-12-07T18:30Z | Forgery generated and verified: keyid match, live-manifest match, Ed25519 PASS |
| 2026-12-07T18:34Z | Source evidence captured (bind, auth gates, defaults, release manifests) |
| 2026-12-07T18:36Z | Novelty check: 0 upstream advisories, 0 CVE mentions in issues |
| 2026-12-07T18:40Z | `v1.0` published: https://github.com/Teycir/mcphub-desktop-cve |
| 2026-12-07T18:43Z | `v1.1` re-verification: corrected bearer/`skipAuth` path, line anchors, panic transcript |
| 2026-12-07T19:02Z | Runtime proof: official v26.11.25 serves unauthenticated `/servers`, `/rest` tool list, tool call and `/mcp` initialize on `0.0.0.0:23333` |
| 2026-12-07T19:11Z | Remote-client proof: container `172.17.0.2` invokes a tool with no credentials |
| 2026-12-07T19:50Z | Bridged Kali VM `192.168.1.101` invokes a tool with no credentials |
| pending | Maintainer notice, CVE request and VulnCheck submission |

## Affected versions

| Ref | Key present | Note |
|-----|-------------|------|
| commit `d6c15efaff` / `60783bd5b6` | 2026-06-17 / 2026-06-18 | First commits touching `mcphub.key` |
| release `v1.0.18002` | 2026-06-24 | **First confirmed affected release** (blob `d32c9f29…`) |
| release `v26.11.25` | 2026-11-30 | Latest release at review time; same key blob |
| source HEAD `c0466b4` | 2026-12-02 | Same key blob |
| fixed version | — | **None known as of 2026-12-07** |

Presence was verified at the first release carrying the key, the latest release and HEAD; not every
intermediate release was individually re-verified. Details: [`evidence/11-affected-versions.txt`](evidence/11-affected-versions.txt).

## Limitations (read before citing)

- **CVE acceptance for MC-2026-01 is not certain.** Upstream's `src-tauri/updater/README.md` documents the
  public key as intentional and says signatures are for integrity, not security. Report §2.8 quotes that and
  argues the remaining security consequence using Tauri's own updater documentation; a CNA may still treat
  the documented intent as decisive.
- **MC-2026-02 is runtime-proven, but only after the operator enables HTTP exposure.** On a cold first run the official v26.11.25 Linux build aborts during migration v2→v3 (an `sqlx` row-index panic); restarting on the same database resumes migrations to v47. With `exposeHttp=true` and a seeded stdio server, the listener on `0.0.0.0:23333` served every request below without an `Authorization` header (a separate Docker network namespace at `172.17.0.2` and a separate bridged Kali VM at `192.168.1.101` both reached the host LAN address `192.168.1.100`; independent physical hardware remains untested). Reachability also requires the host firewall/router to allow the port — UFW blocked it here until a scoped test rule was added. Details: [`evidence/12-runtime-http-proof.txt`](evidence/12-runtime-http-proof.txt); the first-run abort is recorded in [`evidence/06-runtime-attempt.txt`](evidence/06-runtime-attempt.txt).
- **The exposure still requires the operator to enable HTTP** (`exposeHttp`). Fresh installs migrate `exposeHttp=false`, so the server does not autostart. It applies once the toggle is switched on (the documented way to serve remote MCP clients) and on upgrades where `expose_http` was already 1.
- MC-2026-01's impact requires the attacker to get the forged update accepted (see [`cve-submission/attack-path-simple.md`](cve-submission/attack-path-simple.md)); no claim is made that this was achieved on a victim machine.

## Status

Research and packaging: 2026-12-07. No public advisory exists upstream (GitHub security advisories: 0; issues mentioning CVE: 0); absence of a private advisory cannot be proven. MC-2026-01 is packaged as a standalone CVE request; no CVE is requested for MC-2026-02, which remains a separate, runtime-proven secondary candidate. A separate bridged Kali VM on the LAN (`192.168.1.101`) has since reproduced it; the only remaining gap is independent physical hardware. VulnCheck case: not yet assigned. Maintainer contact: not yet sent.

## License

Package text and scripts: MIT (see `LICENSE`). Quoted upstream code and documentation remain under the upstream project's terms.
