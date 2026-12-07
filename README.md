# MCPHub Desktop — security findings package

Two security findings and one informational issue in
[skrstop/MCPHub-Desktop](https://github.com/skrstop/MCPHub-Desktop), a Tauri 2 + Rust + React desktop
application. Reviewed at commit `c0466b42179c0dd5de69dd374f5d1a6dcb938823` (2026-12-02, app version
26.12.1) and tested against the latest public release, **v26.11.25** (2026-11-30).

This repository is the evidence package behind a CVE request. It is public; the vendor has not been
contacted yet; no CVE has been assigned.

## On this page

- [Status at a glance](#status-at-a-glance)
- [Findings](#findings)
- [Attack path](#attack-path)
- [Impact](#impact)
- [What is proven, and what is not claimed](#what-is-proven-and-what-is-not-claimed)
- [Prerequisites](#prerequisites)
- [Quick verification](#quick-verification)
- [Affected versions](#affected-versions)
- [How to read this package](#how-to-read-this-package)
- [Index — every packaged file](#index)
- [Timeline (UTC)](#timeline-utc)
- [Status](#status)
- [License](#license)

## Status at a glance

| Item | State |
|---|---|
| MC-2026-01 — updater private key | Cryptographically proven; this is the finding submitted for a CVE (7.5, provisional) |
| MC-2026-02 — unauthenticated HTTP/MCP gateway | Runtime-proven from a separate network namespace and a bridged LAN guest; kept as a separate secondary candidate, no CVE requested here |
| MC-2026-03 — default `admin`/`admin` | Informational; local UI only, not a remote vector |
| Vendor contact | Not yet sent; VulnCheck is the intended CNA and handles vendor outreach |
| CVE / case ID | Not assigned |
| Package integrity | `scripts/check-archive.sh` verifies `SHA256SUMS`, the pinned snapshot and the key evidence |

## Findings

| ID | Finding | CWE | CVSS 3.1 | Evidence level |
|----|---------|-----|----------|----------------|
| **MC-2026-01** | Tauri updater **private signing key is committed to the public repository**, with an empty passphrase, and CI signs releases with it | CWE-321 | **7.5** (provisional) `AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H` | **Proven (cryptographic):** a signature made with the committed key verifies against the shipped public key and matches the live update manifests |
| **MC-2026-02** | With HTTP exposure enabled, the MCP/REST surface binds `0.0.0.0:23333` while **bearer auth and OAuth default to off** (and `skipAuth` opens the management gate), so any reachable host can list and invoke every configured MCP tool | CWE-306 / CWE-1188 | **8.8** (provisional) `AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (9.8 if routed) | **Runtime-proven** on v26.11.25 from a separate Docker network namespace and from a bridged Kali guest at `192.168.1.101`: unauthenticated `/servers`, tool listing, tool invocation and `/mcp` initialize |
| MC-2026-03 | Default `admin`/`admin` account seeded and pre-filled in the login form | CWE-1392 | informational (local) | Source-confirmed |

**Why MC-2026-01 is the primary report.** The key is not merely present: the repository's own
documentation says it is committed on purpose, the CI workflow reads it from the checkout and signs
release artifacts with an **empty password**, and the public key in `tauri.conf.json` has keyid
`9cadccb9c9881edc` — the same keyid as signatures made with the committed key and as the signatures in
the **live** `latest.json` for v26.11.25. Anyone who can read the repository can produce an update bundle
the installed application accepts as authentic. Delivery to the updater is the remaining step, which is
why the score is 7.5 rather than 9+.

## Attack path

**MC-2026-01 — forged update (cryptographic path proven; delivery is the remaining step)**

1. Read the public repository and take `src-tauri/updater/mcphub.key`; the passphrase is empty, so no
   secret is needed.
2. Build an update bundle for a signed platform (macOS `.app.tar.gz` or Windows NSIS `.exe`) and sign it
   with that key.
3. Publish a `latest.json` that points at the bundle and carries the matching signature. Delivery is the
   hard step: control of the GitHub release or account, a mirror or update proxy, DNS/CDN control, or a
   fork the user is persuaded to use.
4. The application fetches the manifest, verifies the bundle against its embedded public key, sees the
   production keyid `9cadccb9c9881edc`, offers the update, and installs it when the user confirms in the
   About dialog. The payload runs with the user's privileges.

**MC-2026-02 — unauthenticated gateway (runtime-proven over the LAN)**

1. The operator enables `exposeHttp` (Settings → HTTP service). Bearer auth and OAuth stay off by default,
   and `skipAuth` is true by default.
2. An attacker who can reach port 23333 — same LAN, or routed exposure — calls `GET /servers` to list
   configured MCP servers.
3. `GET /rest/{server}/tools` lists tool names and schemas; no token or session is involved.
4. `POST /rest/{server}/call` (or the `/mcp` JSON-RPC endpoint) invokes a tool. Effect follows the configured
   server: a filesystem server gives file read/write, a shell server gives command execution as the desktop
   user. The Kali run used this path to write `/tmp/mcphub-kali-proof.txt` on the host.

## Impact

| Finding | What an attacker gains | Conditions | Not claimed |
|---|---|---|---|
| **MC-2026-01** | Code execution as the user on the next accepted update, with the persistence and data access that implies. The signature check cannot distinguish the attacker's bundle from the vendor's, and the key cannot be revoked without shipping a new public key to every installed client. | Read access to the repository; delivery to the updater endpoint; user confirms the install (`UI:R`) | Not demonstrated on a victim machine; delivery is an attack path, not a reproduced compromise |
| **MC-2026-02** | Unauthenticated enumeration and invocation of every configured MCP tool: arbitrary file read/write with a filesystem server, command execution with a shell server, and the same over `/mcp`. Server-side audit records the calls with `key_id: null`. | `exposeHttp` enabled (off on fresh installs); bearer/OAuth off (defaults); port reachable through firewall/router/NAT | No automatic exposure on a fresh install; independent physical hardware not tested (bridged VM used) |

Both findings are independent: MC-2026-01 is a public signing key in the repository, MC-2026-02 is a
missing authentication gate on an exposed optional service. Fixing one does not fix the other.

## What is proven, and what is not claimed

| Claim | Status |
|---|---|
| The committed file is the production updater key, with an empty passphrase | Proven: keyid match against `tauri.conf.json` and live manifests; Ed25519 verification PASS |
| Anyone with repository access can produce a signature the updater accepts | Proven cryptographically; bundle acceptance test PASS |
| An attacker can deliver that bundle to a victim and execute code | **Not claimed.** Delivery to the updater is discussed as an attack path, not demonstrated on a victim machine |
| The exposed HTTP gateway serves requests without credentials | Proven on the official v26.11.25 build, including from a bridged LAN guest |
| A fresh install automatically exposes the gateway | **Not claimed.** `exposeHttp` defaults to false; the operator must enable it |
| The gateway is reachable in an arbitrary deployment | Depends on host firewall/router/NAT policy; the test host needed a scoped rule because UFW blocked the port |

## Prerequisites

**MC-2026-01:** read access to the public repository. No authentication or special configuration is
needed; the key is tracked in git history.

**MC-2026-02:** all three must hold.

1. The operator enables the documented HTTP feature (`exposeHttp`), so the listener starts on
   `0.0.0.0:23333`. Fresh installs migrate `exposeHttp=false`.
2. Bearer auth and OAuth stay off (the defaults), or `skipAuth` admits the management gate.
3. The port is reachable through host firewall, router or NAT policy. UFW blocked it on the test host
   until a rule scoped to the client address was added.

## Quick verification

```bash
git clone --depth 1 https://github.com/skrstop/MCPHub-Desktop
cd MCPHub-Desktop
sha256sum src-tauri/updater/mcphub.key   # 010036f9764da9c9d52fa8ca52a91e690565c07e0bf6bf719b15115c27d0c63f
cat src-tauri/updater/README.md          # private key committed on purpose; empty password
grep -n TAURI_SIGNING_PRIVATE_KEY .github/workflows/release.yml
```

- Full forgery reproduction: [`poc/verify_committed_key.sh`](poc/verify_committed_key.sh) — needs no
  secret, because the key is in the repository.
- Bundle-acceptance test: [`poc/updater_bundle_test.sh`](poc/updater_bundle_test.sh) — signs a harmless
  text bundle and verifies it with an independent implementation of the same minisign check. This is
  cryptographic acceptance, not an executed application install.
- HTTP reproduction: [`poc/http_exposure_probe.sh`](poc/http_exposure_probe.sh) against an exposed
  instance; [`poc/lan_client_probe.sh`](poc/lan_client_probe.sh) from a second LAN host.
- Package self-check: `./scripts/check-archive.sh` (manifest, pinned snapshot, key scan, runtime proofs).

## Affected versions

| Ref | Key present | Note |
|-----|-------------|------|
| commits `d6c15efaff` / `60783bd5b6` | 2026-06-17 / 2026-06-18 | First commits touching `mcphub.key` |
| release `v1.0.18002` | 2026-06-24 | **First confirmed affected release** (blob `d32c9f29…`) |
| release `v26.11.25` | 2026-11-30 | Latest release at review time; same key blob |
| source HEAD `c0466b4` | 2026-12-02 | Same key blob |
| fixed version | — | **None known as of 2026-12-07** |

Presence was verified at the first release carrying the key, at the latest release and at HEAD; not every
intermediate release was individually re-verified. Details:
[`evidence/11-affected-versions.txt`](evidence/11-affected-versions.txt).

## How to read this package

- **CNA / CVE reviewer:** start with [`CVE-SUBMISSION.md`](CVE-SUBMISSION.md), then
  [`report.md`](report.md) §2 and the cryptographic evidence in
  [`evidence/02-signature-forgery.txt`](evidence/02-signature-forgery.txt) and
  [`evidence/09-updater-bundle.txt`](evidence/09-updater-bundle.txt).
- **Maintainer:** [`advisory/upstream-notice.md`](advisory/upstream-notice.md) and
  [`PRIORITY.md`](PRIORITY.md) for fix order.
- **Skeptic:** the exact HTTP bodies in
  [`evidence/13-remote-client.txt`](evidence/13-remote-client.txt) and
  [`evidence/15-kali-lan-client.txt`](evidence/15-kali-lan-client.txt), and the server-side
  `activity_log` rows quoted in both.
- **HTTP finding:** [`cve-submission/mc-2026-02-secondary.md`](cve-submission/mc-2026-02-secondary.md).

## Index

**Summary and reports**

| File | Contents |
|------|----------|
| [`README.md`](README.md) | This file: status, findings, verification, index, timeline |
| [`report.md`](report.md) | Full technical report: both findings, code references, CVSS, remediation |
| [`INDEX.md`](INDEX.md) | Flat index of the package |
| [`PRIORITY.md`](PRIORITY.md) | Fix order for the maintainer |
| [`SECURITY.md`](SECURITY.md) | Disclosure policy for this package |
| [`CVE-SUBMISSION.md`](CVE-SUBMISSION.md) | CVE request text ready for a CNA |
| [`LICENSE`](LICENSE) | MIT licence for this package |
| [`SHA256SUMS`](SHA256SUMS) | SHA-256 of every packaged file |

**Evidence transcripts** (`evidence/`)

| File | Contents |
|------|----------|
| [`01-committed-key.txt`](evidence/01-committed-key.txt) | Key location, hashes, commit history, CI usage, key-ID byte order |
| [`02-signature-forgery.txt`](evidence/02-signature-forgery.txt) | Forged signature, keyid comparison, Ed25519 PASS |
| [`03-release-artifacts.txt`](evidence/03-release-artifacts.txt) | Release assets, live manifest, Linux `.deb` hash |
| [`04-http-surface-source.txt`](evidence/04-http-surface-source.txt) | Bind address, auth gates, code excerpts |
| [`05-fresh-install-defaults.txt`](evidence/05-fresh-install-defaults.txt) | Migration defaults, admin seed, UI defaults |
| [`06-runtime-attempt.txt`](evidence/06-runtime-attempt.txt) | Headless run, `sqlx` panic, no listener (historical; annotated) |
| [`07-novelty.txt`](evidence/07-novelty.txt) | Advisories/CVE search results |
| [`08-poc-run.txt`](evidence/08-poc-run.txt) | End-to-end run of the shipped verification script |
| [`09-updater-bundle.txt`](evidence/09-updater-bundle.txt) | Harmless signed bundle accepted by the configured public key |
| [`10-novelty-expanded.txt`](evidence/10-novelty-expanded.txt) | Expanded novelty research and the CVE-2023-46115 distinction |
| [`11-affected-versions.txt`](evidence/11-affected-versions.txt) | First/latest affected release and fixed-version status |
| [`12-runtime-http-proof.txt`](evidence/12-runtime-http-proof.txt) | Unauthenticated HTTP/MCP requests served by the real v26.11.25 build |
| [`13-remote-client.txt`](evidence/13-remote-client.txt) | Same, from a separate Docker network namespace, with exact request bodies |
| [`14-novelty-02.txt`](evidence/14-novelty-02.txt) | Documented expectations and novelty for MC-2026-02 |
| [`15-kali-lan-client.txt`](evidence/15-kali-lan-client.txt) | Unauthenticated tool call from a bridged Kali VM on the LAN |
| [`key-artifacts-SHA256SUMS.txt`](evidence/key-artifacts-SHA256SUMS.txt) | Hashes of the upstream key, public key and config |

**Reproduction** (`poc/`)

| File | Contents |
|------|----------|
| [`verify_committed_key.sh`](poc/verify_committed_key.sh) | Signs a payload with the repo key and verifies it against the shipped public key and live manifests |
| [`updater_bundle_test.sh`](poc/updater_bundle_test.sh) | Builds a harmless signed update bundle and checks it against the configured public key |
| [`http_exposure_probe.sh`](poc/http_exposure_probe.sh) | Unauthenticated requests against an exposed instance |
| [`lan_client_probe.sh`](poc/lan_client_probe.sh) | Same probe, intended to run from a separate physical LAN host |
| [`stdio_server.py`](poc/stdio_server.py) | Minimal MCP stdio server used for the exposure test |
| [`payload.bin`](poc/payload.bin), [`payload.bin.sig`](poc/payload.bin.sig) | Test payload and its signature |

**Disclosure and submission**

| File | Contents |
|------|----------|
| [`advisory/upstream-notice.md`](advisory/upstream-notice.md) | Notice text for the maintainer |
| [`disclosure/contact-log.md`](disclosure/contact-log.md) | Who was contacted, when, through which channel |
| [`disclosure/timeline.md`](disclosure/timeline.md) | Chronological disclosure record |
| [`cve-submission/mc-2026-02-secondary.md`](cve-submission/mc-2026-02-secondary.md) | HTTP finding, kept out of the CVE request |
| [`cve-submission/attack-path-simple.md`](cve-submission/attack-path-simple.md) | Attack narrative for a CNA |
| [`cve-submission/attacker-cost.md`](cve-submission/attacker-cost.md) | Attacker cost breakdown |
| [`cve-submission/range-verification.txt`](cve-submission/range-verification.txt) | Version and asset verification |
| [`cve-submission/MANIFEST.txt`](cve-submission/MANIFEST.txt) | Bundle manifest |
| [`submission/vulncheck/details.md`](submission/vulncheck/details.md) | VulnCheck submission text (case pending) |
| [`submission/vulncheck/timeline.md`](submission/vulncheck/timeline.md) | VulnCheck case timeline |

**Tooling** (`scripts/`)

| File | Contents |
|------|----------|
| [`check-archive.sh`](scripts/check-archive.sh) | Verifies required files, `SHA256SUMS`, snapshot, key scan and runtime proofs |
| [`make-dist.sh`](scripts/make-dist.sh) | Builds a distributable zip |

**Pinned upstream source** (`upstream-snapshot/`)

| File | Contents |
|------|----------|
| [`COMMIT.txt`](upstream-snapshot/COMMIT.txt) | Repository, commit and capture date for the snapshot |
| `src-tauri/...`, `frontend/...`, `.github/...` | The exact files cited in the report: 11 upstream files, plus `COMMIT.txt` and a `SHA256SUMS` inside the directory |

## Timeline (UTC)

| Time | Event |
|------|-------|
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

## Status

Research and packaging: 2026-12-07.

- No public upstream advisory (GitHub security advisories: 0; issues mentioning CVE: 0). Absence of a
  private advisory cannot be proven.
- MC-2026-01 is packaged as a standalone CVE request; no CVE is requested for MC-2026-02.
- MC-2026-02 remains a separate, runtime-proven secondary candidate, reproduced from a separate network
  namespace and from a bridged LAN guest.
- VulnCheck case: not yet assigned. Maintainer contact: not yet sent.

## License

Package text and scripts: MIT (see `LICENSE`). Quoted upstream code and documentation remain under the
upstream project's terms.
