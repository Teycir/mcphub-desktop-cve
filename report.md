# MCPHub Desktop — Technical Report

- Product: MCPHub Desktop (`skrstop/MCPHub-Desktop`), Tauri 2 desktop application (Rust backend, React frontend)
- Reviewed commit: `c0466b42179c0dd5de69dd374f5d1a6dcb938823` (2026-12-02), app version 26.12.1
- Latest public release at review time: **v26.11.25**
- Review date: 2026-12-07
- Findings: MC-2026-01 (CWE-321, proven), MC-2026-02 (CWE-306/1188, runtime-proven), MC-2026-03 (informational)

---

## 1. Executive summary

MCPHub Desktop is a local manager for Model Context Protocol servers. It ships an updater and an optional HTTP gateway. Two security-relevant design decisions stand out:

1. **The Tauri updater signing private key is a tracked file in the public repository**, is documented as intentionally committed, has an **empty passphrase**, and is used by the release workflow to sign every macOS/Windows update. The corresponding public key is the one embedded in the application. A signature made with the committed key was verified against that public key; the keyid (`9cadccb9c9881edc`) also matches the signatures in the **live** update manifest for v26.11.25. Anyone with repository access can therefore mint an update the client treats as authentic.
2. **The optional HTTP/MCP gateway has no authentication in its default configuration.** When `exposeHttp` is enabled, the service binds `0.0.0.0:23333`; bearer authentication and OAuth default to `false`, so `check_bearer_auth` returns "no key required" on `/servers` and `/rest/*`; `skipAuth` (default `true`) additionally admits the management gate. Any host that can reach the port can enumerate and invoke the user's configured MCP tools — which typically include filesystem and shell servers — without a token.

Finding 1 is proven end-to-end at the cryptographic level. Finding 2 is now proven at runtime: with HTTP exposure enabled, the official v26.11.25 build served unauthenticated requests over the LAN address, including a tool invocation that wrote a file (see §5).

---

## 2. Finding MC-2026-01 — committed updater signing key (CWE-321)

### 2.1 What is in the repository

```
src-tauri/updater/
├── mcphub.key         349 bytes, private signing key (committed)
├── mcphub.key.pub     153 bytes, public key (committed)
├── latest.json        update manifest template
└── README.md          6.7 KB
```

SHA-256:

| File | SHA-256 |
|------|---------|
| `src-tauri/updater/mcphub.key` | `010036f9764da9c9d52fa8ca52a91e690565c07e0bf6bf719b15115c27d0c63f` |
| `src-tauri/updater/mcphub.key.pub` | `6642edcb48ea5470347dbb01565861d3e5f54abfda518f41b8bae69a8375da2e` |
| `src-tauri/tauri.conf.json` | `9061730fbfcfed7f48eeaff0830a630e5654832088f8ffea95941b5ed46fea45` |

The repository's own `README.md` states (translated):

> Private key (`mcphub.key`): used to sign update packages, **already committed to the repository (open-source project)**
> Certificate password: **none (empty password, CI uses it directly)**

`AGENTS.md` repeats the design: *"签名密钥直接明文存仓库（开源项目，不用 GitHub Secrets）"* — the signing key is stored in plaintext in the repository, deliberately, instead of using GitHub Secrets.

### 2.2 How releases are signed

`.github/workflows/release.yml` (fetched from the API because the review checkout is sparse):

- line 362: `KEY_FILE="src-tauri/updater/mcphub.key"`
- line 483: `TAURI_SIGNING_PRIVATE_KEY_PASSWORD: ""`

The workflow reads the key out of the checkout, decodes it, and exports it as `TAURI_SIGNING_PRIVATE_KEY`; Tauri CLI then signs each updater artifact. The private key is therefore not a build-time secret at all — it is public input.

### 2.3 Proof that the committed key is the production key

`poc/verify_committed_key.sh` performs the whole chain. Captured run (`evidence/02-signature-forgery.txt`, 2026-12-07T18:3xZ):

```
committed-key signature keyid : 9cadccb9c9881edc
tauri.conf.json pubkey keyid  : 9cadccb9c9881edc
keyids match                  : True
live latest.json keyids       : 9cadccb9c9881edc
live releases use this key    : True
Ed25519 verify over BLAKE2b-512: PASS
```

Method: `npx @tauri-apps/cli@2 signer sign` with `TAURI_SIGNING_PRIVATE_KEY="$(cat src-tauri/updater/mcphub.key)"` and an empty password produced a signature over a test payload; the signature was decoded (minisign layout `ED || keyid[8] || sig[64]`), its keyid compared with the public key embedded in `tauri.conf.json`, and the Ed25519 signature verified over BLAKE2b-512 of the payload with the shipped public key. The live `latest.json` for v26.11.25 uses the same keyid on all four platforms.

The public key comment reads `DC1E88C9B9CCAD9C`, while signature keyids print `9cadccb9c9881edc`: the same
8-byte value in reversed byte order, not a mismatch.

### 2.4 Affected versions

| Ref | Key present | Note |
|-----|-------------|------|
| commit `d6c15efaff` | 2026-06-17 | First commit touching `mcphub.key` |
| commit `60783bd5b6` | 2026-06-18 | Same file, "init" |
| release `v1.0.18002` | 2026-06-24T05:33Z | **First confirmed affected release**; blob `d32c9f290a8996972332a39828b705451a80dc09`, 349 bytes |
| release `v26.11.25` | 2026-11-30T12:07Z | Latest release at review time; same blob |
| source HEAD `c0466b4` | 2026-12-02 | Same blob |
| fixed version | — | None known as of 2026-12-07 |

Presence was verified at the first release that carries the key, at the latest release and at HEAD.
Intermediate releases share the same blob but were not each re-queried; the claim is "first and latest
confirmed", not "every release independently verified". Details: `evidence/11-affected-versions.txt`.

### 2.5 Impact

An attacker can sign an arbitrary update bundle. When the application's updater downloads an update, Tauri verifies the signature with the embedded public key — a forged bundle signed with the committed key passes that check. Consequences depend on delivery:

- **Update-channel compromise / mirror or account takeover:** replace `latest.json` or the release asset (GitHub account compromise, DNS/CDN or mirror control, or a malicious fork users are pointed at) → code execution with the user's privileges on next update.
- **Local privilege boundary:** any local process able to write to the update download path or to the manifest cache can stage the signed bundle.
- The key cannot be revoked by the vendor without shipping a new public key, and every already-installed version trusts it.

### 2.6 CVSS 3.1 (provisional)

`AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H` = **7.5 High**

- AC:H: the attacker must get the signed manifest/bundle delivered to the victim's updater.
- UI:R: the user confirms installing the update in the app.
- No privileges needed: the private key is readable by anyone.

UI:R is supported by the code: `installAppUpdate` has exactly one caller, `AboutDialog.tsx:184` (`handleInstallUpdate`, the dialog's action button) — updates are not installed at startup. If a deployment adds silent installation, `UI:N` → 8.1 would apply.

### 2.7 Bundle acceptance test

Possessing the production key and producing a signature the application accepts are different claims.
`poc/updater_bundle_test.sh` closes that gap without shipping anything harmful:

1. builds a text-only `mcphub-test.app.tar.gz` (no code, no installer);
2. signs it with the committed key and an empty password;
3. builds a `latest.json` entry with `version`, `notes`, `pub_date`, `platforms`, `signature`, `url`;
4. verifies the signature with an independent implementation of the check the updater performs —
   minisign `ED` layout, keyid equal to `tauri.conf.json`, Ed25519 over BLAKE2b-512 of the bundle.
   This is **cryptographic acceptance by the configured public key**, not execution of the installed
   Tauri updater or its full manifest-processing/installation pipeline.

Captured result (`evidence/09-updater-bundle.txt`):

```
manifest structure: OK (version, pub_date, platforms, signature, url)
signature keyid : 9cadccb9c9881edc
configured keyid: 9cadccb9c9881edc
keyid matches   : True
bundle signature accepted by configured pubkey: PASS
```

This demonstrates signature acceptance by the configured key using an independent verifier. It does
**not** run the application's updater code, install anything, or test platform installer execution or
downgrade rules; those remain out of scope.

### 2.8 Why documented intent does not neutralise the finding

Upstream documents the key as public on purpose, and is explicit that this is a trade-off: the updater
README says the private key is public "because this is an open-source project" and that "signatures are
primarily used to verify integrity, not security" (`签名主要用于验证完整性，而不是安全性`). This report does
not claim the behaviour is undocumented.

That documentation is a triage factor, not a mitigation. Tauri's own updater documentation states that the
signature exists "to verify that the update is from a trusted source. This cannot be disabled", and instructs
maintainers never to share the private key. The application enforces that signature before installing
(`AboutDialog.tsx`). So the project's disclaimer accurately describes what it has given up: anyone can
produce a bundle the application treats as authentic, and users cannot tell it apart from a maintainer's.
The signature still gates code execution; it simply no longer authenticates the publisher. That is a broken
security property (CWE-321) rather than a documented mitigation, and whether the documented intent defeats
CVE assignment is a CNA judgement. This report records that risk rather than assuming acceptance.

### 2.9 Remediation

1. **Rotate immediately.** Generate a new updater keypair offline; never commit the private key. Publish the new public key in a release; keep the old key only to verify historical artifacts, and document the rotation.
2. Store the private key in CI secrets (or an HSM/signing service), with a non-empty passphrase.
3. Remove `mcphub.key` from the repository and from the working tree; purge it from history before relying on secrecy (history rewrite + force-push, or treat the key as permanently burned).
4. Add a release check that fails if any file matching `*.key` (other than the public key) is tracked, and enable secret scanning with push protection.
5. Consider requiring signed app versions (`requireSignedVersion`) so an old signed bundle cannot be replayed as a downgrade.

---

## 3. Finding MC-2026-02 — unauthenticated MCP gateway when HTTP exposure is on (CWE-306 / CWE-1188)

### 3.1 Configuration defaults

- `system_config.expose_http INTEGER DEFAULT 0` (`src-tauri/migrations/0001_initial.sql:45`), imported into the JSON config as `exposeHttp: false` by `migrate_v3` (`src-tauri/src/db/migration.rs:1129`). **Fresh installs therefore do not start the server.**
- `routing.skipAuth` defaults to true: `migrations/0005_default_skip_auth.sql` seeds it and `commands/auth.rs:21-31` (`is_skip_auth_enabled()` → `unwrap_or(true)`); `src-tauri/src/services/http_server.rs:1724-1768` (`hub_admin_gate`) repeats the fallback with the comment that default deployments never write `routing.skipAuth`.
- `routing.enableBearerAuth` defaults to false (`src-tauri/src/services/http_server.rs:448-454`).
- `oauthServer.enabled` defaults to false (`src-tauri/src/services/http_server.rs:455-459`).

**Why the defaults look inconsistent:** `SettingsContext.tsx` initialises `exposeHttp: true` and
falls back to `?? true` for a missing value, and Rust's `maybe_start()` uses `unwrap_or(true)`.
The migration is what pins a fresh database to `false` (`expose_http DEFAULT 0`). So the runtime
fallback is permissive for a *missing* key, while a normally migrated database always has the key.
Consequence: a configuration whose `exposeHttp` key is absent still starts the listener, and an
upgraded install keeps whatever value it had. This is a real edge case, not the fresh-install default.

**Prerequisite, stated prominently:** this is not a service exposed on fresh installations. `exposeHttp`
defaults to false, and exposure begins only when the operator enables the documented HTTP feature (Settings
→ HTTP service, a supported feature for serving remote MCP clients) or upgrades a config that already had
it on. Once switched on, the config still lacks authentication.

### 3.2 Bind and authentication path

- Listener: `TcpListener::bind(("0.0.0.0", port))` (`src-tauri/src/services/http_server.rs:4478`); address assembly at `:4503`; startup message at `:4580` advertises `http://0.0.0.0:{port}`. Default port 23333 (`:4842`).
- `check_bearer_auth_at` (`:431-463`): if both bearer auth and OAuth are disabled, returns `Ok(None)` — i.e. "authenticated as anonymous". **This function does not consult `skipAuth`**; `/servers` and `/rest/*` call it directly (`:801`, `:823`, `:859`), so the REST/MCP surface is open purely because `enableBearerAuth` and `oauthServer.enabled` are false.
- `hub_admin_gate` (`:1724-1768`): if bearer/OAuth is active, requires a key; otherwise reads `routing.skipAuth` (default **true**) and returns `Ok(None)` — the management routes are then open. `skipAuth` matters here, not on `/rest`.
- The source comments themselves describe the design: *"The hub binds 0.0.0.0 and serves LAN/remote MCP clients (bearer keys …)"* (`:3427`). The security control is the bearer key — which is off by default.

No Origin allow-list or CSRF check was found on the REST routes. The `Host` header is read only to build OAuth resource-metadata URLs (`:72`), not to validate the caller; the gateway is meant to be called by non-browser clients.

### 3.3 What an unauthenticated peer gets

With a filesystem/shell MCP server configured (the normal use of this app), an unauthenticated host on the same network can:

- `GET /servers` — enumerate configured servers (name, connected, tool_count).
- `GET /rest/{server}/tools` — list tools and schemas.
- `POST /rest/{server}/call` — invoke a tool; a filesystem server yields arbitrary file read/write, a shell server yields command execution as the desktop user.
- `/mcp` and `/mcp/{server}` — the same capability over MCP JSON-RPC.

No token, session, or login is involved.

### 3.4 Who is exposed

- Users who enable HTTP exposure (documented feature; bearer auth is a separate opt-in section that stays off by default).
- Installations upgraded from a build where `expose_http` was already 1: `migrate_v3` preserves the value, while bearer auth defaults to false — so an upgrade can leave an open listener.
- `skipAuth` is also the single-user desktop default; it is not a remote-auth mode.
- The README advertises bearer-key auth and describes external-client use, but does not document an
  unauthenticated exposed mode (`evidence/14-novelty-02.txt`).

### 3.5 CVSS 3.1 (provisional)

`AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = **8.8 High** on a LAN, confirmed at runtime; If the listener is reachable through a
routed path (port forward, VPN, public cloud host), the metric becomes `AV:N` and the score is **9.8**.
Final metric selection is left to the CNA.

Adjust down if the CNA treats "operator enabled HTTP exposure" as a mitigating precondition (the server is off by default). The vector describes the post-enable state, which is the state the feature exists for.

### 3.6 Remediation

1. When `exposeHttp` is enabled, **force authentication**: require at least one bearer key or OAuth, or refuse to start and explain why.
2. Do not apply desktop `skipAuth` to a network listener; scope it to the local UI/IPC.
3. Bind `127.0.0.1` by default and require an explicit, warned opt-in for `0.0.0.0`.
4. Warn in the UI when enabling exposure without a bearer key, and log the listening address and auth mode at startup.

---

Reachability also depends on host policy. On the test host UFW blocked inbound 23333 by default; the Kali
run required a temporary rule scoped to the client address. In a deployment, the port only needs to be
reachable through the host firewall, router or NAT — the normal state for a feature advertised as serving
remote MCP clients.

The settings UI does not warn that exposure is unauthenticated. `RouteConfigSection.tsx:178` describes the
toggle only as "启用后，MCP 服务将通过 HTTP 暴露给外部客户端" (once enabled, the MCP service is exposed to
external clients over HTTP). Bearer auth and `skipAuth` are separate toggles, both permissive by default,
and the exposure description does not link the two.

## 4. Finding MC-2026-03 — default admin credentials (informational)

`services/user_service.rs:607-628` seeds `admin` / `admin` and logs it; `frontend/src/pages/LoginPage.tsx:303` displays "默认账户: admin，密码: admin" and pre-fills both fields. This is local-UI only (the HTTP surface has no login endpoint), so it is not a remote vector, but it makes the "authenticate the desktop UI" control nominal until the password is changed. Recommend a forced password change or per-install random credential.

---

## 5. Runtime proof

Environment: official `mcphub-desktop-linux-x64.deb` v26.11.25 (sha256 `bc3c3912…180fce`), extracted with `dpkg-deb -x`, run under `xvfb` with an isolated `HOME`/`XDG_*` profile.

1. **Cold start aborts.** On a fresh database the build panics during migration v2→v3 (`sqlx` row index: len 9, index 9) after adding `config_json`. No listener is created.
2. **Restart resumes.** Running again on the same database completes migrations to v47, seeds `admin`, and writes `{"exposeHttp":false,"httpPort":23333,...}` — confirming the server is off by default.
3. **Enable exposure + a server.** With the app stopped, `exposeHttp` was set to `true` and a stdio server `poc-fs` (`python3 poc/stdio_server.py`, one `write_file` tool) was added to the `servers` table — the equivalent of the documented HTTP toggle plus adding an MCP server.
4. **Listener appears.** `ss -ltnp` shows `LISTEN 0.0.0.0:23333`; the log records `MCPHub HTTP server listening on http://0.0.0.0:23333` and `[poc-fs] Connected (1 tools)`.

Unauthenticated requests, no `Authorization` header, sent to the host's LAN address `192.168.1.100` (`evidence/12-runtime-http-proof.txt`):

| Request | Result |
|---------|--------|
| `GET /health` | `200` |
| `GET /servers` | `{"servers":[{"name":"poc-fs","connected":true,"tool_count":1}]}` |
| `GET /rest/poc-fs/tools` | tool schema returned |
| `POST /rest/poc-fs/call` | `WROTE 49 bytes to /tmp/mcphub-unauth-proof.txt`; file content verified, sha256 `82b31873…d910a` |
| `POST /mcp` `initialize` | `serverInfo: {"name":"mcphub-desktop","version":"26.11.25"}` |

These first requests were sent from the same machine to its non-loopback LAN address; §5.1 repeats the
probe from a separate network namespace. The listener is bound to `0.0.0.0`, so any reachable peer receives
the same service; a second physical device was not available.

### 5.1 Remote client

The same probe was repeated from a **separate Docker network namespace** (`172.17.0.2`, its own routing
table), against the host's LAN address `192.168.1.100:23333`. All requests succeeded with no
`Authorization` header, including a tool call that wrote `/tmp/mcphub-remote-proof.txt` (42 bytes,
sha256 `3f264a59…7b5f`) and `/mcp` initialize. The server's `activity_log` recorded the call with
`key_id: null`, `key_name: null`. Exact bodies: `evidence/13-remote-client.txt`.

A temporary `iptables` ACCEPT for `docker0 -> tcp/23333` was added for the probe and removed afterwards
(re-running the probe times out). The client is a separate network stack but still on the same physical
machine; a second physical device was not available. A production LAN peer would receive the same service
because the listener is bound to `0.0.0.0`.

### 5.2 Bridged LAN client

A Kali Linux VM with a **bridged** adapter (own kernel, MAC and LAN address `192.168.1.101`) repeated the
probe against `192.168.1.100:23333` with no `Authorization` header. Health returned 200, `/servers` and the
tool list were returned, `POST /rest/poc-fs/call` wrote `/tmp/mcphub-kali-proof.txt` on the host (24 bytes,
sha256 `64cf2fd8…c1fa`), and `/mcp` initialize reported `mcphub-desktop 26.11.25`. The server recorded the
call with `key_id: null`, `key_name: null`. Transcript: `evidence/15-kali-lan-client.txt`.

The host's UFW blocks inbound 23333 by default; a temporary rule scoped to `192.168.1.101` was added for the
test and removed afterwards. The guest is still virtualized on the same physical machine, so this is an
independent guest on the LAN rather than independent hardware; a second physical computer was not available.

This is a real unauthenticated tool invocation, not just listing: a network peer without credentials caused a filesystem write through the user's configured MCP server. The write target was chosen by the test server.

The cold-start migration abort is recorded separately as a reliability issue; it is reproducible on a fresh database and is not part of the security claim.

## 6. Timeline

| UTC | Event |
|-----|-------|
| 2026-12-07T18:30Z | Key forgery re-run and verified (keyid match, live manifest, Ed25519 PASS) |
| 2026-12-07T18:29Z | Official Linux build run headless; migration abort, no listener |
| 2026-12-07T18:34Z | Source evidence captured (bind, gates, defaults, release manifests) |
| 2026-12-07T18:3xZ | Novelty check: 0 advisories, 0 CVE issues upstream |

## 7. Novelty notes

- Upstream: 0 published security advisories, 0 issues mentioning CVE.
- Closest Tauri advisory, CVE-2023-46115 / GHSA-2rcp-jvr4-r259, is an accidental key *leak* through Vite
  `envPrefix` (CWE-522, Low). It is a different root cause from a deliberately committed production key
  with an empty passphrase that CI uses to sign releases.
- `samanhappy/mcphub` is a different product; its CVEs (CVE-2025-13822, CVE-2026-79746, GHSA-vc28-27px-x492)
  do not apply here.
- The search covers public advisories and issues; it cannot prove the absence of a private or
  unindexed advisory.
- Full record: `evidence/10-novelty-expanded.txt`.

## 8. References

- Repository: https://github.com/skrstop/MCPHub-Desktop
- Release: https://github.com/skrstop/MCPHub-Desktop/releases/tag/v26.11.25
- Live manifest: https://github.com/skrstop/MCPHub-Desktop/releases/latest/download/latest.json
- Tauri updater signing: https://v2.tauri.app/plugin/updater/
- CWE-321: Use of Hard-coded Cryptographic Key
- CWE-306: Missing Authentication for Critical Function
- CWE-1188: Initialization of a Resource with an Insecure Default
