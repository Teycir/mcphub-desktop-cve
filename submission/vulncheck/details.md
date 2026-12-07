# VulnCheck submission — MCPHub Desktop

**Cases:** MC-2026-01 `092e0a3a-3b5e-4b6b-adb3-5848476d041c`; MC-2026-02 `ae56b7d8-81e3-4bf7-9a2a-b19facd430fd`
**Submitted:** 2026-12-07 via the VulnCheck report form (two separate submissions)
**Researcher:** Teycir
**Date prepared:** 2026-12-07

## Product

MCPHub Desktop — https://github.com/skrstop/MCPHub-Desktop
Tauri 2 desktop app; reviewed at `c0466b42179c0dd5de69dd374f5d1a6dcb938823`
(v26.12.1) and release `v26.11.25`.

## Finding 1 (primary) — committed updater private key

- CWE-321; CVSS 3.1 7.5 (provisional) `AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H`
- `src-tauri/updater/mcphub.key` (349 bytes, sha256 `010036f976…d0c63f`) is a
  tracked Tauri/minisign private key; README: committed on purpose, empty
  password; `release.yml` sets `TAURI_SIGNING_PRIVATE_KEY_PASSWORD: ""`.
- The key signs; the shipped public key verifies. keyid `9cadccb9c9881edc`
  matches `tauri.conf.json` and the live `latest.json` for v26.11.25.
- Proof: `evidence/02-signature-forgery.txt` (Ed25519 over BLAKE2b-512 PASS).

## Finding 2 — unauthenticated HTTP/MCP gateway when exposed

- CWE-306 / CWE-1188; CVSS 3.1 8.8 on a LAN, 9.8 if routed (provisional)
  `AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
- Status: runtime-proven on v26.11.25; also reproduced from a bridged Kali guest on the LAN;
  independent physical hardware not tested.
- `exposeHttp` enabled → bind `0.0.0.0:23333`; `enableBearerAuth=false` and
  `oauthServer.enabled=false` → `check_bearer_auth` returns `Ok(None)` on
  `/servers` and `/rest/*`; `skipAuth=true` also admits the management gate. `/servers`, `/rest/{server}/tools`,
  `/rest/{server}/call` reachable without a token.
- Evidence level: runtime-proven on v26.11.25. With HTTP exposure enabled and a
  stdio server configured, unauthenticated `/servers`, `/rest/{server}/tools`,
  `/rest/{server}/call` (file write via the server tool) and `/mcp` initialize
  were served on `0.0.0.0:23333`, including from a separate Docker network namespace. See
  `evidence/12-runtime-http-proof.txt`, `evidence/13-remote-client.txt` and `evidence/15-kali-lan-client.txt`.

## Ask

A CVE ID for finding 1 (MC-2026-01) as a standalone submission, case `092e0a3a-3b5e-4b6b-adb3-5848476d041c`.
Finding 2 was submitted separately as case `ae56b7d8-81e3-4bf7-9a2a-b19facd430fd` and is not part of this request. Package: https://github.com/Teycir/mcphub-desktop-cve
