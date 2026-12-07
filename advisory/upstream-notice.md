# Upstream notice — MCPHub Desktop

Hello,

I reviewed `skrstop/MCPHub-Desktop` at commit `c0466b4` (v26.12.1) and release
`v26.11.25`, and found the following issues worth your attention.

**1. Updater signing key is public (high).** `src-tauri/updater/mcphub.key` is a
tracked private key with an empty passphrase; `release.yml` uses it to sign
updates, and its keyid (`9cadccb9c9881edc`) matches the public key in
`tauri.conf.json` and the live `latest.json`. I signed a test payload with the
committed key and verified it against your shipped public key (Ed25519 PASS).
Anyone can mint an update your app will accept. I have read the README note that
this is intentional and that signatures are for integrity rather than security;
my concern is that Tauri still enforces this signature as the only trust decision
before installation, so a user cannot distinguish your update from one signed with
the public key. Please rotate the key, move it to CI secrets, and treat the current
key as compromised (it is in public history).

**2. HTTP gateway without authentication.** With `exposeHttp` enabled the
service binds `0.0.0.0:23333` while `routing.skipAuth` defaults to true and
bearer auth to false, so `/servers`, `/rest/{server}/tools` and
`/rest/{server}/call` are reachable without a token. Please require auth when
the listener is exposed.

**3. Minor:** default `admin`/`admin` account and pre-filled login form.

**4. Reliability:** the v26.11.25 Linux build aborted on a fresh database during
migration v2→v3 (`sqlx` row index panic, `row.rs:43`, len 9 index 9) in my
headless environment. It may be environment-specific, but first-run failure is
worth a look.

Full details, code references and reproduction scripts:
https://github.com/Teycir/mcphub-desktop-cve

I plan to request a CVE for (1) only; (2) is documented separately in the same
package with runtime evidence, and I would be glad to coordinate both. Please tell
me if you would like a different coordination window or additional data.

— Teycir, 2026-12-07
