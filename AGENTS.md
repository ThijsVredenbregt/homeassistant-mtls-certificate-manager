# AGENTS.md

Guidance for coding agents working in this repository.

## What this is

A Home Assistant OS app (add-on) that runs a small local CA for **mTLS client certificates** in front of Home Assistant. It:

- issues P-256 client certificates as one-time `.p12` downloads (the app never stores device private keys)
- revokes certificates and signs a CRL
- publishes `ca.crt`, `clients.crl` and an include file (`ha-mtls.conf`) into the **NGINX Proxy Manager** app's config folder, restarts NPM through the Supervisor and checks over HTTPS that NGINX has loaded the new CRL
- optionally publishes MQTT Discovery sensors and HA persistent notifications

The UI is reached only through HA Ingress (admin-only panel).

## Layout

```
mtls/                   the app as Supervisor builds it
  config.yaml           app manifest; the single source of truth for the version
  Dockerfile            python:3.12-slim; passes BUILD_VERSION into APP_VERSION
  requirements.txt      pinned with --hash; wheels only
  CHANGELOG.md, DOCS.md user-facing docs, in Dutch
  server/
    __main__.py         uvicorn entry point (port 8099, proxy_headers=False)
    web.py              FastAPI app, Ingress/CSRF middleware, /api/state, /api/action
    store.py            SQLite (vault, snapshots, runtime); all writes go through Store.act()
    pki.py              CA, issuing, PKCS#12, CRL, sealed backup/restore; no shell calls
    deploy.py           writes into /app_configs/a0d7b954_nginxproxymanager/mtls, probes NGINX
    worker.py           background sync, restart intent, notifications
    mqtt.py             outbound-only MQTT Discovery
  frontend/src/app.tsx  React + MUI panel source
  static/               BUILT bundle (app.js) that ships in the image; commit it
tests/                  unittest suites plus a Playwright smoke test and a local MQTT test
tools/                  migrate.py (old ha_mtls.py layout), update_crl.py (manual CRL copy)
blueprints/             HA automation blueprint
DEVELOPMENT.md          full test/build notes and security boundaries (Dutch)
```

## Commands

Python 3.12 is the target. Run Python from the repo root.

```bash
# backend deps
python3.12 -m venv .venv && . .venv/bin/activate
pip install --require-hashes --only-binary=:all: -r mtls/requirements.txt
pip install httpx playwright amqtt          # test-only

# tests (the real-NGINX test is skipped unless NGINX_BIN is set)
python -m unittest discover -s tests -v
NGINX_BIN="$(command -v nginx)" python -m unittest discover -s tests -v
CHROMIUM="$(command -v chromium)" python tests/browser.py
python tests/mqtt_local.py

# frontend: type-checks with tsc, then bundles to mtls/static/app.js
cd mtls/frontend && npm ci --ignore-scripts && npm run build
```

After any change to `app.tsx`, run `npm run build` and commit the regenerated `mtls/static/app.js` (and `app.js.LEGAL.txt`). The Pi builds the image without Node, so the committed bundle is what ships.

## Releasing a version

1. Bump `version` in `mtls/config.yaml`. The UI header reads it at runtime (Supervisor build arg `BUILD_VERSION`, then `APP_VERSION`, then `/api/state.version`), so don't hardcode a version anywhere else in the UI.
2. Keep `mtls/frontend/package.json` and the README "Versie" line in step.
3. Add a Dutch entry at the top of `mtls/CHANGELOG.md`.
4. Rebuild the frontend if it changed, then run the tests.
5. Push to `main`. Users install from this GitHub repo as an app repository, so `main` is the release channel: a version bump on `main` is what HA offers as an update, and the Pi rebuilds the image from the Dockerfile (no prebuilt image). Don't push runtime changes under `mtls/` to `main` without a bump. For a local test install with an unchanged version, use **Rebuild**; a restart does not pick up new code.
6. Keep the repository URL and branch stable: the app ID (`<hash>_mtls_manager`) and its storage are derived from them.

## Conventions

- **Language:** everything users see (UI strings, `Problem` messages, notifications, DOCS/CHANGELOG/README) is **Dutch**. Code, comments and identifiers are English.
- **Errors to the browser:** raise only `pki.Problem` (or `BadPassword`) with a fixed Dutch message. Never put exception text, paths or secrets into a response; `web.py` maps everything else to generic messages.
- **Style:** small functions, short names, Black-style formatting (Prettier for TS). Match the existing terse style; don't add frameworks.
- **Dependencies:** pinned with hashes in `requirements.txt`. If you add or upgrade one, add hashes for both CPython 3.12 manylinux **amd64 and aarch64** wheels.
- **Tests:** add a regression test with every bug fix. Use `secrets.token_urlsafe` for passwords in tests; never use real certificates or passwords in fixtures.

## Security invariants (do not weaken)

- Ingress only: requests must come from `172.30.32.2` and carry `X-Remote-User-Id`. Keep `proxy_headers=False`.
- State-changing requests need `X-MTLS-Action: 1`, `Content-Type: application/json` and must not be `Sec-Fetch-Site: cross-site`.
- No `subprocess`/shell anywhere in `server/`. Keys exist in memory only during one operation.
- The CA key is sealed with scrypt (N=2^16, r=8, p=1) + AES-256-GCM, with the CA certificate as associated data. Backups use the same sealing (`MTLS1.` prefix).
- Device private keys are never persisted; the `.p12` is returned once. The export password must differ from the master password and be 16–128 characters.
- `deploy.py` writes only to the fixed NPM slug folder, using `O_NOFOLLOW`, `dir_fd`, single-link regular-file checks, temp file + fsync + `os.replace`. The CRL is written before the include. It must never install a lower CRL number or drop an existing revocation, and it refuses a foreign CA or a hand-edited `ha-mtls.conf`.
- Every write goes through `Store.act()` under the lock with `BEGIN IMMEDIATE`. Bad master passwords are rate-limited (5 per minute, app-wide).
- MQTT is publish-only; never subscribe to or act on broker messages.

## Known issue (resolved): `.p12` import on macOS fails with OSStatus -26276

- **Cause:** Keychain Access was importing into the "iCloud" or "Local Items" keychain. Those can't take an identity imported this way. Importing into **login** works (File → Import Items → destination "login"). The app's `.p12` was fine. Confirmed on a real Mac on 2026-12-18.
- -26276 is `errSecInternalError`: the password and decryption succeeded, but saving to the chosen keychain failed. A format or MAC problem shows as -25264 instead. If someone reports -26276, check which keychain they picked before touching `pki.py`.
- Keep the 3DES/SHA-1 PKCS#12 export from 0.2.1 (`pki.p12_encryption`, test `test_p12_imports_on_apple`). It didn't cause or fix this error, but macOS 14 and older can't import the AES-256/SHA-256 bundles that `BestAvailableEncryption` produces. Don't switch back.

## Untested in the real target

The real Pi/HAOS Supervisor, the NPM app and Apple devices have not been covered by the automated tests (see DEVELOPMENT.md). Say so when a change depends on them.