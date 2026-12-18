# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

@AGENTS.md

The file imported above holds the project overview, layout, commands, release steps, conventions and security invariants. Everything below adds to it; it doesn't repeat it.

## Running a single test

Each test module puts `mtls/` (and `tools/` for `test_manager.py`) on `sys.path` and imports the backend as the `server` package. Run from the repo root:

```bash
python -m unittest discover -s tests -k test_ingress        # by name
python -m unittest discover -s tests -p test_auto.py -v     # one module
TEST_MANUAL=1 CHROMIUM="$(command -v chromium)" python tests/browser.py   # browser test in manual mode
```

`test_nginx` (in `test_manager.py`) and `test_proxy` (in `test_auto.py`) start a real NGINX and need `openssl`. Both are skipped unless `NGINX_BIN` is set.

## Architecture: how a request becomes a deployed CRL

**One JSON document is the whole registry.** `Store` keeps the CA cert, the sealed CA key, `devices`, `crl`, `number` (CRL number), `applied`/`verified` and `events` as one JSON blob in `vault` (row `id=1`). Each mutation loads it, changes it in Python and writes it back inside one `BEGIN IMMEDIATE` transaction. `snapshots` keeps the last 5 sealed backups (written automatically on init/restore/issue/renew/revoke). `runtime` is a small key/value table for worker state that has to survive a restart, mainly the restart `intent`.

**Every UI action is one `op`.** The frontend POSTs `{op, password, ...}` to `/api/action`. `Store.change()` dispatches on `op` (`init`, `restore`, `issue`, `renew`, `revoke`, `backup`, `archive`, `publish`, `confirm`, `retry`). Every op except `publish` unlocks the CA key with the master password for that call only. An op that returns a download hands back `(bytes, filename)`, which `web.py` turns into an attachment. To add an action, add it to the allow-list in `Store.change()`, then decide in `web.py:action` whether it should wake the worker or MQTT (`changed.set()`).

**Three readers see three views of the state:**
- `Store.snapshot()` → `pki.public(state)`: what the UI and the notifications see (no key material)
- `Store.material()`: only `ca`, `crl`, `number`, `devices`, for the worker
- MQTT `messages(state, prefix)` in `mqtt.py`: builds Discovery payloads from the public snapshot

**Background threads** start in the FastAPI lifespan (`web.create`):
- `worker.Automation.run`: loops `attempt()` → `sync()` and `alerts()`. It wakes on `changed` or after a wait that depends on the status: 4 s while working, 15 s during setup, 30 s on error or legacy, 300 s otherwise.
- `mqtt.Publisher.run` runs only when the `mqtt` option is on.

**`Automation.sync()` deploy cycle (automatic mode):**
1. `deploy.install()` checks the CA and CRL against the registry and refuses a downgrade or a foreign CA. It then writes `ca.crt` and `clients.crl`, then `ha-mtls.conf`. Before writing a *changed* CRL it calls `before_write`, which saves a restart `intent` in `runtime`. If the app loses power between writing the files and restarting NPM, it still restarts on the next boot.
2. `deploy.targets()` scans NPM's `nginx/proxy_host/*.conf` for hosts that contain the include line. If it finds only the four old raw directives, the status becomes `legacy`.
3. If `intent` matches the tag, it restarts NPM through the Supervisor, retrying at most 3 times with back-off `[0, 90, 300]` s. Before a retry it probes first, in case an earlier restart worked but its response was lost.
4. `deploy.probe()` opens a fresh verified TLS connection to the NPM container with SNI set to the proxy host and no client certificate. It expects a `403` with `X-HA-MTLS-Revision: <sha256(ca+crl)>`, which the include's `error_page 496` handler adds.
5. `Store.verified(tag)` marks the CRL as `applied` in the vault. In manual mode the admin does this through the `confirm` op instead, and `web.py` refuses `confirm` while automatic mode is on.

The revision tag is `sha256(ca_pem + crl_pem)`. It is computed the same way in `deploy.revision()` and `Store.verified()`; keep the two in step.

`Automation.attempt()` maps exceptions to fixed Dutch status messages (`deploy.Blocked` carries a safe message of its own). Worker errors never reach HTTP responses. They appear in `/api/state.sync`.

## Test fixtures

- The backend tests call `web.create(tmp_sqlite, options)` and either drive `store.act()` directly (`test_auto.py`) or use a `TestClient` that fakes the Ingress peer `172.30.32.2` plus the action headers (`test_manager.py`).
- In automatic-mode tests, point `worker.base` at a temporary directory (which plays the NPM config folder) and patch `deploy.supervisor`, `deploy.restart` and `deploy.probe`. Never let a test touch `/app_configs` or `/data`.
- `server/__main__.py` reads `/data/options.json` when imported, so tests never import it.
