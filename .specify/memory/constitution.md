# mTLS Certificate Manager Constitution

## Core Principles

### I. Security Invariants Are Non-Negotiable

The app holds a CA signing key and controls who can reach Home Assistant. These rules MUST hold
in every change; a feature that needs one of them weakened is rejected, not negotiated:

- The UI is reachable only through HA Ingress: requests MUST come from `172.30.32.2` and carry
  `X-Remote-User-Id`. Uvicorn MUST keep `proxy_headers=False`. No public port is published.
- State-changing requests MUST carry `X-MTLS-Action: 1` and `Content-Type: application/json`, and
  MUST be refused when `Sec-Fetch-Site` is `cross-site`.
- `server/` MUST NOT use `subprocess` or a shell.
- The CA key MUST be sealed with scrypt (N=2^16, r=8, p=1) and AES-256-GCM with the CA certificate
  as associated data; backups use the same sealing (`MTLS1.` prefix). Keys exist in memory only
  for the duration of one operation.
- Device private keys MUST NOT be persisted; the `.p12` is returned exactly once. The export
  password MUST differ from the master password and be 16–128 characters.
- Bad master passwords MUST stay rate-limited (5 per minute, app-wide).
- MQTT MUST stay publish-only: the app never subscribes to or acts on broker messages.

Rationale: these are the properties users rely on when they grant the app broad Supervisor and
config-folder rights. They are cheap to keep and expensive to lose.

### II. Monotonic, Verified Deployment

Publishing to NGINX Proxy Manager MUST never make revocation weaker:

- `deploy.py` writes only inside the fixed NPM slug folder, using `O_NOFOLLOW`, `dir_fd`,
  single-link regular-file checks, and temp file + fsync + `os.replace`.
- The CRL MUST be written before the include file. A lower CRL number, a dropped revocation, a
  foreign CA or a hand-edited `ha-mtls.conf` MUST be refused.
- A restart intent MUST be recorded before a changed CRL is written, so an interrupted deploy still
  restarts NPM after a reboot.
- A CRL counts as applied only after a fresh, verified TLS probe returns the expected revision
  header (automatic mode) or the admin confirms it (manual mode). The revision tag is
  `sha256(ca_pem + crl_pem)` and MUST be computed identically in `deploy.revision()` and
  `Store.verified()`.

Rationale: a revocation that silently fails to reach NGINX is worse than an error, because the
admin believes a lost device is locked out.

### III. One Registry, One Write Path

- The whole registry is one JSON document in the `vault` table. Every write MUST go through
  `Store.act()` under the lock inside one `BEGIN IMMEDIATE` transaction.
- Every UI action is one `op` posted to `/api/action` and MUST be on the allow-list in
  `Store.change()`. Adding an op includes deciding whether it wakes the worker or MQTT.
- Readers use the narrowest view they need: `pki.public()` for UI, notifications and MQTT;
  `Store.material()` for the worker. Key material MUST NOT appear in either.
- One CA per installation. Two installations MUST NOT share a CA, because they can undo each
  other's revocations.

Rationale: a single writer and a single document keep the registry consistent across power loss
and make every mutation easy to audit and test.

### IV. Dutch for Users, Fixed Messages at the Boundary

- Everything a user sees (UI strings, `Problem` messages, notifications, DOCS, CHANGELOG, README)
  MUST be Dutch. Code, comments and identifiers are English.
- Errors reach the browser only as `pki.Problem` or `BadPassword` with a fixed Dutch message.
  Exception text, paths and secrets MUST NOT appear in an HTTP response, a notification or an MQTT
  payload. Worker errors map to fixed status messages and surface only in `/api/state.sync`.

Rationale: the audience is a Dutch-speaking HA admin, and leaked internals help attackers more
than they help users.

### V. Every Change Is Tested, Honestly

- Every bug fix MUST come with a regression test. New behaviour MUST be covered by the unittest
  suites; UI flows that change MUST keep the Playwright smoke test passing.
- Tests MUST NOT touch `/app_configs` or `/data`; automatic-mode tests point `worker.base` at a
  temporary directory and patch `deploy.supervisor`, `deploy.restart` and `deploy.probe`. Tests
  never import `server/__main__.py`.
- Fixtures use `secrets.token_urlsafe` for passwords and never contain real certificates or
  passwords.
- The real Pi/HAOS Supervisor, the NPM app and Apple devices are not covered by automated tests.
  Any change whose correctness depends on them MUST say so in its spec, changelog or PR, and MUST
  NOT be described as verified until it has been checked there.

Rationale: the target environment is not available in CI, so the test suite is the main safety
net and claims about the real target must stay honest.

### VI. Small, Pinned and Reproducible

- Prefer small functions, short names and the existing terse style (Black for Python, Prettier for
  TypeScript). New frameworks or layers MUST be justified in the plan's complexity tracking.
- Python dependencies MUST be pinned with `--hash` for both CPython 3.12 manylinux amd64 and
  aarch64 wheels and installed wheels-only.
- The Pi builds the image without Node, so the built frontend bundle (`mtls/static/app.js` and
  `app.js.LEGAL.txt`) MUST be rebuilt and committed with every change to `app.tsx`.

Rationale: users build the image on their own Pi from this repository; anything that is not
pinned and committed is not reproducible there.

## Platform and Security Constraints

- Target: Home Assistant OS app on aarch64 (Raspberry Pi 5) and amd64; Python 3.12
  (`python:3.12-slim`), FastAPI, SQLite and `cryptography`; React, TypeScript and MUI for the panel.
- The manifest's rights (`all_app_configs` read/write, `hassio_api` role `manager`,
  `homeassistant_api`) are broad. Code MUST confine itself to the NPM slug folder and the fixed
  Supervisor routes; UI toggles limit behaviour, never the rights profile. Requesting additional
  rights is a constitution-level decision (see Governance).
- The local CA is a P-384 root with path length 0; device certificates are P-256 with clientAuth
  only. Documented limits (500 certificates, 4 MiB per request, 1,000 logged actions, 5 local
  snapshots) MUST NOT be raised without updating DEVELOPMENT.md.
- The app integrates only with the NGINX Proxy Manager app `a0d7b954_nginxproxymanager` on the
  internal network. It MUST NOT read NPM passwords or modify the NPM database.

## Development Workflow and Release

- `main` is the release channel: users install from this GitHub repository and HA offers an update
  when `version` in `mtls/config.yaml` changes. Runtime changes under `mtls/` MUST NOT reach
  `main` without a version bump.
- A release MUST: bump `mtls/config.yaml` (the single source of truth for the version), keep
  `mtls/frontend/package.json` and the README "Versie" line in step, add a Dutch entry at the top
  of `mtls/CHANGELOG.md`, rebuild the frontend if it changed, and pass the test suite.
- The UI MUST NOT hardcode a version; it reads `BUILD_VERSION` → `APP_VERSION` →
  `/api/state.version`.
- The repository URL and branch MUST stay stable, because the app ID and its storage derive from
  them.
- Feature work follows Spec Kit: spec → plan (with a Constitution Check against the principles
  above) → tasks → implementation. A plan that violates a principle MUST record the violation and
  its justification, or be changed.

## Governance

- This constitution supersedes other practice documents where they conflict. AGENTS.md and
  CLAUDE.md hold the runtime development guidance and MUST stay consistent with it; when one of
  them changes a rule covered here, the constitution is amended in the same change.
- Amendments are made through a commit or pull request that edits this file, states the version
  bump and its reason, and updates any affected guidance files. Weakening Principle I or II
  additionally requires a written threat analysis in the change description.
- Versioning follows semantic versioning: MAJOR for removing or redefining a principle, MINOR for
  a new principle or section or materially expanded guidance, PATCH for clarifications and
  wording.
- Compliance: every plan's Constitution Check and every review MUST verify the principles above.
  Unjustified complexity or an unexplained deviation is grounds to reject the change.

**Version**: 1.0.0 | **Ratified**: 2026-12-18 | **Last Amended**: 2026-12-18
