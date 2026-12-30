# homelab-sectest

A security scanner for my home network: nmap and DNS recon plus a passive traffic capture, all behind
a scope allowlist, with a SQLite finding history and a Starlette dashboard. Single user, run in
Docker on the home server.

Follows the global standards in `~/dev/agent-standards` (Claude Code loads them from
`~/.claude/CLAUDE.md`; other agents should read `~/dev/agent-standards/STANDARDS.md` and the
files it lists). This file covers only what's specific to this project. User-facing docs are in
README.md.

## Tier and layout
Tier 2 in shape (one user, SQLite, a small server), but in Python: see the exceptions.
- `src/sectest/`: CLI (`cli.py`), scope guardrail (`scope.py`), history (`store.py`), background
  scans and schedule (`engine.py`).
- `src/sectest/scanners/`: one module per scanner (`lan`, `external`, `subdomains`, `traffic`),
  with `nmap.py` and `packets.py` underneath.
- `src/sectest/web/`: dashboard API (`app.py`), sign-in (`auth.py`), and the page in `static/`.
- `tests/`: pytest, with fixtures in `tests/fixtures/`.

## Commands

```bash
.venv/bin/python -m pytest -q          # tests; .venv is Python 3.15, same as the Docker image
.venv/bin/sectest -c config.yaml scan lan
docker compose up -d --build           # dashboard; on a Mac .env sets COMPOSE_FILE to add docker-compose.mac.yml
```

Keep `.venv`'s Python and `FROM python:…` in the Dockerfile on the same version, and run
`uv lock` after changing dependencies (the image installs exactly what `uv.lock` says).
`config.yaml`, `.env` and `reports/` are the user's own and git-ignored: don't edit them.

## Exceptions to the standards
- Instead of the default tier 2 stack (Node + Fastify), this project uses Python + Starlette +
  uvicorn because it drives nmap and tcpdump and parses their output, and Python's network
  libraries (dnspython, ipaddress) fit that best. Tests are pytest.
- Instead of nginx serving the UI and proxying `/api/`, the app serves both itself and sets the
  security headers in `web/app.py` (`Guard`), because it runs with `network_mode: host` so nmap
  sees the real LAN, and there is nothing for a proxy container to sit in front of.
- Instead of a same-origin check for CSRF, every non-GET request needs an `X-Sectest: 1` header,
  which other sites can't send without a CORS preflight.
- Instead of sessions stored in the database with a SameSite=Lax cookie, sessions are in memory
  (a restart signs you out) and the cookie is SameSite=Strict. One user, so the restart cost is small.
- Instead of a Vite + TypeScript frontend with `labels.ts`, the page is plain JS with no build
  step, so the Python image needs no Node stage. User-facing names live in maps at the top of
  `web/static/app.js`.
- The dashboard is dark only.

## Things worth knowing before editing

### Rules that must hold
- **Scope before packets.** Every target is checked against `Scope` before anything is sent.
  Hostnames go through `Scope.require_host_resolves_in_scope`, and nmap is given the resolved
  addresses so it can't resolve the name again elsewhere (`scanners/lan.py` `_in_scope`).
- **`extra_args` is an allowlist** (`scanners/nmap.py` `check_extra_args`). nmap accepts scripts and
  UDP in many spellings (`-sCV`, `-sSU`) and reads any bare word as another target, so never go
  back to a blocklist. To allow a new option, add it to `_FLAGS`/`_VALUED` with a value regex and
  a test in `tests/test_nmap.py`. Don't allow `--open`: hosts drop out of the XML and their
  findings can never be marked fixed.
- **"Fixed" means re-checked.** A finding's id is `check|target`. It only becomes fixed when
  `store.covered()` says the new result looked at that host and port again. The traffic capture is
  passive, so it lists in `data["checked"]` only what it saw again without the problem (`check|*` for a
  whole check); not seeing something for five minutes proves nothing.
- **Captures listen only to in-scope segments** (`scanners/traffic.py` `run`): every IPv4 network on the
  interface must be in `scope.networks`. Packet contents stay in memory; findings and the summary never
  hold passwords, usernames or URLs. tcpdump gets no user-supplied arguments except a validated
  interface name (`netif.IFACE_NAME`), so there is no filter or output-file option to smuggle in.
- **The page never builds HTML from strings.** Banners and hostnames come from the network;
  `web/static/app.js` builds DOM nodes with `h()`.
- **Log lines are sanitised** (`Engine._say` strips unprintable characters). Never log the
  alert webhook URL, which can hold a secret; that's also why the httpx logger stays off.
- Dashboard: non-GET requests need the `X-Sectest` header (CSRF), the sign-in included. Without a
  password it accepts localhost Host headers only (DNS rebinding).
- Sign-in (`web/auth.py`): one account and in-memory sessions in an HttpOnly, SameSite=Strict cookie.
  `SECTEST_PASSWORD` only signs in while no password is stored, and that session may only call
  `/api/auth/password`. Everything except `PUBLIC` in `web/app.py` and `/static/` needs a session:
  add a new route there only if it must work before sign-in. Tests pass a fake `clock`; keep
  `FAIL_DELAY` patched to 0 so they never sleep.

### Container
- Runs as `sectest` (uid 1000) with no capabilities. Only the nmap and tcpdump binaries have `cap_net_raw`
  (file capability), and `NMAP_PRIVILEGED=1` makes nmap and `nmap._privileged()` use SYN scans.
  Promiscuous capture works with `NET_RAW` alone.
  Compose adds only `NET_RAW`; `NET_ADMIN` is not needed.
- Docker Desktop LAN scans go through NAT and are unreliable: phantom hosts, no ARP. To test
  raw-socket behaviour on a Mac, scan a throwaway container on a private `docker network`, and
  use a named volume rather than a bind mount to check file ownership (macOS bind mounts fake it).
- Don't run the dashboard on a VPS; outside views are one-off `scan external` runs (README).

### Known gaps (from the Dec 2026 review)
- LAN findings are keyed by IP, so a DHCP change shows as fixed + new and loses marks.
  Keying assets by MAC address is the planned fix.
- No IPv6: the LAN scan and the public-IP lookup are IPv4 only. The capture counts IPv6 packets but
  only analyses IPv4 devices.
- The capture is time-boxed and blocks other scans while it runs; there is no continuous monitoring yet.
- Dangling CNAMEs are only caught when the target is NXDOMAIN, not unclaimed cloud services.
- The CLI and the dashboard can scan at the same time, and starting the dashboard marks a
  running CLI scan as interrupted.
