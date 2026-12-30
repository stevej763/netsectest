# homelab-sectest

A security tester for a self-hosted home network. It answers "how exposed is my
setup?" by doing what an attacker's recon would do, but only against targets you
have put on an allowlist.

**Phase 1 (this release): inventory and recon**

| Scanner | What it does | Main findings |
|---|---|---|
| `lan` | nmap host discovery, then port and service-version scan of live hosts | risky services (Docker API, Redis, Telnet, VNC, SMB, databases…), plaintext HTTP, unidentified ports |
| `external` | nmap scan of your public IP, plus a Shodan InternetDB lookup | any port open to the internet that isn't in `expected_open`, CVEs Shodan associates with your IP |
| `subdomains` | names from Certificate Transparency (crt.sh) plus a DNS brute force | dangling CNAMEs (takeover risk), private IPs in public DNS, names that skip your reverse proxy, stale names in cert logs |
| `traffic` | listens on one interface for a set time (tcpdump), sends nothing | plaintext logins, DNS that skips your resolver, LLMNR/NetBIOS, SMB/Telnet/IRC to the internet, ARP spoofing, rogue DHCP servers |

**Web dashboard:** posture grade, findings with fixes and history, what changed since
the last scan, one-click re-tests, and a weekly schedule. See below.

Later phases (planned): TLS/header checks, reverse-proxy bypass tests, default
credentials and CVE lookups, Pi-hole/DNS and VPN checks.

## Guardrails

* **Scope allowlist.** Every target (IP, CIDR, domain, auto-detected public IP)
  is checked against `scope` in `config.yaml` before anything is sent. Out of
  scope means the run is refused (exit code 3). A hostname in `lan.targets` is
  resolved first, and every address it has must be in scope; nmap is given the
  addresses, not the name.
* **Non-destructive.** `extra_args` only accepts timing and rate options (`-T0`–`-T5`,
  `--max-rate`, `--host-timeout`, `-e <interface>` and similar), so scripts, UDP scans,
  output files and extra targets are refused. Scans are TCP connect/SYN plus version detection.
* Only scan networks and hosts you own.

## Quick start (Docker)

```bash
cp config.example.yaml config.yaml   # edit scope, targets, domains
mkdir -p reports                      # on Linux, or Docker creates it as root and the container can't write
cp .env.example .env                  # set SECTEST_PASSWORD (openssl rand -hex 16): first sign-in only,
                                      # you then choose your own. SECTEST_PORT changes the port (default 8787)
docker compose up -d --build          # dashboard on http://<this machine>:8787

# or from the command line; results show up in the dashboard too
docker compose run --rm sectest scan lan
docker compose run --rm sectest scan all        # lan, external and subdomains
docker compose run --rm sectest scan traffic    # listens for traffic.duration seconds (default 5 minutes)
docker compose run --rm sectest scope check 192.168.1.20
```

The container uses `network_mode: host` and `NET_RAW` so nmap can see the real LAN
(ARP discovery, MAC vendors, SYN scans). It runs as an unprivileged `sectest` user
(uid 1000): only the nmap binary can send raw packets. Docker checks `/api/health` every 30
seconds, so `docker compose ps` shows whether the dashboard is up. Reports are written to
`./reports/scan-<timestamp>.json` and `./reports/latest.json`, and the history to
`./reports/sectest.db`.

**On a Mac (Docker Desktop):** host networking is off by default, so the dashboard port is
not reachable. Add this line to `.env` to publish it on localhost instead, then run
`docker compose up -d`:

```
COMPOSE_FILE=docker-compose.yml:docker-compose.mac.yml
```

LAN scans from Docker Desktop go through its NAT: no ARP discovery or MAC vendors, and host
discovery can be wrong. Run real scans from a Linux machine on your network.

Useful flags: `--min-severity info` to show everything, `--fail-on high` to exit
2 when anything high or worse is found (handy for cron or CI).

## Dashboard

```bash
sectest -c config.yaml serve          # http://localhost:8787
```

* The page can start scans and lists your weak spots, so it listens on localhost only
  unless `SECTEST_PASSWORD` is set. With it set, the page asks you to sign in.
* **First sign-in:** sign in as `admin` (or `SECTEST_USERNAME`) with `SECTEST_PASSWORD`, and
  you're asked to choose your own password straight away. It's stored hashed in
  `reports/sectest.db`, and from then on only it works: `SECTEST_PASSWORD` stays set but no
  longer signs in. Change it under *Scope & settings*; that signs out every other browser.
* Sessions end after 12 hours unused, after 7 days in any case, and when the dashboard
  restarts. Wrong passwords are limited: 5 in 15 minutes from one address, and 20 in 15 minutes
  from everyone together. Past a limit, sign-in is refused until the oldest of those failures is
  15 minutes old, so tries come back one at a time rather than after a fixed lockout. Behind a
  reverse proxy every visitor shares the proxy's address, so someone guessing there slows you down too.
* The session cookie is only marked `Secure` when the dashboard itself serves HTTPS. Passwords
  are readable on plain HTTP: put it behind your TLS reverse proxy, and don't expose it to the
  internet.
* Forgot the password? Stop the dashboard, run
  `sqlite3 reports/sectest.db "DELETE FROM settings WHERE key='auth'"`, start it again and sign
  in with `SECTEST_PASSWORD`.
* Scope is read-only in the browser. Edit `config.yaml` and reload the page.
* The overview lists the public DNS names that point at your network (your WAN IP, a
  `subdomains.proxy_ips` address or a LAN host), from the latest subdomain scan of each domain.
  Names hosted elsewhere are only counted.
* A finding is only marked fixed when a scan looked at that exact target again. A host
  that was switched off, or a port outside the scanned range, stays open.
* Grades: A nothing high, at most 2 medium. B 3 or more medium. C 1-2 high. D 3 or more
  high, or 1 critical. F 2 or more critical, or 1 critical facing the internet.
* Each scan step is logged: targets, live hosts, open ports, progress every 15 seconds,
  new findings and a summary. Follow it with `docker compose logs -f`.
* Scheduled scans need the app running. Set `alerts.webhook_url` (an ntfy topic URL
  works) to hear about new high or critical findings.

## About the traffic capture

`scan traffic` runs tcpdump for `traffic.duration` seconds and reads its output in memory. The
dashboard's **Traffic** page shows the latest capture: volume over time with spikes and the device
behind each one, how much was encrypted, which devices talked most and to whom, which DNS servers each
one used, and internet destinations not seen in earlier captures. It is not ticked by default on the
scan page, and `scan all` leaves it out, because it takes minutes.

* **Scope.** Listening sends nothing, but it reads the whole segment, so every IPv4 network on the
  interface must be inside `scope.networks` or the capture is refused. Only in-scope devices are reported.
* **What it keeps.** Packets are decoded in memory and dropped. Findings never hold a password, username
  or URL: a plaintext login is recorded as its method, server, port and client. The summary does keep
  which hostnames (from DNS answers, TLS server names and HTTP Host headers) each device contacted, and
  it stays in `reports/sectest.db` with the run history.
* **What it can see.** On a switched network one machine only sees its own traffic plus broadcasts and
  multicast (enough for LLMNR, NetBIOS, DHCP and ARP checks). To see every device, have a managed switch
  mirror the router's port to the machine running sectest. The page says when a capture only saw its own
  traffic. On Docker Desktop it only sees the container's own traffic.
* **When findings close.** A passive check can't prove a problem is gone just because it didn't happen
  during five minutes, so each one closes only on positive evidence: a plaintext login when that port is
  seen speaking TLS; DNS bypass and LLMNR when the device made at least 5 lookups, all of them fine;
  risky outbound after 20 internet connections with none risky; ARP conflicts when one MAC answers; rogue
  DHCP when DHCP was answered and that server stayed quiet. Otherwise mark it expected or snooze it.
* In the container only tcpdump has the raw-socket capability, as with nmap. Running it locally needs
  tcpdump and permission to capture (root, or on macOS access to `/dev/bpf*`).

## Local development

```bash
python3.15 -m venv .venv && . .venv/bin/activate   # same Python as the Docker image
pip install -e '.[dev]'                            # or, with uv: uv sync --extra dev
pytest
sectest -c config.yaml scan lan     # needs nmap installed locally
```

Keep the venv's Python and the `FROM python:…` line in the `Dockerfile` on the same
version. The image installs the exact versions in `uv.lock`; after changing the dependencies in
`pyproject.toml`, run `uv lock` (or, without uv installed,
`docker run --rm -v "$PWD":/src -w /src --entrypoint sh python:3.15.3-slim-trixie -c 'pip install uv==0.14.0 && uv lock'`)
and commit the lockfile. Your local nmap (e.g. from Homebrew) may be newer than the one in the image,
so if a local scan and a container scan disagree, check that first.

## About the external scan

Scanning your own public IP from inside the LAN goes through your router's NAT
hairpin (or gets answered by the router itself), so the result can differ from
what a real outsider sees. The Shodan InternetDB lookup is an independent outside
view that needs no API key.

For a true outside view, run a one-off scan from a cheap VPS or a laptop on a phone
hotspot. **Don't run the dashboard there:** on a VPS it would face the internet, protected
only by a password sent over plain HTTP. Run the scanner on its own instead:

```bash
docker build -t homelab-sectest .
docker run --rm --cap-add NET_RAW \
  -v ./config.yaml:/config/config.yaml:ro -v ./reports:/reports \
  homelab-sectest scan external
```

In that config, set `external.public_ip` to your home address. `auto` would find the
VPS's own address, which the scope check would then refuse.

## Layout

```
src/sectest/
  cli.py            command line
  scope.py          allowlist guardrail
  findings.py       Finding / ScanResult / Severity
  report.py         JSON report + console summary
  store.py          SQLite history, finding states, grade
  engine.py         background scans, re-test, schedule
  targets.py        sorts targets by scanner, refuses out-of-scope ones
  guidance.py       why each finding matters and how to fix it
  monitor.py        progress and stop for running scanners
  web/              dashboard API (app.py) and page (static/, no build step)
  scanners/
    nmap.py         nmap command builder, runner, XML parser
    rules.py        port rules -> findings
    lan.py          LAN scanner
    external.py     public-IP scanner + InternetDB
    subdomains.py   crt.sh + DNS brute force + classification
    traffic.py      tcpdump capture, analysis and traffic findings
    packets.py      pcap stream and packet decoding
  netif.py          interface addresses and default route (for the capture's scope check)
```
