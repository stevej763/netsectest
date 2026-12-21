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

Later phases (planned): TLS/header checks, reverse-proxy bypass tests, default
credentials and CVE lookups, Pi-hole/DNS and VPN checks, passive traffic capture,
and a web dashboard with scheduled runs and diffs.

## Guardrails

* **Scope allowlist.** Every target (IP, CIDR, domain, auto-detected public IP)
  is checked against `scope` in `config.yaml` before anything is sent. Out of
  scope means the run is refused (exit code 3).
* **Non-destructive.** nmap NSE scripts, `-A`, UDP scans and target-list files
  are blocked in `extra_args`. Scans are TCP connect/SYN plus version detection.
* Only scan networks and hosts you own.

## Quick start (Docker)

```bash
cp config.example.yaml config.yaml   # edit scope, targets, domains
docker compose build
docker compose run --rm sectest scan lan
docker compose run --rm sectest scan all
docker compose run --rm sectest scope check 192.168.1.20
```

The container uses `network_mode: host` and `NET_RAW`/`NET_ADMIN` so nmap can
see the real LAN (ARP discovery, MAC vendors, SYN scans). Reports are written to
`./reports/scan-<timestamp>.json` and `./reports/latest.json`. In Docker, set
`report.dir: /reports`.

Useful flags: `--min-severity info` to show everything, `--fail-on high` to exit
2 when anything high or worse is found (handy for cron or CI).

## Local development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest
sectest -c config.yaml scan lan     # needs nmap installed locally
```

## About the external scan

Scanning your own public IP from inside the LAN goes through your router's NAT
hairpin (or gets answered by the router itself), so the result can differ from
what a real outsider sees. For a true outside view, run the same container on a
cheap VPS or a laptop on a phone hotspot. The Shodan InternetDB lookup is an
independent outside view that needs no API key.

## Layout

```
src/sectest/
  cli.py            command line
  scope.py          allowlist guardrail
  findings.py       Finding / ScanResult / Severity
  report.py         JSON report + console summary
  scanners/
    nmap.py         nmap command builder, runner, XML parser
    rules.py        port rules -> findings
    lan.py          LAN scanner
    external.py     public-IP scanner + InternetDB
    subdomains.py   crt.sh + DNS brute force + classification
```
