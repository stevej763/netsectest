"""Subdomain enumeration from Certificate Transparency (crt.sh) and DNS brute force,
then classification of what each name resolves to."""
from __future__ import annotations

import ipaddress
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path

import dns.exception
import dns.resolver
import httpx

from ..findings import Finding, ScanResult, Severity
from ..monitor import Monitor
from ..scope import Scope

CRTSH = "https://crt.sh/"
CRTSH_RETRY_DELAYS = (3, 10)  # crt.sh is often overloaded; tests patch this to zeros

DEFAULT_WORDLIST = """
www mail vpn wg wireguard openvpn proxy npm traefik caddy nginx pihole pi-hole dns adguard
home homeassistant ha hass nas truenas unraid omv synology plex jellyfin emby media sonarr
radarr lidarr prowlarr bazarr overseerr jellyseerr qbittorrent transmission deluge sabnzbd
nzbget nextcloud cloud files immich photos photoprism paperless vault vaultwarden bitwarden
gitea git gitlab forgejo jenkins drone ci portainer docker k8s kube grafana prometheus
influx uptime status kuma monitor netdata dashboard dash homer heimdall homepage organizr
auth sso authelia authentik keycloak ldap admin router unifi opnsense pfsense firewall
proxmox pve esxi ipmi idrac ilo cam camera frigate nvr zoneminder octoprint printer
calibre books audiobookshelf navidrome music bookstack wiki outline notes code vscode
dev test staging api backup minio s3 db mqtt node-red nodered zigbee esphome
""".split()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------- crt.sh
def parse_crtsh(entries: list[dict], domain: str) -> tuple[set[str], set[str]]:
    """Returns (names, wildcard_bases)."""
    names, wildcards = set(), set()
    domain = domain.lower().strip(".")
    for e in entries:
        for raw in str(e.get("name_value", "")).splitlines():
            n = raw.strip().lower().rstrip(".")
            if not n or " " in n or "@" in n:
                continue
            if n.startswith("*."):
                n = n[2:]
                wildcards.add(n)
            if n == domain or n.endswith("." + domain):
                names.add(n)
    return names, wildcards


def crtsh(client: httpx.Client, domain: str) -> list[dict]:
    """Raises on failure. crt.sh answers 404 both when it has no certificates for a domain and
    when it is overloaded, so a 404 can't be read as "no names": it is retried like a 5xx."""
    for delay in (*CRTSH_RETRY_DELAYS, None):
        try:
            r = client.get(CRTSH, params={"q": f"%.{domain}", "output": "json"}, timeout=60)
            r.raise_for_status()
            return r.json()
        except httpx.HTTPStatusError as e:
            if delay is None or not (e.response.status_code == 404 or e.response.status_code >= 500):
                raise
        except httpx.TransportError:
            if delay is None:
                raise
        time.sleep(delay)
    raise AssertionError("unreachable")


# ---------------------------------------------------------------- DNS
def make_resolver(nameservers: list[str] | None = None) -> dns.resolver.Resolver:
    r = dns.resolver.Resolver()
    if nameservers:
        r.nameservers = nameservers
    r.lifetime = 5
    return r


def resolve(res: dns.resolver.Resolver, name: str) -> dict:
    """Returns {"a": [...], "cname": [...], "status": "ok"|"nxdomain"|"noanswer"|"error"}."""
    out: dict = {"a": [], "cname": [], "status": "ok"}
    try:
        ans = res.resolve(name, "A")
        for rr in ans.response.answer:
            for item in rr:
                if item.rdtype == dns.rdatatype.CNAME:
                    out["cname"].append(str(item.target).rstrip("."))
                elif item.rdtype == dns.rdatatype.A:
                    out["a"].append(item.address)
    except dns.resolver.NXDOMAIN:
        out["status"] = "nxdomain"
        # dangling CNAME check: does the name itself have a CNAME pointing nowhere?
        try:
            c = res.resolve(name, "CNAME")
            out["cname"] = [str(x.target).rstrip(".") for x in c]
            out["status"] = "dangling_cname"
        except dns.exception.DNSException:
            pass
    except dns.resolver.NoAnswer:
        out["status"] = "noanswer"
    except dns.exception.DNSException as e:
        out["status"] = f"error: {type(e).__name__}"
    try:
        out["aaaa"] = [r.address for r in res.resolve(name, "AAAA")]
    except dns.exception.DNSException:
        out["aaaa"] = []
    return out


def wildcard_ips(res: dns.resolver.Resolver, domain: str) -> set[str]:
    probe = f"{secrets.token_hex(8)}.{domain}"
    r = resolve(res, probe)
    return set(r["a"]) if r["status"] == "ok" else set()


def classify(name: str, rec: dict, proxy_ips: set[str], from_ct: bool) -> list[Finding]:
    out: list[Finding] = []
    ips = rec["a"] + rec.get("aaaa", [])
    if rec["status"] == "dangling_cname":
        out.append(Finding("subdomains.dangling_cname", Severity.HIGH, name,
                           "CNAME points at a name that does not exist",
                           "Possible subdomain takeover: if the target is a cloud service someone else "
                           "can claim, they can serve content on your domain. Remove the record.",
                           {"cname": rec["cname"]}))
        return out
    if rec["status"] != "ok":
        if from_ct:
            out.append(Finding("subdomains.stale_ct_name", Severity.INFO, name,
                               "Name appears in certificate logs but does not resolve",
                               "Old service, or an internal-only name. Certificate logs are public, so "
                               "the name itself is disclosed.", {"status": rec["status"]}))
        return out
    private = [ip for ip in ips if not ipaddress.ip_address(ip).is_global]
    if private:
        out.append(Finding("subdomains.private_ip_in_public_dns", Severity.LOW, name,
                           "Public DNS returns a private/internal address",
                           "Leaks your internal addressing and can enable DNS-rebinding style attacks.",
                           {"ips": private}))
    if proxy_ips:
        bypass = [ip for ip in ips if ip not in proxy_ips and ipaddress.ip_address(ip).is_global]
        if bypass:
            out.append(Finding("subdomains.not_via_proxy", Severity.MEDIUM, name,
                               "Resolves to a public IP that is not your reverse proxy",
                               "Traffic to this name skips the proxy (and any auth/WAF on it). Check it "
                               "is intended, e.g. a VPN endpoint or a third-party host.",
                               {"ips": bypass, "proxy_ips": sorted(proxy_ips)}))
    out.append(Finding("subdomains.found", Severity.INFO, name, "Subdomain resolves",
                       "", {"a": rec["a"], "aaaa": rec.get("aaaa", []), "cname": rec["cname"],
                            "source": "ct" if from_ct else "bruteforce"}))
    return out


def run(cfg: dict, scope: Scope, client: httpx.Client | None = None,
        resolver: dns.resolver.Resolver | None = None, monitor: Monitor | None = None) -> ScanResult:
    monitor = monitor or Monitor()
    sub = cfg.get("subdomains") or {}
    domains = [scope.require(d) for d in sub.get("domains") or scope.domains]
    if not domains:
        raise ValueError("no domains configured for subdomain enumeration")
    client = client or httpx.Client(headers={"User-Agent": "homelab-sectest"})
    resolver = resolver or make_resolver(sub.get("nameservers"))
    proxy_ips = {str(i) for i in sub.get("proxy_ips") or []}
    words = DEFAULT_WORDLIST
    if sub.get("wordlist"):
        words = [w.strip() for w in Path(sub["wordlist"]).read_text().splitlines() if w.strip()]

    res = ScanResult("subdomains", _now(), "")
    res.data["domains"] = {}
    for i, domain in enumerate(domains):
        stage = monitor.stage(i / len(domains), (i + 1) / len(domains))
        stage.progress(0, f"certificate logs for {domain}")
        ct_names: set[str] = set()
        wildcards: set[str] = set()
        ct_failed = False
        if sub.get("use_crtsh", True):
            try:
                monitor.log(f"looking up {domain} in certificate logs (crt.sh)")
                ct_names, wildcards = parse_crtsh(crtsh(client, domain), domain)
                monitor.log(f"certificate logs list {len(ct_names)} names")
            except (httpx.HTTPError, ValueError) as e:
                ct_failed = True
                hint = (" (crt.sh also answers 404 when it has no certificates for a domain)"
                        if isinstance(e, httpx.HTTPStatusError) and e.response.status_code == 404 else "")
                res.errors.append(f"crt.sh lookup for {domain} failed: {e}{hint}")
        wc_ips = wildcard_ips(resolver, domain)
        names = {n: True for n in ct_names}
        # names to look at explicitly (used to re-test one finding)
        names.update({n: True for n in sub.get("names") or [] if n == domain or n.endswith("." + domain)})
        if sub.get("bruteforce", True):
            for w in words:
                names.setdefault(f"{w}.{domain}", False)
        names.setdefault(domain, domain in ct_names)

        monitor.log(f"checking DNS for {len(names)} names under {domain}")
        records = {}
        checked = [f"*.{domain}"]  # names we got a definite answer for
        for n, (name, from_ct) in enumerate(sorted(names.items())):
            stage.check()
            stage.progress(n / len(names), f"DNS {n}/{len(names)}")
            rec = resolve(resolver, name)
            wildcard_only = wc_ips and rec["status"] == "ok" and set(rec["a"]) <= wc_ips
            # Without the certificate logs we can't tell whether a name that is gone or only hits
            # the wildcard came from them, and so whether a stale_ct_name finding still holds.
            depends_on_ct = ct_failed and not from_ct and (rec["status"] != "ok" or wildcard_only)
            if not rec["status"].startswith("error") and not depends_on_ct:
                checked.append(name)
            # with wildcard DNS, brute-forced names that only hit the wildcard are noise
            if not from_ct and wildcard_only:
                continue
            if not from_ct and rec["status"] != "ok" and rec["status"] != "dangling_cname":
                continue
            records[name] = rec
            answer = ", ".join(rec["a"] + rec.get("aaaa", [])) if rec["status"] == "ok" else rec["status"]
            monitor.log(f"{name} -> {answer}")
            res.findings += classify(name, rec, proxy_ips, from_ct)
        if wc_ips:
            res.findings.append(Finding("subdomains.wildcard_dns", Severity.INFO, f"*.{domain}",
                                        "Wildcard DNS is enabled", "Every name resolves; brute-force "
                                        "results matching the wildcard were dropped.", {"ips": sorted(wc_ips)}))
        res.data["domains"][domain] = {"ct_wildcard_certs": sorted(wildcards), "records": records, "checked": checked}
    res.finished = _now()
    return res
