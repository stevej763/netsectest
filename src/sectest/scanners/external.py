"""External exposure: what the internet can reach on your public IP.

Caveat: scanning your own public IP from inside the LAN goes through NAT
hairpinning (or not at all), so results can differ from what a real outsider
sees. For a true outside view, run this container on a VPS or a phone hotspot.
Shodan InternetDB is also queried as an independent outside view.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone

import httpx

from ..findings import Finding, ScanResult, Severity
from ..monitor import Monitor
from ..scope import OutOfScopeError, Scope
from . import nmap
from .rules import ALWAYS_PORTS, external_findings

IP_ECHO = "https://api.ipify.org"
INTERNETDB = "https://internetdb.shodan.io/{ip}"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def detect_public_ip(client: httpx.Client) -> str:
    ip = client.get(IP_ECHO, timeout=10).text.strip()
    ipaddress.ip_address(ip)  # validate
    return ip


def internetdb(client: httpx.Client, ip: str) -> dict | None:
    r = client.get(INTERNETDB.format(ip=ip), timeout=15)
    if r.status_code == 404:
        return None  # nothing known about this IP: good
    r.raise_for_status()
    return r.json()


def internetdb_findings(ip: str, info: dict | None, expected_open: set[int]) -> list[Finding]:
    if not info:
        return [Finding("external.internetdb", Severity.INFO, ip, "Shodan has no record of this IP", "", {})]
    out: list[Finding] = []
    unexpected = sorted(set(info.get("ports") or []) - expected_open)
    if unexpected:
        out.append(Finding("external.internetdb_ports", Severity.HIGH, ip,
                           f"Shodan has seen unexpected open ports: {unexpected}",
                           "These were visible to internet-wide scanners at some point. Check they are closed now.",
                           {"ports": info.get("ports"), "hostnames": info.get("hostnames")}))
    if info.get("vulns"):
        out.append(Finding("external.internetdb_vulns", Severity.HIGH, ip,
                           f"Shodan associates {len(info['vulns'])} CVE(s) with this IP",
                           "Based on banners Shodan collected; verify the versions you run.",
                           {"vulns": info["vulns"][:50], "cpes": info.get("cpes")}))
    out.append(Finding("external.internetdb", Severity.INFO, ip, "Shodan InternetDB record", "", info))
    return out


def run(cfg: dict, scope: Scope, client: httpx.Client | None = None,
        monitor: Monitor | None = None) -> ScanResult:
    monitor = monitor or Monitor()
    ext = cfg.get("external") or {}
    expected = {int(p) for p in ext.get("expected_open") or []}
    res = ScanResult("external", _now(), "")
    client = client or httpx.Client(headers={"User-Agent": "homelab-sectest"})

    ip = str(ext.get("public_ip") or "auto")
    if ip == "auto":
        ip = detect_public_ip(client)
        monitor.log(f"your public IP is {ip}")
        res.data["public_ip_detected"] = ip
    scope.require(ip)  # auto-detected IP must still be on the allowlist
    # the dashboard narrows a run to the IPs the user listed; a changed WAN address must not slip past that
    only = ext.get("only_ips")
    if only is not None and ip not in only:
        raise OutOfScopeError(f"your public IP is now {ip}, which is not one of this scan's targets {sorted(only)}")
    res.data["public_ip"] = ip

    if ext.get("port_scan", True):
        hosts, cmd, scanned = nmap.scan_with_ports(
            [ip], always=ALWAYS_PORTS, ports=ext.get("ports", "top:1000"), service_versions=True,
            extra_args=ext.get("extra_args") or [], timeout=int(ext.get("timeout") or 3600), monitor=monitor)
        res.data["port_scan_command"] = " ".join(cmd)
        res.data["ports_scanned"] = scanned
        res.data["hosts"] = [h.to_dict() for h in hosts]
        res.data["note"] = ("Scanned from wherever this container runs. From inside the LAN this "
                            "relies on NAT hairpinning and may not match a real outside view.")
        res.findings = external_findings(hosts, expected)

    if ext.get("use_internetdb", True):
        try:
            monitor.log("asking Shodan InternetDB what it knows about this IP")
            info = internetdb(client, ip)
            monitor.log(f"Shodan has seen ports {info.get('ports')}" if info else "Shodan has no record of this IP")
            res.findings += internetdb_findings(ip, info, expected)
            res.data["internetdb_checked"] = True
        except httpx.HTTPError as e:
            res.errors.append(f"internetdb lookup failed: {e}")
    res.finished = _now()
    return res
