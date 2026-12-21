"""LAN inventory: host discovery, then port + service version scan of live hosts."""
from __future__ import annotations

from datetime import datetime, timezone

from ..findings import ScanResult
from ..scope import Scope
from . import nmap
from .rules import lan_findings


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def run(cfg: dict, scope: Scope) -> ScanResult:
    lan = cfg.get("lan") or {}
    targets = [scope.require(str(t)) for t in lan.get("targets") or []]
    if not targets:
        raise ValueError("lan.targets is empty")
    res = ScanResult("lan", _now(), "")
    extra = lan.get("extra_args") or []

    # 1. discovery
    live, cmd = nmap.scan(targets, ping_only=True, extra_args=extra)
    up = [h for h in live if h.state == "up" and scope.ip_allowed(h.address)]
    res.data["discovery_command"] = " ".join(cmd)
    res.data["live_hosts"] = len(up)

    # 2. ports + versions on live hosts only
    hosts: list[nmap.Host] = []
    if up:
        hosts, cmd = nmap.scan([h.address for h in up], ports=lan.get("ports", "top:1000"),
                               service_versions=lan.get("service_versions", True), extra_args=extra)
        res.data["port_scan_command"] = " ".join(cmd)
        # carry MAC/vendor from discovery (only visible to ARP on the same L2 segment)
        meta = {h.address: h for h in up}
        for h in hosts:
            m = meta.get(h.address)
            if m and not h.mac:
                h.mac, h.vendor = m.mac, m.vendor
    res.data["hosts"] = [h.to_dict() for h in hosts]
    res.findings = lan_findings(hosts)
    res.finished = _now()
    return res
