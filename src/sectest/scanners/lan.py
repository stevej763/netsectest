"""LAN inventory: host discovery, then port + service version scan of live hosts."""
from __future__ import annotations

import ipaddress
import socket
from datetime import datetime, timezone

from ..findings import ScanResult
from ..monitor import Monitor
from ..scope import Scope
from . import nmap
from .rules import ALWAYS_PORTS, lan_findings


def _implausible(targets: list[str], up: list[nmap.Host]) -> bool:
    """Nearly every address in a sizeable range answering means something is answering on their behalf."""
    for t in targets:
        try:
            net = ipaddress.ip_network(t, strict=False)
        except ValueError:
            continue  # a hostname
        live = sum(ipaddress.ip_address(h.address) in net for h in up)
        if net.num_addresses >= 32 and live >= 0.9 * (net.num_addresses - 2):
            return True
    return False


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _in_scope(scope: Scope, target: str) -> list[str]:
    """An IP or CIDR is checked as given. A hostname is resolved here and every address it has must be in
    scope; nmap then gets the addresses, so it can't resolve the name again to somewhere else."""
    try:
        ipaddress.ip_network(target, strict=False)
    except ValueError:
        try:
            return scope.require_host_resolves_in_scope(target)
        except socket.gaierror as e:
            raise ValueError(f"lan target {target!r} does not resolve: {e}") from None
    return [scope.require(target)]


def run(cfg: dict, scope: Scope, monitor: Monitor | None = None) -> ScanResult:
    monitor = monitor or Monitor()
    lan = cfg.get("lan") or {}
    targets = list(dict.fromkeys(a for t in lan.get("targets") or [] for a in _in_scope(scope, str(t))))
    if not targets:
        raise ValueError("lan.targets is empty")
    res = ScanResult("lan", _now(), "")
    extra = lan.get("extra_args") or []
    timeout = int(lan.get("timeout") or 3600)

    # 1. discovery
    def discover(args: list[str], start: float, end: float) -> tuple[list[nmap.Host], list[str]]:
        live, cmd = nmap.scan(targets, ping_only=True, extra_args=args, timeout=timeout, monitor=monitor.stage(start, end))
        return [h for h in live if h.state == "up" and scope.ip_allowed(h.address)], cmd

    up, cmd = discover(extra, 0.0, 0.05)
    if _implausible(targets, up):
        # NAT (Docker Desktop, some VPNs) can answer TCP probes for addresses nobody uses; real pings may get through
        monitor.log(f"{len(up)} addresses answered, which is not plausible. Trying again with ping only.")
        up, cmd = discover([*extra, "-PE"], 0.05, 0.1)
        if _implausible(targets, up):
            raise RuntimeError(
                f"{len(up)} addresses answered, so something between this scanner and your LAN is answering for "
                "devices that don't exist. Docker Desktop does this. Run sectest on a Linux machine on the LAN, "
                "or list single addresses as targets.")
    res.data["discovery_command"] = " ".join(cmd)
    res.data["live_hosts"] = len(up)
    monitor.log(f"{len(up)} live host{'' if len(up) == 1 else 's'} found")
    for h in up:
        monitor.log("  " + " ".join(filter(None, [h.address, *h.hostnames[:1], h.mac, h.vendor and f"({h.vendor})"])))

    # 2. ports + versions on live hosts only
    hosts: list[nmap.Host] = []
    if up:
        hosts, cmd, scanned = nmap.scan_with_ports(
            [h.address for h in up], always=ALWAYS_PORTS, ports=lan.get("ports", "top:1000"),
            service_versions=lan.get("service_versions", True), extra_args=extra,
            timeout=timeout, monitor=monitor.stage(0.1, 1.0))
        res.data["ports_scanned"] = scanned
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
