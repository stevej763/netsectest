"""Sorts user-supplied targets into the scanner that handles them, refusing anything out of scope."""
from __future__ import annotations

import ipaddress

from .scope import Scope

MAX_TARGETS = 64


def _nets(values) -> list:
    return [ipaddress.ip_network(str(v), strict=False) for v in values or []]


def classify(cfg: dict, scope: Scope, raw: str) -> dict:
    """{"target", "ok", "kind": lan|external|subdomains|None, "note"}"""
    raw = raw.strip()

    def refused(note: str) -> dict:
        return {"target": raw, "ok": False, "kind": None, "note": note}

    try:
        net = ipaddress.ip_network(raw, strict=False)
    except ValueError:
        name = raw.lower().strip(".")
        if not scope.domain_allowed(name):
            return refused("Not on your allowlist, will be skipped.")
        return {"target": name, "ok": True, "kind": "subdomains", "note": "+ subdomains"}
    if not scope.network_allowed(str(net)):
        return refused("Not on your allowlist, will be skipped.")
    single = net.num_addresses == 1
    text = str(net.network_address) if single else str(net)
    if any(net.version == n.version and net.subnet_of(n) for n in _nets(cfg["scope"].get("public_ips"))):
        if not single:
            return refused("List public addresses one at a time.")
        return {"target": text, "ok": True, "kind": "external", "note": "your WAN IP"}
    hosts = net.num_addresses - (2 if net.version == 4 and net.prefixlen < 31 else 0)
    return {"target": text, "ok": True, "kind": "lan", "note": f"{hosts} host{'' if hosts == 1 else 's'}"}


def classify_all(cfg: dict, scope: Scope, raws: list[str]) -> list[dict]:
    seen: dict[str, dict] = {}
    for raw in raws:
        if raw.strip():
            c = classify(cfg, scope, raw)
            seen.setdefault(c["target"], c)
    if len(seen) > MAX_TARGETS:
        raise ValueError(f"too many targets (limit {MAX_TARGETS})")
    return list(seen.values())


def defaults(cfg: dict, scope: Scope) -> list[str]:
    lan = [str(t) for t in (cfg.get("lan") or {}).get("targets") or []]
    ip = str((cfg.get("external") or {}).get("public_ip") or "auto")
    public = [str(p) for p in cfg["scope"].get("public_ips") or []] if ip == "auto" else [ip]
    domains = list((cfg.get("subdomains") or {}).get("domains") or scope.domains)
    return [c["target"] for c in classify_all(cfg, scope, lan + public + domains) if c["ok"]]
