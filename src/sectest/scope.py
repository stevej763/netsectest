"""Scope allowlist. Every scanner must call Scope.require() before touching a target."""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field

IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network


class OutOfScopeError(Exception):
    pass


@dataclass
class Scope:
    networks: list[IPNet] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)

    @classmethod
    def from_config(cls, cfg: dict) -> "Scope":
        nets: list[IPNet] = []
        for raw in (cfg.get("networks") or []) + (cfg.get("public_ips") or []):
            nets.append(ipaddress.ip_network(str(raw), strict=False))
        domains = [d.lower().strip(".") for d in (cfg.get("domains") or [])]
        if not nets and not domains:
            raise ValueError("scope is empty: add networks, public_ips or domains to config")
        return cls(nets, domains)

    # --- checks -----------------------------------------------------------
    def ip_allowed(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        return any(addr in n for n in self.networks)

    def network_allowed(self, net: str) -> bool:
        target = ipaddress.ip_network(net, strict=False)
        return any(
            target.version == n.version and target.subnet_of(n)  # type: ignore[arg-type]
            for n in self.networks
        )

    def domain_allowed(self, name: str) -> bool:
        name = name.lower().strip(".")
        return any(name == d or name.endswith("." + d) for d in self.domains)

    def allowed(self, target: str) -> bool:
        """Accepts an IP, a CIDR, or a hostname."""
        target = target.strip()
        try:
            if "/" in target:
                return self.network_allowed(target)
            return self.ip_allowed(target)
        except ValueError:
            return self.domain_allowed(target)

    def require(self, target: str) -> str:
        if not self.allowed(target):
            raise OutOfScopeError(f"{target!r} is outside the configured scope; refusing to scan it")
        return target

    def require_host_resolves_in_scope(self, host: str) -> list[str]:
        """For active scans of a hostname: the name AND every IP it resolves to
        must be in scope, so a DNS record pointing at someone else's box can't
        drag the scanner there."""
        self.require(host)
        ips = sorted({ai[4][0] for ai in socket.getaddrinfo(host, None)})
        bad = [ip for ip in ips if not self.ip_allowed(ip)]
        if bad:
            raise OutOfScopeError(f"{host} resolves to out-of-scope address(es) {bad}")
        return ips
