"""Port-level rules that turn an inventory into findings."""
from __future__ import annotations

from ..findings import Finding, Severity
from .nmap import Host

# port -> (severity on LAN, reason)
RISKY_PORTS: dict[int, tuple[Severity, str]] = {
    21: (Severity.MEDIUM, "FTP sends credentials in plaintext"),
    23: (Severity.HIGH, "Telnet sends credentials in plaintext"),
    69: (Severity.MEDIUM, "TFTP has no authentication"),
    111: (Severity.LOW, "RPC portmapper exposes service info"),
    135: (Severity.LOW, "MS RPC endpoint mapper"),
    139: (Severity.MEDIUM, "NetBIOS/SMB"),
    445: (Severity.MEDIUM, "SMB file sharing"),
    1883: (Severity.MEDIUM, "MQTT is often unauthenticated and plaintext"),
    2375: (Severity.CRITICAL, "Docker API without TLS gives root on the host"),
    2376: (Severity.MEDIUM, "Docker API (TLS); make sure client certs are required"),
    3306: (Severity.MEDIUM, "MySQL/MariaDB reachable directly"),
    3389: (Severity.MEDIUM, "RDP"),
    5432: (Severity.MEDIUM, "PostgreSQL reachable directly"),
    5900: (Severity.HIGH, "VNC, often weak or no auth"),
    6379: (Severity.HIGH, "Redis, unauthenticated by default"),
    8086: (Severity.MEDIUM, "InfluxDB"),
    9000: (Severity.LOW, "Often Portainer/PHP-FPM; check what it is"),
    9200: (Severity.HIGH, "Elasticsearch, unauthenticated by default in older versions"),
    10250: (Severity.HIGH, "Kubelet API"),
    11211: (Severity.HIGH, "Memcached, unauthenticated"),
    27017: (Severity.HIGH, "MongoDB, unauthenticated by default in older versions"),
}

PLAINTEXT_WEB = {"http", "http-proxy", "http-alt"}


def lan_findings(hosts: list[Host]) -> list[Finding]:
    out: list[Finding] = []
    for h in hosts:
        for p in h.ports:
            if p.state != "open":
                continue
            tgt = f"{h.address}:{p.port}/{p.protocol}"
            if p.port in RISKY_PORTS:
                sev, why = RISKY_PORTS[p.port]
                out.append(Finding("lan.risky_port", sev, tgt, f"{p.service or 'port'} {p.port} open", why,
                                   {"banner": p.banner, "host": h.hostnames}))
            if p.service in PLAINTEXT_WEB and p.tunnel != "ssl" and p.port not in RISKY_PORTS:
                out.append(Finding("lan.plaintext_http", Severity.LOW, tgt,
                                   "Service served over plain HTTP on the LAN",
                                   "Anyone on the LAN can read logins to this service. Fine if it is "
                                   "only reached through the TLS reverse proxy, but consider binding it "
                                   "to localhost or the Docker network only.",
                                   {"banner": p.banner}))
            if not p.version and p.product == "" and p.service in ("", "unknown"):
                out.append(Finding("lan.unidentified_service", Severity.INFO, tgt,
                                   "Open port with unidentified service", "Check what is listening here.", {}))
    return out


def external_findings(hosts: list[Host], expected_open: set[int]) -> list[Finding]:
    out: list[Finding] = []
    for h in hosts:
        for p in h.ports:
            if p.state != "open":
                continue
            tgt = f"{h.address}:{p.port}/{p.protocol}"
            if p.port in expected_open:
                out.append(Finding("external.expected_open", Severity.INFO, tgt,
                                   f"Expected port {p.port} open to the internet", "", {"banner": p.banner}))
                continue
            sev = Severity.HIGH
            why = "Port is reachable from the internet but not in external.expected_open."
            if p.port in RISKY_PORTS:
                base, reason = RISKY_PORTS[p.port]
                sev = max(Severity.HIGH, Severity(min(base + 1, Severity.CRITICAL)))
                why += f" {reason}."
            out.append(Finding("external.unexpected_open", sev, tgt,
                               f"Unexpected port {p.port} ({p.service or '?'}) open to the internet",
                               why, {"banner": p.banner}))
    return out
