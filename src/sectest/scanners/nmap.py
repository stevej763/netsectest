"""Thin nmap wrapper: builds a safe command line, runs it, parses the XML."""
from __future__ import annotations

import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field

# Script categories / flags we refuse: this tool is non-destructive by default.
_FORBIDDEN = ("--script", "-sC", "-A", "--script-args", "-sU", "-iR", "-iL", "-oN", "-oG", "-oA", "-oX")


@dataclass
class Port:
    port: int
    protocol: str
    state: str
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""  # "ssl" if nmap detected TLS wrapping

    @property
    def banner(self) -> str:
        return " ".join(x for x in (self.product, self.version, self.extrainfo) if x)


@dataclass
class Host:
    address: str
    state: str = "up"
    hostnames: list[str] = field(default_factory=list)
    mac: str = ""
    vendor: str = ""
    ports: list[Port] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["ports"] = [asdict(p) for p in self.ports]
        return d


def port_args(spec: str | list | int | None) -> list[str]:
    if spec is None:
        return []
    if isinstance(spec, list):
        return ["-p", ",".join(str(p) for p in spec)]
    spec = str(spec)
    if spec.startswith("top:"):
        return ["--top-ports", str(int(spec.split(":", 1)[1]))]
    if spec == "all":
        return ["-p-"]
    return ["-p", spec]


def build_command(targets: list[str], ports=None, service_versions=True,
                  ping_only=False, extra_args: list[str] | None = None) -> list[str]:
    extra = list(extra_args or [])
    for a in extra:
        if a.split("=")[0] in _FORBIDDEN:
            raise ValueError(f"nmap argument {a!r} is not allowed (non-destructive mode)")
    cmd = ["nmap", "-oX", "-", "--noninteractive"]
    if ping_only:
        cmd += ["-sn"]
    else:
        cmd += ["-sS" if _is_root() else "-sT", "-Pn"]
        cmd += port_args(ports)
        if service_versions:
            cmd += ["-sV", "--version-intensity", "5"]
    return cmd + extra + list(targets)


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def run(cmd: list[str], timeout: int = 3600) -> str:
    if not shutil.which("nmap"):
        raise RuntimeError("nmap is not installed (it is included in the Docker image)")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(f"nmap failed ({proc.returncode}): {proc.stderr.strip()[:500]}")
    return proc.stdout


def parse_xml(xml_text: str) -> list[Host]:
    root = ET.fromstring(xml_text)
    hosts: list[Host] = []
    for h in root.findall("host"):
        status = h.find("status")
        state = status.get("state", "unknown") if status is not None else "unknown"
        addr, mac, vendor = "", "", ""
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr", "")
            elif a.get("addrtype") == "mac":
                mac, vendor = a.get("addr", ""), a.get("vendor", "")
        names = [n.get("name", "") for n in h.findall("hostnames/hostname") if n.get("name")]
        ports: list[Port] = []
        for p in h.findall("ports/port"):
            st = p.find("state")
            svc = p.find("service")
            ports.append(Port(
                port=int(p.get("portid", 0)),
                protocol=p.get("protocol", "tcp"),
                state=st.get("state", "") if st is not None else "",
                service=svc.get("name", "") if svc is not None else "",
                product=svc.get("product", "") if svc is not None else "",
                version=svc.get("version", "") if svc is not None else "",
                extrainfo=svc.get("extrainfo", "") if svc is not None else "",
                tunnel=svc.get("tunnel", "") if svc is not None else "",
            ))
        hosts.append(Host(addr, state, names, mac, vendor, ports))
    return hosts


def scan(targets: list[str], **kw) -> tuple[list[Host], list[str]]:
    timeout = kw.pop("timeout", 3600)
    cmd = build_command(targets, **kw)
    return parse_xml(run(cmd, timeout=timeout)), cmd
