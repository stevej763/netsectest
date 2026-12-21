from pathlib import Path

import pytest

from sectest.findings import Severity
from sectest.scanners import nmap
from sectest.scanners.rules import external_findings, lan_findings

XML = (Path(__file__).parent / "fixtures" / "nmap_sample.xml").read_text()


def test_parse():
    hosts = nmap.parse_xml(XML)
    assert [h.address for h in hosts] == ["192.168.1.10", "203.0.113.10"]
    h = hosts[0]
    assert h.mac == "AA:BB:CC:DD:EE:FF" and h.vendor == "Raspberry Pi" and h.hostnames == ["pihole.lan"]
    ssh = h.ports[0]
    assert (ssh.port, ssh.service, ssh.banner) == (22, "ssh", "OpenSSH 9.2p1")
    assert h.ports[3].tunnel == "ssl"


def test_build_command_blocks_scripts():
    with pytest.raises(ValueError):
        nmap.build_command(["192.168.1.1"], extra_args=["--script=vuln"])
    with pytest.raises(ValueError):
        nmap.build_command(["192.168.1.1"], extra_args=["-A"])


def test_build_command_ports():
    cmd = nmap.build_command(["192.168.1.1"], ports="top:100")
    assert "--top-ports" in cmd and "100" in cmd and cmd[-1] == "192.168.1.1"
    assert "22,80" in nmap.build_command(["x"], ports=[22, 80])
    assert "-sn" in nmap.build_command(["x"], ping_only=True)


def test_lan_findings():
    f = lan_findings(nmap.parse_xml(XML)[:1])
    by = {(x.check, x.target): x for x in f}
    assert by[("lan.risky_port", "192.168.1.10:2375/tcp")].severity == Severity.CRITICAL
    assert by[("lan.risky_port", "192.168.1.10:23/tcp")].severity == Severity.HIGH
    assert ("lan.plaintext_http", "192.168.1.10:80/tcp") in by
    assert ("lan.plaintext_http", "192.168.1.10:443/tcp") not in by  # TLS
    assert not any("8443" in x.target for x in f)  # closed


def test_external_findings():
    f = external_findings(nmap.parse_xml(XML)[1:], expected_open={443})
    sev = {x.target: x.severity for x in f}
    assert sev["203.0.113.10:443/tcp"] == Severity.INFO
    assert sev["203.0.113.10:8080/tcp"] == Severity.HIGH
    assert sev["203.0.113.10:6379/tcp"] == Severity.CRITICAL


def test_top_ports_scan_always_includes_risky_ports(monkeypatch):
    ran = []
    monkeypatch.setattr(nmap.shutil, "which", lambda _: "/usr/bin/nmap")
    monkeypatch.setattr(nmap, "top_ports", lambda n: "22,80-90")
    monkeypatch.setattr(nmap, "run", lambda cmd, **kw: ran.append(cmd) or XML)
    nmap.scan_with_ports(["192.168.1.1"], always={6379, 81}, ports="top:100")
    assert "22,80-90,6379" in ran[0] and "--top-ports" not in ran[0]
