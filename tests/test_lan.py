import pytest

from sectest.scanners import lan, nmap
from sectest.scope import OutOfScopeError, Scope

SCOPE = Scope.from_config({"networks": ["192.168.0.0/24"]})
CFG = {"lan": {"targets": ["192.168.0.0/24"]}}
EVERYONE = [nmap.Host(f"192.168.0.{i}") for i in range(1, 255)]


def fake(monkeypatch, pings):
    monkeypatch.setattr(nmap, "scan", lambda targets, **kw: (pings["-PE" in kw["extra_args"]], ["nmap"]))
    scanned = []

    def ports(targets, **kw):
        scanned.extend(targets)
        return [nmap.Host(t) for t in targets], ["nmap"], "22"
    monkeypatch.setattr(nmap, "scan_with_ports", ports)
    return scanned


def test_phantom_hosts_are_dropped_by_a_ping_only_retry(monkeypatch):
    scanned = fake(monkeypatch, {False: EVERYONE, True: EVERYONE[:3]})
    assert lan.run(CFG, SCOPE).data["live_hosts"] == 3
    assert scanned == ["192.168.0.1", "192.168.0.2", "192.168.0.3"]


def test_scan_fails_rather_than_scanning_phantoms(monkeypatch):
    scanned = fake(monkeypatch, {False: EVERYONE, True: EVERYONE})
    with pytest.raises(RuntimeError, match="don't exist"):
        lan.run(CFG, SCOPE)
    assert scanned == []


def test_normal_network_is_not_retried(monkeypatch):
    scanned = fake(monkeypatch, {False: EVERYONE[:40], True: []})
    lan.run(CFG, SCOPE)
    assert len(scanned) == 40


def resolves_to(monkeypatch, *ips):
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p: [(0, 0, 0, "", (ip, 0)) for ip in ips])


def hostname_scan(monkeypatch, name):
    sent = []
    monkeypatch.setattr(nmap, "scan", lambda targets, **kw: sent.append(list(targets)) or ([], ["nmap"]))
    scope = Scope.from_config({"networks": ["192.168.0.0/24"], "domains": ["home.example"]})
    lan.run({"lan": {"targets": [name]}}, scope)
    return sent


def test_hostname_target_is_scanned_by_its_in_scope_address(monkeypatch):
    resolves_to(monkeypatch, "192.168.0.7")
    assert hostname_scan(monkeypatch, "nas.home.example") == [["192.168.0.7"]]


def test_hostname_resolving_outside_scope_sends_nothing(monkeypatch):
    resolves_to(monkeypatch, "192.168.0.7", "8.8.8.8")
    with pytest.raises(OutOfScopeError):
        hostname_scan(monkeypatch, "nas.home.example")


def test_hostname_that_does_not_resolve_is_a_clear_error(monkeypatch):
    import socket

    def fail(h, p):
        raise socket.gaierror("Name or service not known")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    with pytest.raises(ValueError, match="does not resolve"):
        hostname_scan(monkeypatch, "gone.home.example")


def test_progress_does_not_reach_the_end_after_the_first_group():
    seen = []
    w = nmap._Watcher(nmap.Monitor(lambda f, label: seen.append(f)), hosts=64)
    w.feed('<taskprogress task="Service scan" time="1" percent="100.00"/>')
    for _ in range(16):
        w.feed('<host starttime="1" endtime="2">')
    w.feed('<taskbegin task="Connect Scan" time="1"/>')
    assert seen == [0.25, 0.25]
