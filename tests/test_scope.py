import pytest

from sectest.scope import OutOfScopeError, Scope

S = Scope.from_config({"networks": ["192.168.1.0/24"], "public_ips": ["203.0.113.10"], "domains": ["example.com"]})


@pytest.mark.parametrize("t,ok", [
    ("192.168.1.5", True), ("192.168.2.5", False), ("203.0.113.10", True), ("203.0.113.11", False),
    ("192.168.1.0/25", True), ("192.168.0.0/16", False), ("example.com", True), ("a.b.example.com", True),
    ("badexample.com", False), ("example.com.evil.org", False), ("8.8.8.8", False), ("EXAMPLE.COM.", True),
])
def test_allowed(t, ok):
    assert S.allowed(t) is ok


def test_require_raises():
    with pytest.raises(OutOfScopeError):
        S.require("10.0.0.1")


def test_empty_scope_rejected():
    with pytest.raises(ValueError):
        Scope.from_config({})


def test_hostname_must_resolve_in_scope(monkeypatch):
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p: [(0, 0, 0, "", ("8.8.8.8", 0))])
    with pytest.raises(OutOfScopeError):
        S.require_host_resolves_in_scope("www.example.com")
