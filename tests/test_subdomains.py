import httpx
import pytest

from sectest.findings import Severity
from sectest.scanners.external import internetdb_findings
from sectest import store
from sectest.scanners import subdomains
from sectest.scanners.subdomains import classify, crtsh, parse_crtsh
from sectest.scope import Scope


def test_parse_crtsh():
    entries = [
        {"name_value": "example.com\nwww.example.com"},
        {"name_value": "*.example.com"},
        {"name_value": "jellyfin.example.com\nevil.org\nWWW.EXAMPLE.COM"},
    ]
    names, wild = parse_crtsh(entries, "example.com")
    assert names == {"example.com", "www.example.com", "jellyfin.example.com"}
    assert wild == {"example.com"}


@pytest.fixture(autouse=True)
def no_retry_sleep(monkeypatch):
    monkeypatch.setattr(subdomains, "CRTSH_RETRY_DELAYS", (0, 0))


def _client(*responses):
    """Serves the given (status, kwargs) responses in order, repeating the last."""
    calls = []

    def handle(req):
        calls.append(req)
        status, kw = responses[min(len(calls), len(responses)) - 1]
        return httpx.Response(status, **kw)
    return httpx.Client(transport=httpx.MockTransport(handle)), calls


def test_crtsh_retries_flaky_404_and_5xx():
    ok = (200, {"json": [{"name_value": "a.example.com"}]})
    client, calls = _client((404, {"html": "Not Found"}), (503, {}), ok)
    assert crtsh(client, "example.com") == [{"name_value": "a.example.com"}]
    assert len(calls) == 3


def test_crtsh_gives_up():
    client, calls = _client((404, {"html": "Not Found"}))
    with pytest.raises(httpx.HTTPStatusError):
        crtsh(client, "example.com")
    assert len(calls) == 3
    client, calls = _client((400, {}))  # not worth retrying
    with pytest.raises(httpx.HTTPStatusError):
        crtsh(client, "example.com")
    assert len(calls) == 1


def test_failed_ct_lookup_does_not_mark_ct_findings_fixed(monkeypatch):
    dns = {"www.example.com": {"status": "nxdomain", "a": [], "cname": []},
           "nas.example.com": {"status": "ok", "a": ["203.0.113.10"], "cname": []}}
    monkeypatch.setattr(subdomains, "resolve",
                        lambda r, n: dns.get(n, {"status": "nxdomain", "a": [], "cname": []}))
    client, _ = _client((404, {"html": "Not Found"}))
    cfg = {"subdomains": {"domains": ["example.com"]}}
    res = subdomains.run(cfg, Scope(domains=["example.com"]), client=client, resolver=object())
    assert any("crt.sh lookup for example.com failed" in e and "no certificates" in e for e in res.errors)
    # www might be a stale CT name we couldn't confirm: its finding must stay open
    assert not store.covered("subdomains.stale_ct_name", "www.example.com", res)
    # nas resolves, so its findings don't depend on the certificate logs
    assert store.covered("subdomains.found", "nas.example.com", res)


def checks(f):
    return {x.check: x for x in f}


def test_classify_private_and_bypass():
    rec = {"status": "ok", "a": ["192.168.1.5", "93.184.216.34"], "aaaa": [], "cname": []}
    c = checks(classify("nas.example.com", rec, {"203.0.113.10"}, from_ct=True))
    assert c["subdomains.private_ip_in_public_dns"].severity == Severity.LOW
    assert c["subdomains.not_via_proxy"].evidence["ips"] == ["93.184.216.34"]


def test_classify_dangling():
    rec = {"status": "dangling_cname", "a": [], "cname": ["gone.herokuapp.com"]}
    c = checks(classify("old.example.com", rec, set(), from_ct=False))
    assert c["subdomains.dangling_cname"].severity == Severity.HIGH


def test_classify_stale_ct_only():
    rec = {"status": "nxdomain", "a": [], "cname": []}
    assert checks(classify("x.example.com", rec, set(), True)).keys() == {"subdomains.stale_ct_name"}
    assert classify("x.example.com", rec, set(), False) == []


def test_internetdb():
    f = checks(internetdb_findings("203.0.113.10", {"ports": [443, 22], "vulns": ["CVE-2023-1"]}, {443}))
    assert f["external.internetdb_ports"].severity == Severity.HIGH
    assert "external.internetdb_vulns" in f
    assert checks(internetdb_findings("1.2.3.4", None, set())).keys() == {"external.internetdb"}
