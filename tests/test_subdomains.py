from sectest.findings import Severity
from sectest.scanners.external import internetdb_findings
from sectest.scanners.subdomains import classify, parse_crtsh


def test_parse_crtsh():
    entries = [
        {"name_value": "example.com\nwww.example.com"},
        {"name_value": "*.example.com"},
        {"name_value": "jellyfin.example.com\nevil.org\nWWW.EXAMPLE.COM"},
    ]
    names, wild = parse_crtsh(entries, "example.com")
    assert names == {"example.com", "www.example.com", "jellyfin.example.com"}
    assert wild == {"example.com"}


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
