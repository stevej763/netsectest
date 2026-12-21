import pytest

from sectest.findings import Finding, ScanResult, Severity
from sectest.scanners.nmap import port_in_spec
from sectest.store import Store, covered, finding_id, grade

REDIS = Finding("lan.risky_port", Severity.HIGH, "192.168.1.31:6379/tcp", "redis 6379 open")
FID = finding_id(REDIS.check, REDIS.target)


def lan(*findings, hosts=("192.168.1.31",), ports="1-10000"):
    return ScanResult("lan", "", "", {"hosts": [{"address": h, "ports": []} for h in hosts], "ports_scanned": ports},
                      list(findings))


@pytest.fixture
def store():
    return Store(":memory:")


def record(store, *results, only=None):
    return store.finish_run(store.start_run("manual", ["lan"], []), "done", [], list(results), only)


def test_new_unchanged_fixed_and_back(store):
    d = record(store, lan(REDIS))
    assert (d["new"], d["fixed"], d["unchanged"]) == (1, 0, 0)
    d = record(store, lan(REDIS))
    assert (d["new"], d["fixed"], d["unchanged"]) == (0, 0, 1)
    d = record(store, lan())
    assert d["fixed"] == 1 and store.finding(FID)["state"] == "fixed"
    d = record(store, lan(REDIS))
    assert d["new"] == 1 and store.finding(FID)["state"] == "open"
    assert [e["text"] for e in store.finding(FID)["history"]] == [
        "Came back in LAN scan", "No longer present in LAN scan", "First seen in LAN scan"]


@pytest.mark.parametrize("result", [
    lan(hosts=()),                                        # host was off
    lan(ports="1-1000"),                                  # port not in range
    ScanResult("external", "", "", {"hosts": [], "ports_scanned": "1-10000"}),  # other scanner
])
def test_not_fixed_unless_looked_at(store, result):
    record(store, lan(REDIS))
    assert record(store, result)["fixed"] == 0
    assert store.finding(FID)["state"] == "open"


def test_subdomain_coverage():
    res = ScanResult("subdomains", "", "", {"domains": {"example.com": {"checked": ["a.example.com"], "records": {}}}})
    assert covered("subdomains.not_via_proxy", "a.example.com", res)
    assert not covered("subdomains.not_via_proxy", "b.example.com", res)


def test_internetdb_coverage_needs_a_successful_lookup():
    res = ScanResult("external", "", "", {"public_ip": "203.0.113.10"})
    assert not covered("external.internetdb_ports", "203.0.113.10", res)
    res.data["internetdb_checked"] = True
    assert covered("external.internetdb_ports", "203.0.113.10", res)


def test_expected_leaves_the_counts_and_reopens_if_worse(store):
    record(store, lan(REDIS))
    store.mark(FID, "expected", "test box")
    assert store.findings("open") == []
    assert record(store, lan(REDIS))["unchanged"] == 0
    worse = Finding(REDIS.check, Severity.CRITICAL, REDIS.target, REDIS.title)
    record(store, lan(worse))
    assert store.finding(FID)["state"] == "open"


def test_snooze_runs_out(store):
    record(store, lan(REDIS))
    store.mark(FID, "snoozed", days=30)
    assert store.finding(FID)["state"] == "snoozed"
    store.mark(FID, "snoozed", days=-1)
    assert store.finding(FID)["state"] == "open"


def test_retest_only_touches_its_finding(store):
    other = Finding("lan.risky_port", Severity.HIGH, "192.168.1.31:23/tcp", "telnet")
    record(store, lan(REDIS, other))
    record(store, lan(), only=FID)
    assert store.finding(FID)["state"] == "fixed"
    assert store.finding(finding_id(other.check, other.target))["state"] == "open"


def test_grade():
    def f(sev, scanner="lan"):
        return {"severity": sev, "scanner": scanner}
    assert grade([])[0] == "A"
    assert grade([f("medium")] * 3)[0] == "B"
    assert grade([f("high")])[0] == "C"
    assert grade([f("critical")])[0] == "D"
    assert grade([f("critical", "external")])[0] == "F"


def test_port_in_spec():
    assert port_in_spec(22, "1,3-4,20-25") and not port_in_spec(5, "1,3-4") and not port_in_spec(1, "")
