import threading
from datetime import datetime

import pytest

from sectest.engine import Busy, Engine, next_run
from sectest.findings import Finding, ScanResult, Severity
from sectest.monitor import Monitor, ScanStopped
from sectest.scanners import external, nmap
from sectest.scope import OutOfScopeError, Scope
from sectest.store import Store, finding_id

CONFIG = """
scope:
  networks: [192.168.1.0/24]
  public_ips: [203.0.113.10]
  domains: [example.com]
lan: {targets: [192.168.1.0/24]}
external: {expected_open: [443]}
subdomains: {domains: [example.com]}
"""
REDIS = Finding("lan.risky_port", Severity.HIGH, "192.168.1.31:6379/tcp", "redis 6379 open")


@pytest.fixture
def make(tmp_path):
    (tmp_path / "c.yaml").write_text(CONFIG)
    calls = []

    def lan(cfg, scope, monitor):
        calls.append(cfg["lan"])
        return ScanResult("lan", "", "", {"hosts": [{"address": "192.168.1.31", "ports": []}],
                                          "ports_scanned": "6379", "live_hosts": 1}, make_engine.findings)

    def make_engine(**scanners):
        e = Engine(tmp_path / "c.yaml", Store(":memory:"), {"lan": lan, **scanners})
        e.calls = calls
        return e
    make_engine.findings = [REDIS]
    return make_engine


def test_scan_drops_out_of_scope_targets_and_unmatched_checks(make):
    e = make()
    e.start_scan(["lan", "external"], ["192.168.1.0/28", "8.8.8.8"])
    e.wait(5)
    run = e.store.runs()[0]
    assert run["status"] == "done" and run["targets"] == ["192.168.1.0/28"]
    assert [c["name"] for c in run["checks"]] == ["lan"]
    assert e.calls[0]["targets"] == ["192.168.1.0/28"]


def test_nothing_in_scope_is_refused(make):
    e = make()
    with pytest.raises(ValueError):
        e.start_scan(["lan"], ["8.8.8.8", "192.168.0.0/16", "--script=x"])
    assert e.calls == []


def test_retest_scans_one_port(make):
    e = make()
    e.start_scan(["lan"], [])
    e.wait(5)
    make.findings = []
    e.start_retest(finding_id(REDIS.check, REDIS.target))
    e.wait(5)
    assert e.calls[1]["targets"] == ["192.168.1.31"] and e.calls[1]["ports"] == [6379]
    assert e.status()["last_retest"]["outcome"] == "fixed"
    assert len(e.store.runs()) == 1  # re-tests don't count as scans


def test_one_at_a_time_and_stop(make):
    started = threading.Event()

    def slow(cfg, scope, monitor):
        started.set()
        monitor._stop.wait(5)
        monitor.check()

    e = make(lan=slow)
    e.start_scan(["lan"], [])
    assert started.wait(5)
    with pytest.raises(Busy):
        e.start_scan(["lan"], [])
    e.stop()
    e.wait(5)
    assert e.store.runs()[0]["status"] == "stopped" and e.status()["current"] is None


def test_failed_scanner_is_reported_and_fixes_nothing(make):
    e = make()
    e.start_scan(["lan"], [])
    e.wait(5)

    def broken(cfg, scope, monitor):
        raise RuntimeError("nmap exploded")
    e.scanners["lan"] = broken
    e.start_scan(["lan"], [])
    e.wait(5)
    run = e.store.runs()[0]
    assert run["status"] == "failed" and run["checks"][0]["error"] == "nmap exploded"
    assert len(e.store.findings("open")) == 1


def test_next_run():
    s = {"weekday": 6, "time": "03:00"}
    assert next_run(s, datetime(2026, 12, 21, 12)) == datetime(2026, 12, 27, 3)   # Monday -> Sunday
    assert next_run(s, datetime(2026, 12, 27, 2, 59)) == datetime(2026, 12, 27, 3)
    assert next_run(s, datetime(2026, 12, 27, 3)) == datetime(2027, 1, 3, 3)


def test_schedule_runs_when_due_and_skips_when_long_missed(make):
    e = make()
    s = e.set_schedule({"enabled": True, "checks": ["lan"]})
    due = datetime.fromisoformat(s["next"])
    assert not e.tick(due.replace(hour=2))
    assert not e.tick(due.replace(hour=20))      # machine was off all day
    due = datetime.fromisoformat(e.schedule()["next"])
    assert e.tick(due)
    e.wait(5)
    assert e.store.runs()[0]["kind"] == "schedule" and e.schedule()["next"] > due.isoformat()
    with pytest.raises(ValueError):
        e.set_schedule({"weekday": 9})


def test_changed_wan_ip_is_refused():
    class Client:
        def get(self, url, timeout):
            return type("R", (), {"text": "203.0.113.11"})()
    scope = Scope.from_config({"public_ips": ["203.0.113.0/24"]})
    with pytest.raises(OutOfScopeError):
        external.run({"external": {"only_ips": ["203.0.113.10"]}}, scope, client=Client())


def test_nmap_stream_reports_progress_and_ports():
    seen, logs = [], []
    m = Monitor(lambda f, label: seen.append((f, label)), logs.append)
    w = nmap._Watcher(m, hosts=32)
    w.feed('<taskprogress task="Connect Scan" time="1" percent="43.50" remaining="9" etc="2"/>')
    w.feed('<host starttime="1" endtime="2"><status state="up"/>')
    w.feed('<address addr="192.168.1.31" addrtype="ipv4"/>')
    w.feed('<port protocol="tcp" portid="6379"><state state="open" reason="syn-ack" reason_ttl="0"/>'
                '<service name="redis" method="table" conf="3"/></port>')
    assert seen == [(pytest.approx(0.261 / 2), "Connect Scan, 0 of 32 hosts done")] and logs == ["192.168.1.31 6379/tcp open redis"]


def test_stop_kills_the_child(monkeypatch):
    monkeypatch.setattr(nmap.shutil, "which", lambda _: "/bin/true")
    m = Monitor()
    threading.Timer(0.2, m.stop).start()
    with pytest.raises(ScanStopped):
        nmap.run(["sleep", "20"], monitor=m)


def test_timeout(monkeypatch):
    monkeypatch.setattr(nmap.shutil, "which", lambda _: "/bin/true")
    with pytest.raises(RuntimeError, match="timed out"):
        nmap.run(["sleep", "20"], timeout=0.2)


def test_log_tells_the_story_and_is_safe_to_print(make):
    said = []

    def noisy(cfg, scope, monitor):
        monitor.log("evil\x1b[2Jhost")
        return ScanResult("lan", "", "", {"live_hosts": 1}, [REDIS])
    e = make(lan=noisy)
    say = e._say
    e._say = lambda text: (say(text), said.extend(list(e._current["log"])[-1:]))
    e.start_scan(["lan"], [])
    e.wait(5)
    text = "\n".join(said)
    assert "evil?[2Jhost" in text and "\x1b" not in text
    assert "new finding [high] redis 6379 open" in text and "1 new, 0 fixed" in text


LOGIN = Finding("traffic.plaintext_login", Severity.HIGH, "8.8.8.8:21/tcp", "FTP password sent unencrypted")


def traffic_result(findings, checked=()):
    return ScanResult("traffic", "", "", {"devices": [], "bytes": 0, "checked": list(checked)}, findings)


def test_traffic_needs_no_targets_and_retests_by_listening(make):
    results = [traffic_result([LOGIN]), traffic_result([], ["traffic.plaintext_login|8.8.8.8:21/tcp"])]
    seen = []

    def capture(cfg, scope, monitor):
        seen.append(cfg)
        return results.pop(0)

    e = make(traffic=capture)
    e.start_scan(["traffic"], [])
    e.wait(5)
    run = e.store.runs()[0]
    assert [c["name"] for c in run["checks"]] == ["traffic"] and run["targets"] == ["listen on the default interface"]
    fid = finding_id(LOGIN.check, LOGIN.target)
    assert e.store.finding(fid)["state"] == "open"
    e.start_retest(fid)  # the server is out of scope, which a capture doesn't care about
    e.wait(5)
    assert e.status()["last_retest"]["outcome"] == "fixed" and len(seen) == 2


def test_traffic_retest_that_saw_nothing_says_so(make):
    results = [traffic_result([LOGIN]), traffic_result([])]
    e = make(traffic=lambda cfg, scope, monitor: results.pop(0))
    e.start_scan(["traffic"], [])
    e.wait(5)
    e.store._exec("UPDATE findings SET last_seen='2026-01-01T00:00:00+00:00'")  # timestamps are to the second
    e.start_retest(finding_id(LOGIN.check, LOGIN.target))
    e.wait(5)
    assert "didn't see this traffic again" in e.status()["last_retest"]["text"]
