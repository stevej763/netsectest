import pytest
from starlette.testclient import TestClient

from sectest.engine import Engine
from sectest.findings import Finding, ScanResult, Severity
from sectest.store import Store, finding_id
from sectest.web.app import create_app, serve
from test_engine import CONFIG

REDIS = Finding("lan.risky_port", Severity.HIGH, "192.168.1.31:6379/tcp", "redis 6379 open", evidence={"banner": "Redis"})
FID = finding_id(REDIS.check, REDIS.target)
WRITE = {"X-Sectest": "1"}


@pytest.fixture
def engine(tmp_path):
    (tmp_path / "c.yaml").write_text(CONFIG)

    def lan(cfg, scope, monitor):
        port = {"port": 6379, "protocol": "tcp", "state": "open", "service": "redis"}
        return ScanResult("lan", "", "", {"hosts": [{"address": "192.168.1.31", "ports": [port]}],
                                          "ports_scanned": "1-10000", "live_hosts": 1}, [REDIS])
    return Engine(tmp_path / "c.yaml", Store(":memory:"), {"lan": lan})


@pytest.fixture
def client(engine):
    return TestClient(create_app(engine), base_url="http://localhost:8787")


def test_empty_pages(client):
    o = client.get("/api/overview").json()
    assert o["last_run"] is None and o["grade"]["letter"] is None
    assert client.get("/").status_code == 200 and client.get("/static/app.js").status_code == 200
    assert "default-src 'self'" in client.get("/").headers["content-security-policy"]


def test_scan_to_finding_flow(client, engine):
    r = client.post("/api/scan", json={"checks": ["lan"], "targets": ["192.168.1.0/24"]}, headers=WRITE)
    assert r.status_code == 200
    engine.wait(5)
    o = client.get("/api/overview").json()
    assert o["counts"]["high"] == 1 and o["grade"]["letter"] == "C"
    assert o["surface"]["hosts"][0]["worst"] == "high" and o["coverage"]["external"] is None
    f = client.get(f"/api/findings/{FID}").json()
    assert "Redis" in f["why"] and f["fix"] and f["history"]
    r = client.post(f"/api/findings/{FID}/expected", json={"note": "lab"}, headers=WRITE)
    assert r.json()["state"] == "expected" and r.json()["note"] == "lab"
    assert client.get("/api/overview").json()["grade"]["letter"] == "A"
    assert "lab" in client.get("/api/report").text
    assert client.get("/api/assets").json()["assets"][0]["ports"][0]["port"] == 6379


def test_scope_check(client):
    r = client.post("/api/scope/check", json={"targets": ["192.168.1.9/24", "203.0.113.10", "a.example.com", "8.8.8.8", "notexample.com"]},
                    headers=WRITE).json()["targets"]
    assert [(t["target"], t["kind"]) for t in r] == [
        ("192.168.1.0/24", "lan"), ("203.0.113.10", "external"), ("a.example.com", "subdomains"),
        ("8.8.8.8", None), ("notexample.com", None)]


def test_out_of_scope_scan_and_bad_input(client):
    assert client.post("/api/scan", json={"checks": ["lan"], "targets": ["8.8.8.8"]}, headers=WRITE).status_code == 400
    assert client.post("/api/scan", json={"checks": ["lan"], "targets": []}, headers=WRITE).status_code == 400
    assert client.post("/api/scan", json=[1], headers=WRITE).status_code == 400
    assert client.post("/api/scan", content=b"x" * 70000, headers=WRITE).status_code == 400
    assert client.post("/api/findings/nope/retest", json={}, headers=WRITE).status_code == 404


def test_csrf_and_rebinding_are_blocked(client, engine):
    assert client.post("/api/scan", json={"checks": ["lan"], "targets": ["192.168.1.0/24"]}).status_code == 403
    assert client.get("/api/overview", headers={"Host": "evil.example"}).status_code == 403


def test_password(engine):
    c = TestClient(create_app(engine, "s3cret"), base_url="http://192.168.1.2:8787")
    assert c.get("/api/overview").status_code == 401
    assert c.get("/static/app.js").status_code == 401
    assert c.get("/api/overview", auth=("x", "wrong")).status_code == 401
    assert c.get("/api/overview", auth=("x", "s3cret")).status_code == 200


def test_refuses_open_bind_without_password(monkeypatch):
    monkeypatch.delenv("SECTEST_PASSWORD", raising=False)
    assert serve("unused.yaml", "0.0.0.0", 1) == 1
