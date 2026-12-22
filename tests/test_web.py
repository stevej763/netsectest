import pytest
from starlette.testclient import TestClient

from sectest.engine import Engine
from sectest.findings import Finding, ScanResult, Severity
from sectest.store import Store, finding_id
from sectest.web.app import create_app, serve
from sectest.web.auth import LOCKOUT, MAX_FAILURES, check_password, hash_password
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


class Clock:
    t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture(autouse=True)
def no_fail_delay(monkeypatch):
    monkeypatch.setattr("sectest.web.app.FAIL_DELAY", 0)


@pytest.fixture
def clock():
    return Clock()


def remote(engine, clock, password="s3cret-default"):
    return TestClient(create_app(engine, password, "admin", clock), base_url="http://192.168.1.2:8787")


def login(c, password, username="admin"):
    return c.post("/api/auth/login", json={"username": username, "password": password}, headers=WRITE)


def choose(c, current, new):
    return c.post("/api/auth/password", json={"current_password": current, "new_password": new}, headers=WRITE)


def test_sign_in_is_needed(engine, clock):
    c = remote(engine, clock)
    assert c.get("/api/overview").status_code == 401
    assert c.get("/api/auth/me").status_code == 401
    assert c.get("/").status_code == 200 and c.get("/static/app.js").status_code == 200  # the page shows the form
    assert login(c, "wrong").status_code == 401
    assert login(c, "s3cret-default", "root").status_code == 401
    assert c.post("/api/auth/login", json={"username": "admin", "password": "s3cret-default"}).status_code == 403  # CSRF
    assert c.post("/api/auth/login", json={"username": "admin"}, headers=WRITE).status_code == 400


def test_first_sign_in_must_choose_a_password(engine, clock):
    c = remote(engine, clock)
    r = login(c, "s3cret-default")
    assert r.status_code == 204
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert c.get("/api/auth/me").json() == {"auth": True, "username": "admin", "password_change_required": True}
    assert c.get("/api/overview").status_code == 403

    assert choose(c, "wrong", "a-long-new-password").status_code == 400
    assert choose(c, "s3cret-default", "short").status_code == 400
    assert choose(c, "s3cret-default", "s3cret-default").status_code == 400
    assert choose(c, "s3cret-default", "Admin-passphrase-1").status_code == 400
    assert choose(c, "s3cret-default", "a-long-new-password").status_code == 204
    assert c.get("/api/auth/me").json()["password_change_required"] is False
    assert c.get("/api/overview").status_code == 200

    other = remote(engine, clock)  # same store: the password survives a restart
    assert login(other, "s3cret-default").status_code == 401
    assert login(other, "a-long-new-password").status_code == 204
    assert other.get("/api/overview").status_code == 200


def test_changing_password_ends_other_sessions(engine, clock):
    app = create_app(engine, "s3cret-default", "admin", clock)
    a, b = (TestClient(app, base_url="http://192.168.1.2:8787") for _ in range(2))
    login(a, "s3cret-default")
    choose(a, "s3cret-default", "first-password-1")
    login(b, "first-password-1")
    assert choose(a, "first-password-1", "second-password-2").status_code == 204
    assert a.get("/api/overview").status_code == 200
    assert b.get("/api/overview").status_code == 401


def test_logout_and_expiry(engine, clock):
    c = remote(engine, clock)
    login(c, "s3cret-default")
    choose(c, "s3cret-default", "a-long-new-password")
    assert c.post("/api/auth/logout", headers=WRITE).status_code == 204
    assert c.get("/api/overview").status_code == 401

    login(c, "a-long-new-password")
    clock.t += 11 * 3600
    assert c.get("/api/overview").status_code == 200  # used, so the idle timer restarts
    clock.t += 13 * 3600
    assert c.get("/api/overview").status_code == 401


def test_lockout(engine, clock):
    c = remote(engine, clock)
    for _ in range(MAX_FAILURES):
        assert login(c, "wrong").status_code == 401
    assert login(c, "s3cret-default").status_code == 429
    clock.t += LOCKOUT + 1
    assert login(c, "s3cret-default").status_code == 204


def test_no_password_means_no_sign_in(client):
    assert client.get("/api/auth/me").json() == {"auth": False}
    assert login(client, "anything").status_code == 404


def test_password_hash_round_trip():
    stored = hash_password("correct horse")
    assert check_password("correct horse", stored) and not check_password("wrong", stored)
    assert not check_password("x", "garbage")


def test_refuses_open_bind_without_password(monkeypatch):
    monkeypatch.delenv("SECTEST_PASSWORD", raising=False)
    assert serve("unused.yaml", "0.0.0.0", 1) == 1
