import pytest
from starlette.routing import Mount
from starlette.testclient import TestClient

from sectest.engine import Engine
from sectest.findings import Finding, ScanResult, Severity
from sectest.store import Store, finding_id
from sectest.web.app import PUBLIC, create_app, serve
from sectest.web.auth import OVERALL, PER_ADDRESS, WINDOW, Limiter, check_password, hash_password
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


def test_wrong_passwords_are_throttled_per_address(engine, clock):
    c = remote(engine, clock)
    for _ in range(PER_ADDRESS):
        assert login(c, "wrong").status_code == 401
        clock.t += 60
    r = login(c, "s3cret-default")
    assert r.status_code == 429 and r.headers["retry-after"] == str(WINDOW - PER_ADDRESS * 60)
    assert "Try again in 10 minutes" in r.json()["error"]
    clock.t += WINDOW - PER_ADDRESS * 60 + 1  # only the oldest failure has aged out: one more try
    assert login(c, "wrong").status_code == 401
    assert login(c, "s3cret-default").status_code == 429
    clock.t += 60
    assert login(c, "s3cret-default").status_code == 204


def test_password_change_counts_towards_the_limit(engine, clock):
    c = remote(engine, clock)
    assert login(c, "s3cret-default").status_code == 204
    for _ in range(PER_ADDRESS):
        assert choose(c, "wrong", "a-new-password").status_code == 400
    assert choose(c, "s3cret-default", "a-new-password").status_code == 429


def test_limiter_caps_all_addresses_together_and_clears_on_success(clock):
    lim = Limiter(clock)
    for i in range(OVERALL - 1):
        lim.fail(f"10.0.0.{i}")
    assert lim.wait_for("10.0.1.1") == 0
    lim.fail("10.0.1.1")
    assert lim.wait_for("10.0.1.2") == WINDOW  # nobody may try until the oldest failure ages out
    clock.t += 1
    assert lim.wait_for("10.0.1.2") == WINDOW - 1
    lim2 = Limiter(clock)
    for _ in range(PER_ADDRESS - 1):
        lim2.fail("a")
    lim2.succeed("a")
    lim2.fail("a")
    assert lim2.wait_for("a") == 0


def test_every_route_needs_a_session_unless_public(engine, clock):
    app = create_app(engine, "s3cret-default", "admin", clock)
    c = TestClient(app, base_url="http://192.168.1.2:8787")
    checked = 0
    for route in app.app.routes:
        if isinstance(route, Mount):
            continue
        path = route.path.replace("{fid}", FID).replace("{action}", "expected")
        if route.path in PUBLIC:
            continue
        for method in route.methods - {"HEAD"}:
            assert c.request(method, path, headers=WRITE, json={}).status_code == 401, (method, route.path)
            checked += 1
    assert checked >= 15  # a sanity check that the walk found the routes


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


def test_overview_lists_names_pointing_at_the_network(tmp_path):
    (tmp_path / "c.yaml").write_text(CONFIG + "network: {names: {192.168.1.5: Pi-hole}}\n")

    def rec(*ips, cname=()):
        return {"status": "ok", "a": list(ips), "aaaa": [], "cname": list(cname)}

    def subdomains(cfg, scope, monitor):
        records = {"home.example.com": rec("203.0.113.10"), "dns.example.com": rec("192.168.1.5"),
                   "blog.example.com": rec("185.199.108.153", cname=["user.github.io"]),
                   "old.example.com": {"status": "nxdomain", "a": [], "aaaa": [], "cname": []}}
        found = [Finding("subdomains.found", Severity.INFO, n, "Subdomain resolves", evidence={"source": "ct"})
                 for n in records if n != "old.example.com"]
        leak = Finding("subdomains.private_ip_in_public_dns", Severity.LOW, "dns.example.com", "private")
        return ScanResult("subdomains", "", "", {"domains": {"example.com": {"records": records, "checked": list(records)}}},
                          [*found, leak])

    engine = Engine(tmp_path / "c.yaml", Store(":memory:"), {"subdomains": subdomains})
    c = TestClient(create_app(engine), base_url="http://localhost:8787")
    assert c.get("/api/overview").json()["dns"] == {"configured": True, "scanned": False, "checked": None,
                                                   "missing": ["example.com"], "names": [], "elsewhere": 0, "unresolved": 0}
    c.post("/api/scan", json={"checks": ["subdomains"], "targets": ["example.com"]}, headers=WRITE)
    engine.wait(5)
    d = c.get("/api/overview").json()["dns"]
    assert d["scanned"] and d["missing"] == [] and (d["elsewhere"], d["unresolved"]) == (1, 1)
    by = {n["name"]: n for n in d["names"]}
    assert sorted(by) == ["dns.example.com", "home.example.com"]
    assert by["home.example.com"]["points"] == [{"address": "203.0.113.10", "label": "your WAN IP", "mine": True}]
    assert by["dns.example.com"]["points"][0]["label"] == "Pi-hole on your LAN"
    assert (by["dns.example.com"]["worst"], by["dns.example.com"]["source"]) == ("low", "ct")


def test_traffic_page(tmp_path):
    (tmp_path / "c.yaml").write_text(CONFIG + "traffic: {interface: eth0, duration: 60, dns_servers: [192.168.1.5]}\n")
    caps = iter(["a.example.net", "b.example.net"])
    login = Finding("traffic.plaintext_login", Severity.HIGH, "192.168.1.31:21/tcp", "FTP password sent unencrypted",
                    evidence={"clients": ["192.168.1.40"]})

    def capture(cfg, scope, monitor):
        name = next(caps)
        dest = {"address": "93.184.216.34" if name.startswith("a") else "93.184.216.35", "name": name, "bytes": 10,
                "devices": ["192.168.1.40"], "ports": ["443/tcp"]}
        dev = {"address": "192.168.1.40", "top": [{"address": "192.168.1.31", "name": ""}]}
        return ScanResult("traffic", "", "", {"interface": "eth0", "devices": [dev], "destinations": [dest], "spikes": [],
                                              "bytes": 10, "seconds": 60, "checked": []}, [login])

    e = Engine(tmp_path / "c.yaml", Store(":memory:"), {"traffic": capture})
    c = TestClient(create_app(e), base_url="http://localhost:8787")
    assert c.get("/api/traffic").json()["latest"] is None
    assert c.post("/api/scan", json={"checks": ["lan"], "targets": []}, headers=WRITE).status_code == 400
    for _ in range(2):
        assert c.post("/api/scan", json={"checks": ["traffic"], "targets": []}, headers=WRITE).status_code == 200
        e.wait(5)
    t = c.get("/api/traffic").json()
    latest = t["latest"]
    assert [d["new"] for d in latest["destinations"]] == [True] and latest["destinations"][0]["name"] == "b.example.net"
    assert latest["devices"][0]["findings"] == 1 and "checked" not in latest
    assert t["interface"] == "eth0" and t["dns_servers"] == ["192.168.1.5"] and len(t["history"]) == 2
    assert c.get("/api/config").json()["traffic"] == {"interface": "eth0", "duration": 60}


def test_health_needs_no_session(engine, clock):
    c = remote(engine, clock)
    assert c.get("/api/health").json() == {"status": "ok"}
    assert c.get("/api/overview").status_code == 401
