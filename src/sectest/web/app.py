"""Dashboard HTTP API and static files.

This page can start scans and lists your weak spots, so:
  * it listens on localhost unless a password is set
  * with a password, everything but the page itself, its static files and the sign-in API needs a
    session (see auth.py)
  * without a password only localhost Host headers are accepted (stops DNS rebinding)
  * every change needs an X-Sectest header, which other sites can't send (stops CSRF); that covers
    signing in too
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import math
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from .. import __version__
from ..config import load_config, report_dir
from ..engine import Busy, Engine, listen_label
from ..guidance import for_finding
from ..store import Store, grade, split_port
from ..targets import classify_all, defaults
from .auth import COOKIE, Auth, Locked

STATIC = Path(__file__).parent / "static"
MAX_BODY = 64 * 1024
log = logging.getLogger("sectest")
FAIL_DELAY = 1.0  # seconds before answering a wrong password, to slow down guessing
HEADERS = {
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; "
                               "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


# reachable without a session: the page shell (it shows the sign-in form) and the sign-in API
PUBLIC = {"/", "/api/health", "/api/auth/me", "/api/auth/login", "/api/auth/logout"}


class Guard:
    """ASGI middleware for the rules above, plus response headers."""

    def __init__(self, app, auth: Auth) -> None:
        self.app, self.auth = app, auth

    def _refusal(self, req: Request) -> Response | None:
        if not self.auth.enabled and not is_loopback(req.url.hostname or ""):
            return PlainTextResponse("Open the dashboard on localhost, or set a password", 403)
        if req.method not in ("GET", "HEAD") and req.headers.get("x-sectest") != "1":
            return PlainTextResponse("Missing X-Sectest header", 403)
        path = req.url.path
        if self.auth.enabled and path not in PUBLIC and not path.startswith("/static/"):
            s = self.auth.session(req.cookies.get(COOKIE))
            if s is None:
                return JSONResponse({"error": "Sign in first"}, 401)
            if not s.full and path != "/api/auth/password":
                return JSONResponse({"error": "Choose a new password first"}, 403)
        return None

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                message["headers"] = [*message["headers"], *((k.lower().encode(), v.encode()) for k, v in HEADERS.items())]
            await send(message)

        refusal = self._refusal(Request(scope))
        if refusal:
            return await refusal(scope, receive, send_with_headers)
        await self.app(scope, receive, send_with_headers)


async def _body(req: Request) -> dict:
    data = b""
    async for chunk in req.stream():
        data += chunk
        if len(data) > MAX_BODY:
            raise ValueError("request too large")
    out = json.loads(data or b"{}")
    if not isinstance(out, dict):
        raise ValueError("expected a JSON object")
    return out


def _strings(body: dict, key: str) -> list[str]:
    v = body.get(key) or []
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise ValueError(f"{key} must be a list of strings")
    return v


def _names(cfg: dict) -> dict[str, str]:
    return {str(k): str(v) for k, v in ((cfg.get("network") or {}).get("names") or {}).items()}


def host_name(h: dict, names: dict[str, str]) -> str:
    return names.get(h["address"]) or (h.get("hostnames") or [""])[0] or h.get("vendor") or h["address"]


class Api:
    def __init__(self, engine: Engine) -> None:
        self.engine, self.store = engine, engine.store

    # ---------------------------------------------------------------- reads
    def overview(self) -> dict:
        cfg, store = self.engine.config(), self.store
        names, findings = _names(cfg), store.findings("open")
        runs = store.runs(200)
        last = runs[0] if runs else None
        # when did each check last finish properly, and what went wrong in the latest run?
        coverage = {n: next((r["finished"] for r in runs for c in r["checks"]
                             if c["name"] == n and c["status"] == "done"), None)
                    for n in ("lan", "external", "subdomains", "traffic")}
        letter, reason = grade(findings)
        prev = next((r["grade"] for r in runs[1:] if r["grade"]), None)
        counts = {s: sum(f["severity"] == s for f in findings) for s in ("critical", "high", "medium", "low")}
        return {
            "last_run": last, "first_run": len(runs) == 1, "coverage": coverage,
            "grade": {"letter": letter if any(coverage.values()) else None, "reason": reason, "previous": prev},
            "counts": counts, "open": len(findings), "top": findings[:5],
            "surface": self._surface(cfg, names, findings, coverage),
            "dns": self._dns(cfg, names, findings, runs),
            "next": self.engine.schedule()["next"],
        }

    def _dns(self, cfg: dict, names: dict, findings: list[dict], runs: list[dict]) -> dict:
        """Public DNS names from the latest finished subdomain scan of each domain, split into those
        that point at this network (WAN IP, reverse proxy, LAN) and a count of the rest."""
        scope = cfg["_scope"]
        domains = list((cfg.get("subdomains") or {}).get("domains") or scope.domains)
        latest: dict[str, tuple[str, dict, dict]] = {}  # domain -> (finished, data, source by name)
        for run in runs:
            if len(latest) == len(domains):
                break
            if not any(c["name"] == "subdomains" and c["status"] == "done" for c in run["checks"]):
                continue
            for res in (self.store.run_results(run["id"]) or {}).get("results", []):
                if res["scanner"] != "subdomains":
                    continue
                source = {f["target"]: f["evidence"].get("source") for f in res["findings"] if f["check"] == "subdomains.found"}
                for domain, data in res["data"].get("domains", {}).items():
                    if domain in domains:
                        latest.setdefault(domain, (run["finished"], data, source))

        public = {str(p) for p in cfg["scope"].get("public_ips") or []} | {h["address"] for h in self.store.assets("external")}
        proxy_ips = {str(p) for p in (cfg.get("subdomains") or {}).get("proxy_ips") or []}
        lan = {h["address"]: host_name(h, names) for h in self.store.assets("lan")}
        lan_proxy = str((cfg.get("network") or {}).get("reverse_proxy") or "")
        order = {"critical": 4, "high": 3, "medium": 2, "low": 1}

        def where(ip: str) -> dict:
            addr = ipaddress.ip_address(ip)
            if ip in proxy_ips:
                label = "reverse proxy"
            elif ip in public or (addr.is_global and scope.ip_allowed(ip)):
                label = "your WAN IP"
            elif not addr.is_global and scope.ip_allowed(ip):
                host = names.get(ip) or lan.get(ip) or ("Reverse proxy" if ip == lan_proxy else "")
                label = f"{host} on your LAN" if host and host != ip else "your LAN"
            elif not addr.is_global:
                label = "private, outside your scope"
            else:
                return {"address": ip, "label": "", "mine": False}
            return {"address": ip, "label": label, "mine": True}

        out, elsewhere, unresolved = [], 0, 0
        for domain, (_, data, source) in sorted(latest.items()):
            for name, rec in sorted(data.get("records", {}).items()):
                if rec["status"] != "ok":
                    unresolved += 1
                    continue
                points = [where(ip) for ip in rec["a"] + rec.get("aaaa", [])]
                if not any(p["mine"] for p in points):
                    elsewhere += 1
                    continue
                mine = [f for f in findings if f["scanner"] == "subdomains" and f["target"] == name]
                worst = max((f["severity"] for f in mine), key=order.get, default=None)
                out.append({"name": name, "domain": domain, "points": points, "cname": rec.get("cname", []),
                            "source": source.get(name), "worst": worst,
                            "count": sum(f["severity"] == worst for f in mine)})
        return {"configured": bool(domains), "scanned": bool(latest),
                "checked": min((v[0] for v in latest.values()), default=None),
                "missing": [d for d in domains if d not in latest],
                "names": out, "elsewhere": elsewhere, "unresolved": unresolved}

    def _surface(self, cfg: dict, names: dict, findings: list[dict], coverage: dict) -> dict:
        expected = [int(p) for p in (cfg.get("external") or {}).get("expected_open") or []]
        wan = []
        by_target = {f["target"]: f for f in self.store.findings(None, include_info=True)
                     if f["check"] == "external.unexpected_open" and f["present"]}
        for h in self.store.assets("external"):
            ports = []
            for p in h["ports"]:
                if p["state"] != "open":
                    continue
                f = by_target.get(f"{h['address']}:{p['port']}/{p['protocol']}")
                ok = p["port"] in expected or bool(f and f["state"] == "expected")
                ports.append({"port": p["port"], "expected": ok, "finding": f["id"] if f else None})
            wan.append({"address": h["address"], "ports": ports,
                        "unseen": [p for p in expected if p not in {x["port"] for x in ports}]})
        order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        proxy = str((cfg.get("network") or {}).get("reverse_proxy") or "")
        hosts = []
        for h in self.store.assets("lan"):
            mine = [f for f in findings if f["scanner"] == "lan" and split_port(f["target"])[0] == h["address"]]
            worst = max((f["severity"] for f in mine), key=order.get, default=None)
            hosts.append({"address": h["address"], "name": host_name(h, names), "worst": worst,
                          "count": sum(f["severity"] == worst for f in mine), "score": order.get(worst, 0)})
        proxy_host = next((h for h in hosts if h["address"] == proxy), None)
        rest = sorted((h for h in hosts if h["address"] != proxy), key=lambda h: (-h["score"], -h["count"]))
        return {"wan": wan, "external_scanned": bool(coverage["external"]), "lan_scanned": bool(coverage["lan"]),
                "proxy": {"address": proxy, "name": names.get(proxy, "Reverse proxy"),
                          "worst": proxy_host and proxy_host["worst"], "count": proxy_host and proxy_host["count"]}
                if proxy else None,
                "vpn": next((p for p in expected if p in (51820, 1194)), None),
                "hosts": rest[:8], "more": max(0, len(rest) - 8)}

    def findings(self) -> dict:
        rows = self.store.findings(None, include_info=True)
        names = _names(self.engine.config())
        for f in rows:
            f["host"] = split_port(f["target"])[0]
            f["host_name"] = names.get(f["host"], "")
            del f["evidence"], f["detail"]
        cutoff = (datetime.now(timezone.utc) - timedelta(days=90)).isoformat(timespec="seconds")
        return {"findings": [f for f in rows if f["state"] != "fixed" or f["fixed_at"] >= cutoff]}

    def finding(self, fid: str) -> dict:
        f = self.store.finding(fid)
        if not f:
            raise KeyError(fid)
        f["host"] = split_port(f["target"])[0]
        f["host_name"] = _names(self.engine.config()).get(f["host"], "")
        return {**f, **for_finding(f["check"], f["target"])}

    def traffic(self) -> dict:
        """The latest capture, with names for devices and new destinations flagged, plus earlier captures."""
        cfg, store = self.engine.config(), self.store
        names = _names(cfg)
        lan = {h["address"]: host_name(h, names) for h in store.assets("lan")}
        captures: list[tuple[dict, dict]] = []
        for run in store.runs(200):
            if not any(c["name"] == "traffic" and c["status"] == "done" for c in run["checks"]):
                continue
            res = next((r for r in (store.run_results(run["id"]) or {}).get("results", []) if r["scanner"] == "traffic"), None)
            if res:
                captures.append((run, res))
            if len(captures) == 10:
                break
        t = cfg.get("traffic") or {}
        out = {"interface": listen_label(cfg).removeprefix("listen on "), "duration": t.get("duration", 300),
               "dns_servers": [str(x) for x in t.get("dns_servers") or []], "latest": None,
               "history": [{"run": run["id"], "finished": run["finished"], "seconds": r["data"].get("seconds"),
                            "bytes": r["data"].get("bytes", 0), "devices": len(r["data"].get("devices", [])),
                            "interface": r["data"].get("interface")} for run, r in captures]}
        if not captures:
            return out
        run, res = captures[0]
        data = {k: v for k, v in res["data"].items() if k != "checked"}
        earlier = {k for _, r in captures[1:] for d in r["data"].get("destinations", []) for k in (d["address"], d["name"]) if k}
        for d in data.get("destinations", []):
            d["new"] = bool(earlier) and d["address"] not in earlier and (not d["name"] or d["name"] not in earlier)
            d["device_names"] = [names.get(ip) or lan.get(ip) or ip for ip in d["devices"]]
        open_ = [f for f in store.findings("open") if f["scanner"] == "traffic"]
        for dev in data.get("devices", []):
            ip = dev["address"]
            dev["name"] = names.get(ip) or lan.get(ip) or ""
            dev["findings"] = sum(split_port(f["target"])[0] == ip or ip in f["evidence"].get("clients", []) for f in open_)
            for peer in dev["top"]:
                peer["label"] = names.get(peer["address"]) or lan.get(peer["address"]) or peer["name"]
        for s in data.get("spikes", []):
            s["device_name"] = names.get(s["device"]) or lan.get(s["device"]) or ""
        out["latest"] = {**data, "run": run["id"], "finished": run["finished"], "errors": res.get("errors", []),
                         "first": len(captures) == 1,
                         "findings": [{k: f[k] for k in ("id", "severity", "title", "target")} for f in open_]}
        return out

    def assets(self) -> dict:
        names = _names(self.engine.config())
        findings = self.store.findings("open")
        out = []
        for zone in ("external", "lan"):
            for h in self.store.assets(zone):
                out.append({"zone": zone, "address": h["address"], "name": host_name(h, names),
                            "mac": h.get("mac"), "vendor": h.get("vendor"), "last_seen": h["last_seen"],
                            "ports": [p for p in h["ports"] if p["state"] == "open"],
                            "open": sum(f["scanner"] == zone and split_port(f["target"])[0] == h["address"]
                                        for f in findings)})
        return {"assets": out}

    def config(self) -> dict:
        cfg = self.engine.config()
        scope = cfg["scope"]
        return {"version": __version__, "config_path": str(self.engine.config_path),
                "scope": {k: [str(x) for x in scope.get(k) or []] for k in ("networks", "public_ips", "domains")},
                "expected_open": (cfg.get("external") or {}).get("expected_open") or [],
                "ports": (cfg.get("lan") or {}).get("ports", "top:1000"),
                "defaults": defaults(cfg, cfg["_scope"]), "schedule": self.engine.schedule(),
                "alerts": bool((cfg.get("alerts") or {}).get("webhook_url")),
                "traffic": {"interface": listen_label(cfg).removeprefix("listen on "),
                            "duration": (cfg.get("traffic") or {}).get("duration", 300)},
                "timezone": datetime.now().astimezone().tzname()}

    def report(self) -> str:
        o = self.overview()
        out = ["# Security report", "", f"Created {datetime.now():%Y-%m-%d %H:%M}.", "",
               f"Grade: {o['grade']['letter'] or 'not scanned yet'}. {o['grade']['reason']}.", ""]
        for f in self.store.findings("open"):
            g = for_finding(f["check"], f["target"])
            out += [f"## [{f['severity']}] {f['title']}", "", f"`{f['target']}`, first seen {f['first_seen'][:10]}", ""]
            out += [g["why"], ""] if g["why"] else []
            out += [f"{i}. {s}" for i, s in enumerate(g["fix"], 1)] + [""]
        kept = self.store.findings("expected") + self.store.findings("snoozed")
        if kept:
            out += ["## Expected or snoozed", ""]
            out += [f"- [{f['severity']}] {f['title']} `{f['target']}` ({f['state']}{': ' + f['note'] if f['note'] else ''})"
                    for f in kept]
        return "\n".join(out) + "\n"

    # -------------------------------------------------------------- changes
    def check_scope(self, body: dict) -> dict:
        cfg = self.engine.config()
        return {"targets": classify_all(cfg, cfg["_scope"], _strings(body, "targets"))}

    def scan(self, body: dict) -> dict:
        targets, checks = [t for t in _strings(body, "targets") if t.strip()], _strings(body, "checks")
        if not targets and checks != ["traffic"]:  # a capture listens on an interface; everything else needs targets
            raise ValueError("add at least one target")
        return {"id": self.engine.start_scan(checks, targets, str(body.get("intensity") or "normal"))}

    def act(self, fid: str, action: str, body: dict) -> dict:
        if not self.store.finding(fid):
            raise KeyError(fid)
        if action == "retest":
            return {"id": self.engine.start_retest(fid)}
        if action == "expected":
            self.store.mark(fid, "expected", str(body.get("note") or "").strip()[:500])
        elif action == "snooze":
            self.store.mark(fid, "snoozed", days=30)
        elif action == "reopen":
            self.store.mark(fid, None)
        else:
            raise KeyError(action)
        return self.finding(fid)


def create_app(engine: Engine, password: str | None = None, username: str = "admin", clock=None) -> Guard:
    api = Api(engine)
    auth = Auth(engine.store, password, username, *([clock] if clock else []))

    def endpoint(fn, body: bool = False):
        async def handle(req: Request) -> Response:
            try:
                args = list(req.path_params.values()) + ([await _body(req)] if body else [])
                out = await run_in_threadpool(fn, *args)
            except KeyError:
                return JSONResponse({"error": "not found"}, 404)
            except Busy as e:
                return JSONResponse({"error": str(e)}, 409)
            except (ValueError, FileNotFoundError) as e:
                return JSONResponse({"error": str(e)}, 400)
            return out if isinstance(out, Response) else JSONResponse(out)
        return handle

    def report() -> Response:
        return Response(api.report(), media_type="text/markdown",
                        headers={"Content-Disposition": f'attachment; filename="sectest-{datetime.now():%Y-%m-%d}.md"'})

    def address(req: Request) -> str:
        return req.client.host if req.client else ""

    def signed_in(req: Request, token: str) -> Response:
        res = Response(status_code=204)
        res.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=req.url.scheme == "https")
        return res

    def too_many(e: Locked) -> Response:
        minutes = max(1, math.ceil(e.wait / 60))
        return JSONResponse({"error": f"Too many failed attempts. Try again in {minutes} minute{'s' if minutes != 1 else ''}."},
                            429, headers={"Retry-After": str(math.ceil(e.wait))})

    def credentials(body: dict, *keys: str) -> list[str]:
        values = [body.get(k) for k in keys]
        if not all(isinstance(v, str) for v in values):
            raise ValueError(f"send {' and '.join(keys)}")
        return values

    async def me(req: Request) -> Response:
        if not auth.enabled:
            return JSONResponse({"auth": False})
        s = auth.session(req.cookies.get(COOKIE))
        if s is None:
            return JSONResponse({"error": "Sign in first"}, 401)
        return JSONResponse({"auth": True, "username": auth.username, "password_change_required": not s.full})

    async def login(req: Request) -> Response:
        if not auth.enabled:
            return JSONResponse({"error": "No password is set, so there is nothing to sign in to"}, 404)
        try:
            username, password = credentials(await _body(req), "username", "password")
            token = await run_in_threadpool(auth.login, username, password, address(req))
        except ValueError as e:
            return JSONResponse({"error": str(e)}, 400)
        except Locked as e:
            log.warning("sign-in refused from %s: too many failed attempts", address(req))
            return too_many(e)
        if token is None:
            log.warning("sign-in failed from %s", address(req))
            await asyncio.sleep(FAIL_DELAY)
            return JSONResponse({"error": "Wrong username or password."}, 401)
        log.info("signed in from %s", address(req))
        return signed_in(req, token)

    async def logout(req: Request) -> Response:
        auth.logout(req.cookies.get(COOKIE))
        res = Response(status_code=204)
        res.delete_cookie(COOKIE, httponly=True, samesite="strict", secure=req.url.scheme == "https")
        return res

    async def change_password(req: Request) -> Response:
        try:
            current, new = credentials(await _body(req), "current_password", "new_password")
            token = await run_in_threadpool(auth.change_password, current, new, address(req))
        except ValueError as e:
            return JSONResponse({"error": str(e)}, 400)
        except Locked as e:
            log.warning("password change refused from %s: too many failed attempts", address(req))
            return too_many(e)
        log.info("password changed from %s; other sessions signed out", address(req))
        return signed_in(req, token)

    async def index(req: Request) -> Response:
        return Response((STATIC / "index.html").read_text(), media_type="text/html")

    app = Starlette(routes=[
        Route("/", index),
        Route("/api/health", lambda _: JSONResponse({"status": "ok"})),
        Route("/api/auth/me", me),
        Route("/api/auth/login", login, methods=["POST"]),
        Route("/api/auth/logout", logout, methods=["POST"]),
        Route("/api/auth/password", change_password, methods=["POST"]),
        Route("/api/overview", endpoint(api.overview)),
        Route("/api/findings", endpoint(api.findings)),
        Route("/api/findings/{fid}", endpoint(api.finding)),
        Route("/api/findings/{fid}/{action}", endpoint(api.act, True), methods=["POST"]),
        Route("/api/assets", endpoint(api.assets)),
        Route("/api/traffic", endpoint(api.traffic)),
        Route("/api/runs", endpoint(lambda: {"runs": engine.store.runs()})),
        Route("/api/config", endpoint(api.config)),
        Route("/api/report", endpoint(report)),
        Route("/api/status", endpoint(engine.status)),
        Route("/api/scope/check", endpoint(api.check_scope, True), methods=["POST"]),
        Route("/api/scan", endpoint(api.scan, True), methods=["POST"]),
        Route("/api/scan/stop", endpoint(lambda _: {"stopped": engine.stop()}, True), methods=["POST"]),
        Route("/api/schedule", endpoint(engine.set_schedule, True), methods=["PUT"]),
        Mount("/static", StaticFiles(directory=STATIC)),
    ])
    return Guard(app, auth)


def serve(config_path: str, host: str, port: int) -> int:
    import uvicorn

    # scan activity goes to the container log; only our own logger, as httpx would log the alert URL
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s %(message)s", "%H:%M:%S"))
    logging.getLogger("sectest").addHandler(handler)
    logging.getLogger("sectest").setLevel(logging.INFO)

    password = os.environ.get("SECTEST_PASSWORD") or None
    if not password and not is_loopback(host):
        print(f"error: refusing to listen on {host} without a password. Set SECTEST_PASSWORD.")
        return 1
    username = os.environ.get("SECTEST_USERNAME") or "admin"
    store = Store(report_dir(load_config(config_path)) / "sectest.db")
    engine = Engine(config_path, store)
    app = create_app(engine, password, username)
    engine.run_scheduler()
    print(f"dashboard on http://{'localhost' if is_loopback(host) else host}:{port}", flush=True)
    if app.auth.enabled and app.auth.needs_setup:
        print(f"No password chosen yet: sign in as '{username}' with SECTEST_PASSWORD, then choose one.", flush=True)
    try:
        uvicorn.run(app, host=host, port=port, log_level="warning", proxy_headers=False, server_header=False)
    finally:
        engine.close()
        store.close()
    return 0
