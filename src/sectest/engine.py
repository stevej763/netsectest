"""Runs scans in the background for the dashboard: one at a time, with progress, stop, re-test and a schedule."""
from __future__ import annotations

import copy
import logging
import threading
import time
from collections import deque
from datetime import datetime, timedelta
from pathlib import Path

import httpx

from .config import load_config
from .findings import ScanResult, Severity
from .monitor import Monitor, ScanStopped
from .scanners import external, lan, subdomains, traffic
from .store import Store, split_port
from .targets import classify_all, defaults

log = logging.getLogger("sectest")

SCANNERS = {"lan": lan.run, "external": external.run, "subdomains": subdomains.run, "traffic": traffic.run}
TARGETLESS = {"traffic"}  # listens on an interface instead of taking targets
INTENSITIES = ("gentle", "normal", "thorough")
SCHEDULE_DEFAULT = {"enabled": False, "weekday": 6, "time": "03:00", "checks": ["lan", "external", "subdomains"],
                    "targets": [], "intensity": "normal"}
HEARTBEAT = 15  # seconds between progress lines in the log
_LATE = timedelta(hours=6)  # a weekly run missed by more than this (machine off) waits for the next week


class Busy(Exception):
    pass


def scan_config(cfg: dict, targets: list[dict], intensity: str) -> dict:
    """The loaded config, narrowed to these classified targets and this intensity."""
    out = {k: copy.deepcopy(v) for k, v in cfg.items() if k != "_scope"}
    by = {kind: [t["target"] for t in targets if t["ok"] and t["kind"] == kind] for kind in SCANNERS}
    for name in SCANNERS:
        out[name] = out.get(name) or {}
    out["lan"]["targets"] = by["lan"]
    out["subdomains"]["domains"] = by["subdomains"]
    ext = out["external"]
    ext["only_ips"] = by["external"]
    if str(ext.get("public_ip") or "auto") == "auto":
        ext["public_ip"] = "auto"
    elif by["external"]:
        ext["public_ip"] = by["external"][0]
    for name in ("lan", "external"):
        if intensity == "gentle":
            out[name].update(ports="top:100", extra_args=["-T3", "--max-rate", "100"])
        elif intensity == "thorough":
            out[name].update(ports="all", timeout=8 * 3600)
    return out


def listen_label(cfg: dict) -> str:
    name = str((cfg.get("traffic") or {}).get("interface") or "auto")
    return f"listen on {'the default interface' if name == 'auto' else name}"


def next_run(schedule: dict, after: datetime) -> datetime:
    hour, minute = map(int, schedule["time"].split(":"))
    at = after.replace(hour=hour, minute=minute, second=0, microsecond=0)
    at += timedelta(days=(schedule["weekday"] - at.weekday()) % 7)
    return at if at > after else at + timedelta(days=7)


class Engine:
    def __init__(self, config_path: str | Path, store: Store, scanners: dict | None = None) -> None:
        self.config_path = config_path
        self.store = store
        self.scanners = scanners or SCANNERS
        self._lock = threading.Lock()
        self._current: dict | None = None
        self._monitor: Monitor | None = None
        self._thread: threading.Thread | None = None
        self._last_retest: dict | None = None
        self._closing = threading.Event()
        store.mark_interrupted()

    def config(self) -> dict:
        """Re-read on every use, so scope edits apply without a restart."""
        return load_config(self.config_path)

    # --------------------------------------------------------------- status
    def status(self) -> dict:
        with self._lock:
            cur = None
            if self._current:
                c = self._current
                done = sum(k["fraction"] for k in c["checks"])
                cur = {**{k: v for k, v in c.items() if k != "t0"}, "log": list(c["log"]),
                       "checks": [dict(k) for k in c["checks"]], "elapsed": int(time.monotonic() - c["t0"]),
                       "progress": round(100 * done / len(c["checks"]))}
            return {"current": cur, "last_retest": self._last_retest}

    def wait(self, timeout: float | None = None) -> None:
        t = self._thread
        if t:
            t.join(timeout)

    def stop(self) -> bool:
        with self._lock:
            if not self._monitor or not self._current:
                return False
            self._current["stopping"] = True
            monitor = self._monitor
        monitor.stop()
        return True

    def close(self) -> None:
        self._closing.set()
        self.stop()
        self.wait(10)

    # ---------------------------------------------------------------- start
    def start_scan(self, checks: list[str], targets: list[str], intensity: str = "normal", kind: str = "manual") -> int:
        cfg = self.config()
        if intensity not in INTENSITIES:
            raise ValueError("unknown intensity")
        checks = [c for c in SCANNERS if c in checks]
        if not checks:
            raise ValueError("pick at least one check")
        classified = classify_all(cfg, cfg["_scope"], targets or defaults(cfg, cfg["_scope"]))
        allowed = [t for t in classified if t["ok"]]
        kinds = {t["kind"] for t in allowed} | TARGETLESS
        checks = [c for c in checks if c in kinds]
        if not checks:
            raise ValueError("none of the in-scope targets fit the checks you picked")
        scan_cfg = scan_config(cfg, allowed, intensity)
        shown = [t["target"] for t in allowed if t["kind"] in checks] + [listen_label(cfg)] * ("traffic" in checks)
        return self._launch(kind, checks, shown, intensity, scan_cfg, cfg["_scope"])

    def start_retest(self, fid: str) -> int:
        f = self.store.finding(fid)
        if not f:
            raise KeyError(fid)
        cfg = self.config()
        scope, name = cfg["_scope"], f["scanner"]
        if name == "traffic":  # listen again; the capture itself says what it could re-check
            return self._launch("retest", [name], [f["target"]], "", scan_config(cfg, [], "normal"), scope, only=fid)
        host, port = split_port(f["target"])
        if name == "subdomains":
            host = host.removeprefix("*.")
        targets = classify_all(cfg, scope, [host])
        if not targets[0]["ok"]:
            raise ValueError(f"{host} is no longer in scope")
        c = scan_config(cfg, targets, "normal")
        if name == "lan":
            c["lan"].update(targets=[host], ports=[port])
        elif name == "external":
            internetdb = f["check"].startswith("external.internetdb")
            c["external"].update(ports=[port], port_scan=not internetdb, use_internetdb=internetdb, only_ips=[host])
        else:
            parents = [d for d in (cfg.get("subdomains") or {}).get("domains") or scope.domains
                       if host == d or host.endswith("." + d)]
            c["subdomains"].update(domains=parents[:1] or [host], names=[host], use_crtsh=False, bruteforce=False)
        return self._launch("retest", [name], [f["target"]], "", c, scope, only=fid)

    def _launch(self, kind, checks, targets, intensity, cfg, scope, only=None) -> int:
        with self._lock:
            if self._current:
                raise Busy("a scan is already running")
            run_id = self.store.start_run(kind, checks, targets, intensity)
            self._monitor = Monitor()
            self._current = {
                "id": run_id, "kind": kind, "finding": only, "intensity": intensity, "targets": targets,
                "stopping": False, "log": deque(maxlen=500), "t0": time.monotonic(),
                "checks": [{"name": c, "status": "queued", "label": "Queued", "fraction": 0.0, "error": ""}
                           for c in checks]}
            self._thread = threading.Thread(target=self._work, args=(run_id, cfg, scope, only), daemon=True)
            self._thread.start()
        return run_id

    # --------------------------------------------------------------- worker
    def _say(self, text: str) -> None:
        text = "".join(c if c.isprintable() else "?" for c in text)  # names come from the network
        log.info("%s", text)
        with self._lock:
            if self._current:
                self._current["log"].append(f"{datetime.now():%H:%M:%S} {text}")

    def _work(self, run_id: int, cfg: dict, scope, only: str | None) -> None:
        cur = self._current
        assert cur is not None
        stopper = self._monitor
        assert stopper is not None
        results: list[ScanResult] = []
        status, diff = "failed", {"new": 0, "fixed": 0, "unchanged": 0, "new_ids": []}
        self._say(f"{cur['kind']} {'of' if only else 'scan of'} {', '.join(cur['targets'])}"
                  + (f", {cur['intensity']} intensity" if cur["intensity"] else ""))
        said = 0.0
        try:
            for check in cur["checks"]:
                def on_progress(fraction: float, label: str, check=check) -> None:
                    nonlocal said
                    with self._lock:
                        check["fraction"] = max(check["fraction"], min(fraction, 0.99))
                        check["label"] = label or "Scanning"
                        percent = round(100 * check["fraction"])
                    if time.monotonic() - said >= HEARTBEAT:
                        said = time.monotonic()
                        self._say(f"{check['name']} {percent}%: {check['label']}")

                if stopper.stopped:
                    check.update(status="stopped", label="Stopped")
                    continue
                with self._lock:
                    check.update(status="running", label="Starting")
                self._say(f"{check['name']} scan started")
                said = time.monotonic()
                stopper._on_progress, stopper._on_log = on_progress, self._say
                try:
                    res = self.scanners[check["name"]](cfg, scope, monitor=stopper)
                    results.append(res)
                    note = _done_note(res)
                    with self._lock:
                        check.update(status="done", label=note, fraction=1.0, error="; ".join(res.errors))
                    self._say(f"{check['name']} scan {note[0].lower()}{note[1:]}")
                    for e in res.errors:
                        self._say(f"warning: {e}")
                except ScanStopped:
                    check.update(status="stopped", label="Stopped")
                except Exception as e:
                    with self._lock:
                        check.update(status="failed", label="Failed", fraction=1.0, error=str(e))
                    self._say(f"{check['name']} failed: {e}")
            status = "stopped" if stopper.stopped else "done" if results else "failed"
        finally:
            saved = [{k: c[k] for k in ("name", "status", "error", "label")} for c in cur["checks"]]
            try:
                diff = self.store.finish_run(run_id, status, saved, results, only)
                for f in filter(None, map(self.store.finding, diff["new_ids"])):
                    self._say(f"new finding [{f['severity']}] {f['title']} ({f['target']})")
                self._say(f"finished ({status}) in {int(time.monotonic() - cur['t0'])}s: {diff['new']} new, "
                          f"{diff['fixed']} fixed, {diff['unchanged']} unchanged")
                if only:
                    self._finish_retest(run_id, only, saved[0])
            except Exception:
                log.exception("could not save run %s", run_id)
            with self._lock:
                self._current = self._monitor = None
        if cur["kind"] == "schedule":
            self._alert(diff["new_ids"], [c for c in saved if c["status"] == "failed"])

    def _finish_retest(self, run_id: int, fid: str, check: dict) -> None:
        f = self.store.finding(fid)
        started = self.store.run_results(run_id)
        if not f or not started:
            return
        if check["status"] == "failed":
            outcome, text = "unknown", f"Re-test failed: {check['error']}"
        elif check["status"] == "stopped":
            outcome, text = "unknown", "Re-test stopped"
        elif not f["present"]:
            outcome, text = "fixed", "Re-test passed: no longer present"
        elif f["last_seen"] >= started["started"]:
            outcome, text = "present", "Re-tested: still present"
        elif f["scanner"] == "traffic":
            outcome, text = "unknown", "Re-test couldn't confirm either way: the capture didn't see this traffic again"
        else:
            outcome, text = "unknown", "Re-test couldn't confirm either way: the target didn't answer"
        if outcome != "fixed":  # the fix itself is already in the history
            self.store.note_event(fid, text)
        with self._lock:
            self._last_retest = {"run": run_id, "finding": fid, "outcome": outcome, "text": text}

    # ------------------------------------------------------------- schedule
    def schedule(self) -> dict:
        s = {**SCHEDULE_DEFAULT, **(self.store.get("schedule") or {})}
        s["next"] = self.store.get("next_run") if s["enabled"] else None
        return s

    def set_schedule(self, new: dict) -> dict:
        s = {k: new.get(k, v) for k, v in {**SCHEDULE_DEFAULT, **(self.store.get("schedule") or {})}.items()}
        try:
            datetime.strptime(s["time"], "%H:%M")
            valid = (type(s["enabled"]) is bool and type(s["weekday"]) is int and 0 <= s["weekday"] <= 6
                     and s["intensity"] in INTENSITIES and s["checks"] and set(s["checks"]) <= set(SCANNERS)
                     and all(isinstance(t, str) for t in s["targets"]))
        except (TypeError, ValueError):
            valid = False
        if not valid:
            raise ValueError("invalid schedule")
        self.store.put("schedule", s)
        self.store.put("next_run", next_run(s, datetime.now()).isoformat() if s["enabled"] else None)
        return self.schedule()

    def tick(self, at: datetime | None = None) -> bool:
        """Start the scheduled scan if it is due. Returns True if one started."""
        at = at or datetime.now()
        s = self.schedule()
        if not s["enabled"] or not s["next"]:
            return False
        due = datetime.fromisoformat(s["next"])
        if at < due:
            return False
        if at - due <= _LATE:
            try:
                self.start_scan(s["checks"], s["targets"], s["intensity"], kind="schedule")
            except Busy:
                return False  # try again on the next tick
            except Exception as e:
                log.error("scheduled scan could not start: %s", e)
                self.store.put("next_run", next_run(s, at).isoformat())
                return False
        self.store.put("next_run", next_run(s, at).isoformat())
        return at - due <= _LATE

    def run_scheduler(self) -> None:
        def loop() -> None:
            while not self._closing.wait(20):
                try:
                    self.tick()
                except Exception:
                    log.exception("scheduler error")
        threading.Thread(target=loop, daemon=True).start()

    def _alert(self, new_ids: list[str], failed: list[dict]) -> None:
        found = [f for f in map(self.store.finding, new_ids) if f and Severity[f["severity"].upper()] >= Severity.HIGH]
        lines = [f"[{f['severity']}] {f['title']} ({f['target']})" for f in found]
        lines += [f"{c['name']} scan failed: {c['error']}" for c in failed]
        if not lines:
            return
        try:
            url = (self.config().get("alerts") or {}).get("webhook_url")
            if url:
                httpx.post(url, content="sectest weekly scan\n" + "\n".join(lines), timeout=15).raise_for_status()
        except Exception as e:
            log.error("could not send alert: %s", type(e).__name__)  # the URL can hold a secret


def _done_note(res: ScanResult) -> str:
    if res.scanner == "lan":
        n = res.data.get("live_hosts", 0)
        return f"Done · {n} host{'' if n == 1 else 's'}"
    if res.scanner == "traffic":
        n, mb = len(res.data.get("devices", [])), res.data.get("bytes", 0) / 1e6
        return f"Done · {n} device{'' if n == 1 else 's'}, {mb:.1f} MB"
    if res.scanner == "subdomains":
        n = sum(1 for d in res.data.get("domains", {}).values() for r in d["records"].values() if r["status"] == "ok")
        return f"Done · {n} name{'' if n == 1 else 's'}"
    n = sum(p["state"] == "open" for h in res.data.get("hosts", []) for p in h["ports"])
    return f"Done · {n} open port{'' if n == 1 else 's'}"
