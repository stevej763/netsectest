"""SQLite history: runs, findings across runs, their state, and assets.

A finding is identified by check + target. It is only marked fixed when a later
scan actually looked at that target again and no longer saw it: a host that was
switched off, a port outside the scanned range or a failed lookup proves nothing.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .findings import ScanResult, Severity
from .scanners.nmap import port_in_spec

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, status TEXT NOT NULL, started TEXT NOT NULL, finished TEXT,
  intensity TEXT, targets TEXT NOT NULL DEFAULT '[]', checks TEXT NOT NULL DEFAULT '[]',
  results TEXT, new INTEGER, fixed INTEGER, unchanged INTEGER, grade TEXT);
CREATE TABLE IF NOT EXISTS findings(
  id TEXT PRIMARY KEY, scanner TEXT NOT NULL, "check" TEXT NOT NULL, target TEXT NOT NULL,
  severity INTEGER NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL, evidence TEXT NOT NULL,
  present INTEGER NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, last_new TEXT NOT NULL,
  new_in_run INTEGER, fixed_at TEXT, mark TEXT, note TEXT NOT NULL DEFAULT '', snooze_until TEXT);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, finding TEXT NOT NULL, at TEXT NOT NULL, text TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_finding ON events(finding);
CREATE TABLE IF NOT EXISTS assets(
  zone TEXT NOT NULL, address TEXT NOT NULL, data TEXT NOT NULL, last_seen TEXT NOT NULL, PRIMARY KEY(zone, address));
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""
_NAMES = {"lan": "LAN scan", "external": "external scan", "subdomains": "subdomain scan", "traffic": "traffic capture"}


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def finding_id(check: str, target: str) -> str:
    return hashlib.sha256(f"{check}|{target}".encode()).hexdigest()[:16]


def split_port(target: str) -> tuple[str, int | None]:
    """"192.168.1.5:80/tcp" -> ("192.168.1.5", 80); a bare address or name has no port."""
    if "/" in target:
        host, port = target.rsplit("/", 1)[0].rsplit(":", 1)
        return host, int(port)
    return target, None


def covered(check: str, target: str, res: ScanResult) -> bool:
    """Did this result look at the thing the finding is about?"""
    d = res.data
    if res.scanner == "subdomains":
        return any(target in dom.get("checked", []) for dom in d.get("domains", {}).values())
    if res.scanner == "traffic":  # the capture lists what it saw again without the problem
        checked = d.get("checked", [])
        return f"{check}|{target}" in checked or f"{check}|*" in checked
    if check.startswith("external.internetdb"):
        return bool(d.get("internetdb_checked")) and d.get("public_ip") == target
    host, port = split_port(target)
    return (port is not None and any(h["address"] == host for h in d.get("hosts", []))
            and port_in_spec(port, d.get("ports_scanned", "")))


def grade(open_findings: list[dict]) -> tuple[str, str]:
    """Letter plus the reason for it. Only open findings count."""
    n = {s: 0 for s in Severity}
    for f in open_findings:
        n[Severity[f["severity"].upper()]] += 1
    crit, high, med = n[Severity.CRITICAL], n[Severity.HIGH], n[Severity.MEDIUM]
    if any(f["severity"] == "critical" and f["scanner"] == "external" for f in open_findings):
        return "F", "A critical issue is reachable from the internet"
    if crit > 1:
        return "F", f"{crit} critical findings are open"
    if crit:
        return "D", "1 critical finding holds this at D"
    if high > 2:
        return "D", f"{high} high findings hold this at D"
    if high:
        return "C", f"{high} high finding{'s hold' if high > 1 else ' holds'} this at C"
    if med > 2:
        return "B", f"{med} medium findings block an A"
    return "A", "Nothing high or critical is open"


class Store:
    def __init__(self, path: str | Path) -> None:
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(path, check_same_thread=False, timeout=30)
        self._db.row_factory = sqlite3.Row
        with self._lock, self._db:
            self._db.executescript(_SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _all(self, sql: str, *args) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    def _exec(self, sql: str, *args) -> int:
        with self._lock, self._db:
            return self._db.execute(sql, args).lastrowid or 0

    # ------------------------------------------------------------- settings
    def get(self, key: str, default=None):
        rows = self._all("SELECT value FROM settings WHERE key=?", key)
        return json.loads(rows[0]["value"]) if rows else default

    def put(self, key: str, value) -> None:
        self._exec("INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                   key, json.dumps(value))

    # ----------------------------------------------------------------- runs
    def start_run(self, kind: str, checks: list[str], targets: list[str], intensity: str = "") -> int:
        return self._exec("INSERT INTO runs(kind,status,started,intensity,targets,checks) VALUES(?,?,?,?,?,?)",
                          kind, "running", now(), intensity, json.dumps(targets),
                          json.dumps([{"name": c, "status": "queued", "error": ""} for c in checks]))

    def mark_interrupted(self) -> None:
        self._exec("UPDATE runs SET status='interrupted', finished=? WHERE status='running'", now())

    def finish_run(self, run_id: int, status: str, checks: list[dict], results: list[ScanResult],
                   only: str | None = None) -> dict:
        """Merge results into the findings history and close the run.

        `only` limits the merge to one finding id (a re-test).
        """
        with self._lock, self._db:
            diff = self._merge(run_id, results, only)
            letter = grade(self.findings("open"))[0]
            self._db.execute(
                "UPDATE runs SET status=?, finished=?, checks=?, results=?, new=?, fixed=?, unchanged=?, grade=? WHERE id=?",
                (status, now(), json.dumps(checks), json.dumps([r.to_dict() for r in results]),
                 diff["new"], diff["fixed"], diff["unchanged"], letter, run_id))
        return diff

    def _event(self, fid: str, at: str, text: str) -> None:
        self._db.execute("INSERT INTO events(finding,at,text) VALUES(?,?,?)", (fid, at, text))

    def _merge(self, run_id: int, results: list[ScanResult], only: str | None) -> dict:
        db, diff, at = self._db, {"new": 0, "fixed": 0, "unchanged": 0, "new_ids": []}, now()
        for res in results:
            where = _NAMES.get(res.scanner, res.scanner)
            seen: set[str] = set()
            for f in sorted(res.findings, key=lambda f: -f.severity):
                fid = finding_id(f.check, f.target)
                if fid in seen or (only and fid != only):
                    continue
                seen.add(fid)
                old = db.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
                values = (int(f.severity), f.title, f.detail, json.dumps(f.evidence))
                fresh = old is None or not old["present"]
                if old is None:
                    db.execute("INSERT INTO findings(id,scanner,\"check\",target,severity,title,detail,evidence,present,"
                               "first_seen,last_seen,last_new,new_in_run) VALUES(?,?,?,?,?,?,?,?,1,?,?,?,?)",
                               (fid, res.scanner, f.check, f.target, *values, at, at, at, run_id))
                    self._event(fid, at, f"First seen in {where}")
                else:
                    db.execute("UPDATE findings SET severity=?, title=?, detail=?, evidence=?, present=1, last_seen=?,"
                               " fixed_at=NULL WHERE id=?", (*values, at, fid))
                    if fresh:
                        db.execute("UPDATE findings SET last_new=?, new_in_run=? WHERE id=?", (at, run_id, fid))
                        self._event(fid, at, f"Came back in {where}")
                    if old["mark"] and f.severity > old["severity"]:
                        db.execute("UPDATE findings SET mark=NULL, snooze_until=NULL WHERE id=?", (fid,))
                        self._event(fid, at, f"Reopened: severity rose to {f.severity.name.lower()}")
                if f.severity > Severity.INFO and not self._is_marked(fid, at):
                    diff["new" if fresh else "unchanged"] += 1
                    if fresh:
                        diff["new_ids"].append(fid)
            gone = db.execute("SELECT * FROM findings WHERE scanner=? AND present=1", (res.scanner,)).fetchall()
            for row in gone:
                if row["id"] in seen or (only and row["id"] != only) or not covered(row["check"], row["target"], res):
                    continue
                if row["severity"] > Severity.INFO and not self._is_marked(row["id"], at):
                    diff["fixed"] += 1
                db.execute("UPDATE findings SET present=0, fixed_at=? WHERE id=?", (at, row["id"]))
                self._event(row["id"], at, f"No longer present in {where}")
            if not only:
                for h in res.data.get("hosts", []):
                    db.execute("INSERT INTO assets VALUES(?,?,?,?) ON CONFLICT(zone,address) DO UPDATE SET "
                               "data=excluded.data, last_seen=excluded.last_seen",
                               (res.scanner, h["address"], json.dumps(h), at))
        return diff

    def _is_marked(self, fid: str, at: str) -> bool:
        r = self._db.execute("SELECT mark, snooze_until FROM findings WHERE id=?", (fid,)).fetchone()
        return bool(r and (r["mark"] == "expected" or (r["mark"] == "snoozed" and r["snooze_until"] > at)))

    @staticmethod
    def _run(row: sqlite3.Row) -> dict:
        d = {k: row[k] for k in row.keys() if k != "results"}
        d["targets"], d["checks"] = json.loads(row["targets"]), json.loads(row["checks"])
        return d

    def runs(self, limit: int = 50) -> list[dict]:
        return [self._run(r) for r in self._all(
            "SELECT * FROM runs WHERE kind!='retest' AND status!='running' ORDER BY id DESC LIMIT ?", limit)]

    def run_results(self, run_id: int) -> dict | None:
        rows = self._all("SELECT * FROM runs WHERE id=?", run_id)
        return {**self._run(rows[0]), "results": json.loads(rows[0]["results"] or "[]")} if rows else None

    # ------------------------------------------------------------- findings
    @staticmethod
    def _finding(row: sqlite3.Row) -> dict:
        d = dict(row)
        d["severity"] = Severity(row["severity"]).name.lower()
        d["evidence"] = json.loads(row["evidence"])
        if not row["present"]:
            d["state"] = "fixed"
        elif row["mark"] == "expected":
            d["state"] = "expected"
        elif row["mark"] == "snoozed" and row["snooze_until"] > now():
            d["state"] = "snoozed"
        else:
            d["state"] = "open"
        return d

    def findings(self, state: str | None = None, include_info: bool = False) -> list[dict]:
        rows = self._all("SELECT * FROM findings WHERE severity>=? ORDER BY severity DESC, last_new DESC, target",
                         0 if include_info else 1)
        out = [self._finding(r) for r in rows]
        return [f for f in out if state is None or f["state"] == state]

    def finding(self, fid: str) -> dict | None:
        rows = self._all("SELECT * FROM findings WHERE id=?", fid)
        if not rows:
            return None
        events = self._all("SELECT at, text FROM events WHERE finding=? ORDER BY id DESC LIMIT 30", fid)
        return {**self._finding(rows[0]), "history": [dict(e) for e in events]}

    def mark(self, fid: str, mark: str | None, note: str = "", days: int = 30) -> None:
        until = None
        if mark == "snoozed":
            until = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat(timespec="seconds")
        text = {"expected": "Marked as expected" + (f": {note}" if note else ""),
                "snoozed": f"Snoozed for {days} days", None: "Reopened"}[mark]
        with self._lock, self._db:
            self._db.execute("UPDATE findings SET mark=?, note=?, snooze_until=? WHERE id=?", (mark, note, until, fid))
            self._event(fid, now(), text)

    def note_event(self, fid: str, text: str) -> None:
        with self._lock, self._db:
            self._event(fid, now(), text)

    # --------------------------------------------------------------- assets
    def assets(self, zone: str) -> list[dict]:
        rows = self._all("SELECT * FROM assets WHERE zone=?", zone)
        out = [{**json.loads(r["data"]), "last_seen": r["last_seen"]} for r in rows]
        return sorted(out, key=lambda h: (ipaddress.ip_address(h["address"]).version,
                                          int(ipaddress.ip_address(h["address"]))))
