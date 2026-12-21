from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .findings import ScanResult, Severity

_COLOURS = {Severity.CRITICAL: "\033[41;97m", Severity.HIGH: "\033[91m", Severity.MEDIUM: "\033[93m",
            Severity.LOW: "\033[96m", Severity.INFO: "\033[90m"}
_RESET = "\033[0m"


def write_json(results: list[ScanResult], out_dir: str | Path) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = out / f"scan-{stamp}.json"
    path.write_text(json.dumps({"generated": stamp, "results": [r.to_dict() for r in results]}, indent=2))
    (out / "latest.json").write_text(path.read_text())
    return path


def print_summary(results: list[ScanResult], min_severity: Severity = Severity.LOW, colour: bool = True) -> None:
    for r in results:
        print(f"\n== {r.scanner} ({r.started} -> {r.finished}) ==")
        counts = {s: 0 for s in Severity}
        for f in r.findings:
            counts[f.severity] += 1
        print("   " + "  ".join(f"{s.name.lower()}: {n}" for s, n in sorted(counts.items(), reverse=True)))
        for f in sorted(r.findings, key=lambda f: -f.severity):
            if f.severity < min_severity:
                continue
            tag = f"[{f.severity.name}]"
            if colour:
                tag = _COLOURS[f.severity] + tag + _RESET
            print(f" {tag} {f.target}  {f.title}")
            if f.detail:
                print(f"        {f.detail}")
        for e in r.errors:
            print(f" [ERROR] {e}")
