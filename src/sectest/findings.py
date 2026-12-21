"""Common result types shared by every scanner."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name.lower()


@dataclass
class Finding:
    check: str              # e.g. "lan.risky_port"
    severity: Severity
    target: str             # host, ip:port, or domain
    title: str
    detail: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.name.lower()
        return d


@dataclass
class ScanResult:
    scanner: str
    started: str
    finished: str
    data: dict[str, Any] = field(default_factory=dict)   # raw inventory
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanner": self.scanner,
            "started": self.started,
            "finished": self.finished,
            "data": self.data,
            "findings": [f.to_dict() for f in sorted(self.findings, key=lambda f: -f.severity)],
            "errors": self.errors,
        }
