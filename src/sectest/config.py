from __future__ import annotations

import os
from pathlib import Path

import yaml

from .scope import Scope


def load_config(path: str | Path) -> dict:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"config not found: {p} (copy config.example.yaml to config.yaml)")
    cfg = yaml.safe_load(p.read_text()) or {}
    cfg["_scope"] = Scope.from_config(cfg.get("scope") or {})
    return cfg


def report_dir(cfg: dict) -> Path:
    """SECTEST_REPORTS wins (the Docker image sets it to the mounted volume)."""
    return Path(os.environ.get("SECTEST_REPORTS") or (cfg.get("report") or {}).get("dir") or "reports")
