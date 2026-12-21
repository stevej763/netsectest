"""Lets a caller follow a running scanner and stop it."""
from __future__ import annotations

import subprocess
import threading
from collections.abc import Callable


class ScanStopped(Exception):
    pass


class Monitor:
    """Scanners call progress/log/check. The default one ignores everything."""

    def __init__(self, on_progress: Callable[[float, str], None] | None = None,
                 on_log: Callable[[str], None] | None = None) -> None:
        self._on_progress = on_progress
        self._on_log = on_log
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._proc: subprocess.Popen | None = None

    def progress(self, fraction: float, label: str = "") -> None:
        if self._on_progress:
            self._on_progress(max(0.0, min(1.0, fraction)), label)

    def log(self, text: str) -> None:
        if self._on_log:
            self._on_log(text)

    def attach(self, proc: subprocess.Popen | None) -> None:
        """Register the child process that stop() should end."""
        with self._lock:
            self._proc = proc
            if proc is not None and self._stop.is_set():
                proc.terminate()

    def stop(self) -> None:
        self._stop.set()
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                self._proc.terminate()

    @property
    def stopped(self) -> bool:
        return self._stop.is_set()

    def check(self) -> None:
        if self._stop.is_set():
            raise ScanStopped("scan stopped")

    def stage(self, start: float, end: float) -> "Monitor":
        return _Stage(self, start, end)


class _Stage(Monitor):
    """Maps a sub-task's 0..1 progress onto a slice of its parent's."""

    def __init__(self, parent: Monitor, start: float, end: float) -> None:
        self.parent, self.start, self.end = parent, start, end

    def progress(self, fraction: float, label: str = "") -> None:
        self.parent.progress(self.start + (self.end - self.start) * max(0.0, min(1.0, fraction)), label)

    def log(self, text: str) -> None:
        self.parent.log(text)

    def attach(self, proc: subprocess.Popen | None) -> None:
        self.parent.attach(proc)

    def stop(self) -> None:
        self.parent.stop()

    @property
    def stopped(self) -> bool:
        return self.parent.stopped

    def check(self) -> None:
        self.parent.check()

    def stage(self, start: float, end: float) -> Monitor:
        return _Stage(self, start, end)
