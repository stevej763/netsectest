"""Thin nmap wrapper: builds a safe command line, runs it, parses the XML."""
from __future__ import annotations

import functools
import os
import shutil
import re
import subprocess
import sys
import tempfile
import threading
import xml.etree.ElementTree as ET
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field

from ..monitor import Monitor

# extra_args is an allowlist: timing, rate, retries, interface, DNS and ping style. Anything else is refused,
# because nmap accepts scripts, UDP and output files in many spellings (-sCV, -sSU, --script=...), and any bare
# word would be read as one more target, outside the scope check.
_NUMBER = r"\d+(\.\d+)?"
_TIME = r"\d+(\.\d+)?(ms|s|m|h)?"
_FLAGS = re.compile(r"-T[0-5]|-n|-6|-Pn|-P[EPM]|-P[SA][\d,-]*|--system-dns|--defeat-rst-ratelimit")
_VALUED = {
    "--max-rate": _NUMBER, "--min-rate": _NUMBER, "--max-retries": r"\d+",
    "--min-parallelism": r"\d+", "--max-parallelism": r"\d+",
    "--host-timeout": _TIME, "--scan-delay": _TIME, "--max-scan-delay": _TIME,
    "--min-rtt-timeout": _TIME, "--max-rtt-timeout": _TIME, "--initial-rtt-timeout": _TIME,
    "-e": r"[\w.:-]+", "--dns-servers": r"[\w.:,-]+",
}


def check_extra_args(extra: list[str]) -> list[str]:
    """Raise ValueError unless every argument is on the allowlist. Returns them unchanged."""
    args = [str(a) for a in extra]
    i = 0
    while i < len(args):
        a = args[i]
        name, eq, value = a.partition("=")
        if not eq and _FLAGS.fullmatch(a):
            i += 1
            continue
        if name in _VALUED:
            if not eq:
                if i + 1 >= len(args):
                    raise ValueError(f"nmap argument {a!r} needs a value")
                value, i = args[i + 1], i + 1
            if not re.fullmatch(_VALUED[name], value):
                raise ValueError(f"nmap argument {name} {value!r}: value not allowed")
            i += 1
            continue
        raise ValueError(f"nmap argument {a!r} is not allowed. extra_args takes timing and rate options only "
                         f"(-T0..-T5, --max-rate, --host-timeout, -e and similar); targets go in the targets list")
    return args


@dataclass
class Port:
    port: int
    protocol: str
    state: str
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""  # "ssl" if nmap detected TLS wrapping

    @property
    def banner(self) -> str:
        return " ".join(x for x in (self.product, self.version, self.extrainfo) if x)


@dataclass
class Host:
    address: str
    state: str = "up"
    hostnames: list[str] = field(default_factory=list)
    mac: str = ""
    vendor: str = ""
    ports: list[Port] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["ports"] = [asdict(p) for p in self.ports]
        return d


def port_args(spec: str | list | int | None) -> list[str]:
    if spec is None:
        return []
    if isinstance(spec, list):
        return ["-p", ",".join(str(p) for p in spec)]
    spec = str(spec)
    if spec.startswith("top:"):
        return ["--top-ports", str(int(spec.split(":", 1)[1]))]
    if spec == "all":
        return ["-p-"]
    return ["-p", spec]


def build_command(targets: list[str], ports=None, service_versions=True,
                  ping_only=False, extra_args: list[str] | None = None) -> list[str]:
    extra = check_extra_args(extra_args or [])
    # -v and --stats-every put progress in the XML; --noninteractive would silence it again
    cmd = ["nmap", "-oX", "-", "-v", "--stats-every", "2s"]
    if ping_only:
        cmd += ["-sn"]
    else:
        cmd += ["-sS" if _privileged() else "-sT", "-Pn"]
        cmd += ["--min-hostgroup", str(HOST_GROUP), "--max-hostgroup", str(HOST_GROUP)]
        cmd += port_args(ports)
        if service_versions:
            cmd += ["-sV", "--version-intensity", "5"]
    return cmd + extra + list(targets)


def _privileged() -> bool:
    """Can nmap send raw packets? True as root, or when NMAP_PRIVILEGED is set: nmap reads that variable
    itself, and the Docker image sets it because nmap there has the raw-socket capability without root."""
    return bool(os.environ.get("NMAP_PRIVILEGED")) or (hasattr(os, "geteuid") and os.geteuid() == 0)


HOST_GROUP = 16  # hosts port-scanned at once

_BEGIN = re.compile(r'<taskbegin task="([^"]*)"')
_PROGRESS = re.compile(r'<taskprogress task="([^"]*)"[^>]*percent="([\d.]+)"')
_ADDR = re.compile(r'<address addr="([^"]+)" addrtype="ipv[46]"')
_OPEN = re.compile(r'<port protocol="(\w+)" portid="(\d+)"><state state="open"[^>]*/>(?:<service name="([^"]*)")?')


_WITH_TTY = ("import fcntl, os, sys, termios; fcntl.ioctl(0, termios.TIOCSCTTY, 0); "
             "os.execvp(sys.argv[1], sys.argv[1:])")


def _share(task: str, done: float) -> float:
    """Where a task sits in the whole run: the port scan is counted as 60%, service detection as the rest."""
    if task == "Service scan":
        return 0.6 + 0.4 * done
    return 0.6 * done if task.endswith(" Scan") and "Ping" not in task else 0.0


class _Watcher:
    """Reports progress and open ports from nmap's XML stream, line by line.

    nmap port-scans hosts in groups and restarts its percentage for each group, so overall
    progress is counted in finished hosts.
    """

    def __init__(self, monitor: Monitor, hosts: int = 0) -> None:
        self.monitor, self.hosts, self.done, self.address, self.open = monitor, hosts, 0, "", 0

    def _progress(self, task: str, fraction: float) -> None:
        if not self.hosts:  # host discovery: a single pass
            self.monitor.progress(fraction, task)
            return
        group = min(HOST_GROUP, self.hosts - self.done)
        label = f"{task}, {self.done} of {self.hosts} hosts done" if self.hosts > 1 else task
        self.monitor.progress((self.done + group * _share(task, fraction)) / self.hosts, label)

    def feed(self, line: str) -> None:
        if m := _BEGIN.search(line):
            self._progress(m[1], 0)
            if m[1] != "NSE":  # nmap's name for a step that does nothing here, as scripts are off
                last = min(self.done + HOST_GROUP, self.hosts)
                self.monitor.log(f"{m[1].rstrip('.')} started" + (f", hosts {self.done + 1}-{last} of {self.hosts}" if last > 1 else ""))
        if m := _PROGRESS.search(line):
            self._progress(m[1], float(m[2]) / 100)
        if "<host " in line:
            self.done += 1
            self.open = 0
        if m := _ADDR.search(line):
            self.address = m[1]
        for m in _OPEN.finditer(line):
            self.open += 1
            self.monitor.log(f"{self.address} {m[2]}/{m[1]} open {m[3] or ''}".rstrip())
        if "</host>" in line and self.hosts:
            self.monitor.log(f"{self.address} finished, {self.open} open port{'' if self.open == 1 else 's'} "
                             f"({self.done} of {self.hosts})")


def run(cmd: list[str], timeout: int = 3600, monitor: Monitor | None = None, hosts: int = 0) -> str:
    if not shutil.which("nmap"):
        raise RuntimeError("nmap is not installed (it is included in the Docker image)")
    monitor = monitor or Monitor()
    monitor.check()
    shown = " ".join(cmd)
    monitor.log("running " + (shown if len(shown) < 200 else f"{shown[:120]} ... {shown[-60:]}"))
    timed_out = threading.Event()
    with tempfile.TemporaryFile("w+") as err:
        # nmap only reports progress when it has a terminal, so give it a private one that nobody types into
        master, slave = os.openpty()
        try:
            proc = subprocess.Popen([sys.executable, "-c", _WITH_TTY, *cmd], stdin=slave, stdout=subprocess.PIPE,
                                    stderr=err, text=True, start_new_session=True)
        except BaseException:
            os.close(master)
            raise
        finally:
            os.close(slave)

        def expire() -> None:
            timed_out.set()
            proc.kill()

        timer = threading.Timer(timeout, expire)
        timer.daemon = True
        timer.start()
        monitor.attach(proc)
        lines: list[str] = []
        watcher = _Watcher(monitor, hosts)
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                lines.append(line)
                watcher.feed(line)
            proc.wait()
        finally:
            timer.cancel()
            monitor.attach(None)
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            os.close(master)
        monitor.check()  # a stopped scan must not be read as "nothing found"
        if timed_out.is_set():
            raise RuntimeError(f"nmap timed out after {timeout}s")
        if proc.returncode != 0:
            err.seek(0)
            raise RuntimeError(f"nmap failed ({proc.returncode}): {err.read().strip()[:500]}")
    return "".join(lines)


def parse_ports_scanned(xml_text: str) -> str:
    """The TCP ports nmap actually probed, as a "1,3-4,22" style list."""
    return ",".join(s.get("services", "") for s in ET.fromstring(xml_text).findall("scaninfo")
                    if s.get("protocol") == "tcp")


def port_in_spec(port: int, spec: str) -> bool:
    for part in filter(None, spec.split(",")):
        lo, _, hi = part.partition("-")
        if int(lo) <= port <= int(hi or lo):
            return True
    return False


def parse_xml(xml_text: str) -> list[Host]:
    root = ET.fromstring(xml_text)
    hosts: list[Host] = []
    for h in root.findall("host"):
        status = h.find("status")
        state = status.get("state", "unknown") if status is not None else "unknown"
        addr, mac, vendor = "", "", ""
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr", "")
            elif a.get("addrtype") == "mac":
                mac, vendor = a.get("addr", ""), a.get("vendor", "")
        names = [n.get("name", "") for n in h.findall("hostnames/hostname") if n.get("name")]
        ports: list[Port] = []
        for p in h.findall("ports/port"):
            st = p.find("state")
            svc = p.find("service")
            ports.append(Port(
                port=int(p.get("portid", 0)),
                protocol=p.get("protocol", "tcp"),
                state=st.get("state", "") if st is not None else "",
                service=svc.get("name", "") if svc is not None else "",
                product=svc.get("product", "") if svc is not None else "",
                version=svc.get("version", "") if svc is not None else "",
                extrainfo=svc.get("extrainfo", "") if svc is not None else "",
                tunnel=svc.get("tunnel", "") if svc is not None else "",
            ))
        hosts.append(Host(addr, state, names, mac, vendor, ports))
    return hosts


@functools.lru_cache
def top_ports(n: int) -> str:
    """nmap's own list of the n most common TCP ports, as "1,3-4,..."."""
    out = subprocess.run(["nmap", "--top-ports", str(n), "-v", "-oG", "-"], capture_output=True, text=True, timeout=30)
    m = re.search(r"TCP\(\d+;([\d,-]+)\)", out.stdout)
    if not m:
        raise RuntimeError("could not read nmap's port list")
    return m[1]


def scan(targets: list[str], **kw) -> tuple[list[Host], list[str]]:
    hosts, cmd, _ = scan_with_ports(targets, **kw)
    return hosts, cmd


def scan_with_ports(targets: list[str], always: Iterable[int] = (), **kw) -> tuple[list[Host], list[str], str]:
    """`always` ports are added to a "top:N" scan, which would otherwise miss them."""
    if always and str(kw.get("ports")).startswith("top:") and shutil.which("nmap"):
        listed = top_ports(int(kw["ports"].split(":", 1)[1]))
        extra = [str(p) for p in sorted(always) if not port_in_spec(p, listed)]
        kw["ports"] = ",".join([listed, *extra])
    timeout = kw.pop("timeout", 3600)
    monitor = kw.pop("monitor", None)
    cmd = build_command(targets, **kw)
    xml_text = run(cmd, timeout=timeout, monitor=monitor, hosts=0 if kw.get("ping_only") else len(targets))
    return parse_xml(xml_text), cmd, parse_ports_scanned(xml_text)
