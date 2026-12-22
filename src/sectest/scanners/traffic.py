"""Passive traffic capture: listens on one interface for a fixed time, then reports who talked to whom,
how much of it was encrypted, and what an attacker on the LAN could pick up or abuse.

Nothing is sent. tcpdump writes a pcap stream to a pipe, packets are decoded in memory, and their
contents are dropped as soon as they have been looked at: nothing is written to disk, and findings
never hold a password, username or URL.

On a switched network one machine only sees its own traffic plus broadcasts and multicast. To see every
device, mirror the router's switch port to the machine running sectest.

"Fixed" still means re-checked: a finding only closes when the capture saw the thing it is about
again without the problem (see `checked` in the result, read by store.covered).
"""
from __future__ import annotations

import ipaddress
import math
import re
import shutil
import statistics
import subprocess
import tempfile
import threading
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .. import netif
from ..findings import Finding, ScanResult, Severity
from ..monitor import Monitor
from ..scope import OutOfScopeError, Scope
from . import packets
from .packets import ACK, SYN, Packet

ENCRYPTED_TCP = {22, 443, 465, 563, 636, 853, 989, 990, 992, 993, 994, 995, 2376, 5061, 5223, 6697, 8443, 8883, 9443}
ENCRYPTED_UDP = {443, 500, 853, 1194, 4500, 51820}  # QUIC, IPsec, DoQ, OpenVPN, WireGuard
PLAINTEXT_TCP = {21, 23, 25, 53, 80, 110, 119, 143, 389, 1883, 3306, 5432, 6379, 8080, 8086, 9200, 11211, 27017}
PLAINTEXT_UDP = {53, 69, 123, 137, 138, 161, 162, 514, 1900, 5353, 5355}
SERVICE_PORTS = ENCRYPTED_TCP | ENCRYPTED_UDP | PLAINTEXT_TCP | PLAINTEXT_UDP | {67, 68, 3389, 5900, 8000, 8008, 8096}
# Outbound to the internet on these is a red flag: SMB and NetBIOS leak Windows password hashes, Telnet is
# plaintext, and IRC is a classic way for malware to take orders.
RISKY_OUTBOUND = {23: "Telnet", 135: "Windows RPC", 137: "NetBIOS", 139: "NetBIOS", 445: "SMB",
                  6667: "IRC", 6668: "IRC", 6669: "IRC"}
# Public resolvers that also answer DNS over HTTPS on 443, so a connection to one there is probably DNS
KNOWN_DOH = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222",
             "208.67.220.220", "94.140.14.14", "94.140.15.15", "45.90.28.0", "45.90.30.0"}
MAX_FLOWS = 50_000
MIN_LOOKUPS = 5          # name lookups a device must make before "no LLMNR" or "only your resolver" counts
MIN_INTERNET_FLOWS = 20  # connections to the internet before "nothing risky outbound" counts
SPIKE_FACTOR, SPIKE_MIN_BYTES = 4, 512 * 1024
_PASSWORD = re.compile(rb"(?i)(?:^|[&?;\"'\s{,])(?:password|passwd|passwort|pass|pwd)[\"']?\s*[:=]")
_IMAP_LOGIN = re.compile(rb"(?i)^\S+ (?:LOGIN \S|AUTHENTICATE (?:PLAIN|LOGIN))")
_SMTP_AUTH = re.compile(rb"(?i)^AUTH (?:PLAIN|LOGIN)")
_REDIS_AUTH = re.compile(rb"(?i)^(?:\*\d+\r\n\$4\r\nAUTH\r\n|AUTH )")
_DROPPED = re.compile(r"(\d+) packets? dropped by kernel")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(slots=True)
class Flow:
    proto: str
    client: str
    cport: int
    server: str
    sport: int
    first: float
    up: int = 0            # bytes client -> server
    down: int = 0
    packets: int = 0
    opened: bool = False   # the SYN was seen, so we know who started it
    tls: bool = False
    plain: bool = False
    name: str = ""         # TLS server name or HTTP Host
    post_pending: bool = False

    @property
    def kind(self) -> str:
        if self.tls:
            return "encrypted"
        if self.plain:
            return "plaintext"
        if self.proto == "tcp":
            return "encrypted" if self.sport in ENCRYPTED_TCP else "plaintext" if self.sport in PLAINTEXT_TCP else "unknown"
        if self.proto == "udp":
            return "encrypted" if self.sport in ENCRYPTED_UDP else "plaintext" if self.sport in PLAINTEXT_UDP else "unknown"
        return "unknown"


@dataclass
class Device:
    mac: str = ""
    sent: int = 0
    received: int = 0
    packets: int = 0
    resolvers: Counter = field(default_factory=Counter)   # address -> DNS queries
    lookups: int = 0       # DNS and mDNS queries, the denominator for the LLMNR check
    llmnr: int = 0
    nbns: int = 0
    internet_flows: int = 0
    risky: Counter = field(default_factory=Counter)       # (address, port) -> connections


class Analyzer:
    """Turns decoded packets into the capture summary and findings. Feed it, then call result()."""

    def __init__(self, scope: Scope, networks: list, own: set[str], *, gateway: str = "",
                 dns_servers: list[str] = (), dhcp_servers: list[str] = (), duration: int = 300,
                 t0: float | None = None) -> None:
        self.scope, self.networks, self.own, self.gateway = scope, networks, own, gateway
        self.dns_servers, self.dhcp_servers = set(dns_servers), set(dhcp_servers)
        self.duration, self.t0 = duration, t0
        self.seconds = duration  # how long the capture really ran; set by run()
        self.bucket = max(1, math.ceil(duration / 60))
        self.slots = math.ceil(duration / self.bucket)
        self.timeline = [[0, 0] for _ in range(self.slots)]          # [bytes, packets]
        self.slot_devices: list[Counter] = [Counter() for _ in range(self.slots)]
        self.packets = self.bytes = self.others = self.untracked = self.ipv6 = 0
        self.flows: dict[tuple, Flow] = {}
        self.devices: dict[str, Device] = defaultdict(Device)
        self.names: dict[str, str] = {}                               # address -> name, from DNS answers
        self.arp: dict[str, set[str]] = defaultdict(set)              # in-scope IP -> MACs that claimed it
        self.dhcp: dict[str, dict] = {}                               # server -> {"mac", "replies"}
        self.logins: dict[tuple, dict] = {}                           # (server, port, proto) -> evidence
        self.tls_ports: set[tuple] = set()                            # (server, port) seen speaking TLS
        self._local: dict[str, bool] = {}
        self._mcast: dict[str, bool] = {}
        self._edges = {str(n.network_address) for n in networks} | {str(n.broadcast_address) for n in networks}

    # ------------------------------------------------------------- feeding
    def _multicast(self, ip: str) -> bool:
        hit = self._mcast.get(ip)
        if hit is None:
            hit = self._mcast[ip] = ipaddress.ip_address(ip).is_multicast or ip == "255.255.255.255"
        return hit

    def is_device(self, ip: str) -> bool:
        """An address on the captured network, inside scope: the things findings are about."""
        hit = self._local.get(ip)
        if hit is None:
            try:
                addr = ipaddress.ip_address(ip)
                hit = (addr.version == 4 and not addr.is_multicast and ip not in self._edges
                       and any(addr in n for n in self.networks) and self.scope.ip_allowed(ip))
            except ValueError:
                hit = False
            self._local[ip] = hit
        return hit

    def feed(self, p: Packet) -> None:
        self.packets += 1
        self.bytes += p.size
        if self.t0 is None:
            self.t0 = p.ts
        slot = min(self.slots - 1, max(0, int((p.ts - self.t0) / self.bucket)))
        self.timeline[slot][0] += p.size
        self.timeline[slot][1] += 1
        if p.version == 6:
            self.ipv6 += 1
        if p.arp:
            self._arp(p)
            return
        if not p.src:
            return
        src_dev, dst_dev = self.is_device(p.src), self.is_device(p.dst)
        if src_dev:
            d = self.devices[p.src]
            d.sent += p.size
            d.packets += 1
            if p.src_mac and not d.mac:
                d.mac = p.src_mac
            self.slot_devices[slot][p.src] += p.size
        if dst_dev:
            d = self.devices[p.dst]
            d.received += p.size
            d.packets += 1
            self.slot_devices[slot][p.dst] += p.size
        if (p.version == 4 and p.src not in self.own and p.dst not in self.own and p.dst not in self._edges
                and not p.dst_mac.startswith(("ff:ff", "01:00:5e")) and not self._multicast(p.dst)):
            self.others += 1  # unicast between two other machines: this capture sees more than its own traffic
        if p.proto in ("tcp", "udp"):
            self._transport(p, src_dev)

    def _arp(self, p: Packet) -> None:
        _, mac, ip = p.arp
        if ip != "0.0.0.0" and self.is_device(ip):
            self.arp[ip].add(mac)
            self.devices[ip].mac = self.devices[ip].mac or mac

    def _flow(self, p: Packet) -> tuple[Flow | None, bool]:
        """The flow this packet belongs to and whether it travels client -> server."""
        key = (p.proto, p.src, p.sport, p.dst, p.dport)
        if f := self.flows.get(key):
            return f, True
        if f := self.flows.get((p.proto, p.dst, p.dport, p.src, p.sport)):
            return f, False
        if len(self.flows) >= MAX_FLOWS:
            self.untracked += 1
            return None, True
        if p.proto == "tcp" and p.flags & SYN:
            forward = not p.flags & ACK  # SYN from the client, SYN-ACK from the server
        elif (p.dport in SERVICE_PORTS) != (p.sport in SERVICE_PORTS):
            forward = p.dport in SERVICE_PORTS
        else:
            forward = p.dport <= p.sport
        f = (Flow(p.proto, p.src, p.sport, p.dst, p.dport, p.ts) if forward
             else Flow(p.proto, p.dst, p.dport, p.src, p.sport, p.ts))
        f.opened = p.proto == "tcp" and bool(p.flags & SYN)
        self.flows[(f.proto, f.client, f.cport, f.server, f.sport)] = f
        return f, forward

    def _transport(self, p: Packet, src_dev: bool) -> None:
        f, up = self._flow(p)
        if f is None:
            return
        f.packets += 1
        if up:
            f.up += p.size
        else:
            f.down += p.size
        data = p.payload
        if up and f.opened and f.packets == 1 and src_dev and internet(f.server):
            dev = self.devices[f.client]
            dev.internet_flows += 1
            if f.sport in RISKY_OUTBOUND:
                dev.risky[(f.server, f.sport)] += 1
        if p.proto == "udp":
            self._udp(p, f, up, src_dev)
        if not data:
            return
        if packets.is_tls(data):
            f.tls = True
            if up and data[0] == 0x16:
                self.tls_ports.add((f.server, f.sport))
                f.name = packets.tls_sni(data) or f.name
            return
        if p.proto == "tcp":
            if data.startswith(b"SSH-"):
                f.tls = True  # encrypted after the banner
                return
            if data.startswith(b"HTTP/1."):
                f.plain = True
            if up and self._login_tcp(f, data):
                f.plain = True

    def _udp(self, p: Packet, f: Flow, up: bool, src_dev: bool) -> None:
        data = p.payload
        if p.sport == 53 and data:
            for addr, name in packets.dns_answers(data):
                self.names.setdefault(addr, name)
        elif p.sport == 67 and p.dport == 68 and (reply := packets.dhcp_reply(data)) and reply[0] in (2, 5):
            self._dhcp(reply[1] or p.src, p.src_mac)  # an offer or an ack
        elif p.dport == 161 and up and (v := packets.snmp_community_version(data)) is not None:
            self._login(f, f"SNMP v{'1' if v == 0 else '2c'} community string")
        if not src_dev:
            return
        dev = self.devices[p.src]
        if p.dport == 53 and not self._multicast(p.dst):
            dev.resolvers[p.dst] += 1
            dev.lookups += 1
        elif p.dport == 5353:
            dev.lookups += 1
        elif p.dport == 5355:
            dev.llmnr += 1
        elif p.dport == 137 and len(data) > 2 and not data[2] & 0x80:  # a name query, not an answer
            dev.nbns += 1

    def _dhcp(self, server: str, mac: str) -> None:
        d = self.dhcp.setdefault(server, {"mac": mac, "replies": 0})
        d["replies"] += 1

    def _login_tcp(self, f: Flow, data: bytes) -> bool:
        """Spot credentials going to a server in the clear. Returns True if this is a plaintext protocol."""
        port = f.sport
        if f.post_pending:  # the body of a POST whose headers came in the previous segment
            f.post_pending = False
            if _PASSWORD.search(data[:4096]):
                self._login(f, "Password in an HTTP form")
            return True
        if req := packets.http_request(data):
            line, headers, body = req
            host = packets.clean_name(headers.get(b"host", b"").decode("latin-1").rsplit(":", 1)[0])
            f.name = host or f.name
            auth = headers.get(b"authorization", b"") + b" " + headers.get(b"proxy-authorization", b"")
            if re.search(rb"(?i)(^|\s)basic\s", auth):
                self._login(f, "HTTP Basic auth", host)
            elif _PASSWORD.search(line.split(b" ")[1] if b" " in line else b""):
                self._login(f, "Password in an HTTP URL", host)
            elif line.startswith((b"POST ", b"PUT ", b"PATCH ")):
                if _PASSWORD.search(body[:4096]):
                    self._login(f, "Password in an HTTP form", host)
                elif not body:
                    f.post_pending = True
            return True
        method = None
        if port == 21 and data[:5].upper() == b"PASS ":
            method = "FTP password"
        elif port == 23:
            method = "Telnet session"
        elif port == 110 and (data[:5].upper() == b"PASS " or data[:10].upper() == b"AUTH PLAIN"):
            method = "POP3 password"
        elif port == 143 and _IMAP_LOGIN.match(data):
            method = "IMAP password"
        elif port in (25, 587, 2525) and _SMTP_AUTH.match(data):
            method = "SMTP AUTH without TLS"
        elif port == 1883 and packets.mqtt_connect_has_password(data):
            method = "MQTT password"
        elif port == 6379 and _REDIS_AUTH.match(data):
            method = "Redis AUTH password"
        if method:
            self._login(f, method)
        return port in PLAINTEXT_TCP

    def _login(self, f: Flow, method: str, host: str = "") -> None:
        if not (self.is_device(f.client) or self.is_device(f.server)):
            return
        e = self.logins.setdefault((f.server, f.sport, f.proto), {"methods": [], "clients": [], "names": []})
        for key, value in (("methods", method), ("clients", f.client), ("names", host)):
            if value and value not in e[key] and len(e[key]) < 10:
                e[key].append(value)

    # --------------------------------------------------------------- output
    def result(self, res: ScanResult) -> None:
        devices, flows = self.devices, list(self.flows.values())
        kinds = Counter()
        for f in flows:
            kinds[f.kind] += f.up + f.down
        peers: dict[str, Counter] = defaultdict(Counter)   # device -> (peer, service port, proto, kind, served) -> bytes
        flow_count: Counter = Counter()
        dest: dict[str, dict] = {}
        dot: dict[str, Counter] = defaultdict(Counter)     # device -> resolver -> DoT/DoH connections
        for f in flows:
            name = f.name or self.names.get(f.server, "")
            for me, other in ((f.client, f.server), (f.server, f.client)):
                if me in devices:
                    peers[me][(other, f.sport, f.proto, f.kind, me == f.server)] += f.up + f.down
                    flow_count[me] += 1
            if f.client in devices and internet(f.server):
                d = dest.setdefault(f.server, {"address": f.server, "name": "", "bytes": 0, "devices": set(), "ports": set()})
                d["name"] = d["name"] or name
                d["bytes"] += f.up + f.down
                d["devices"].add(f.client)
                d["ports"].add(f"{f.sport}/{f.proto}")
                if f.sport == 853 and f.proto == "tcp":
                    dot[f.client][f"{f.server} (DNS over TLS)"] += 1
                elif f.sport == 443 and f.server in KNOWN_DOH:
                    dot[f.client][f"{f.server} (likely DNS over HTTPS)"] += 1

        flows_by_peer = {(f.client, f.server): f.name for f in flows if f.name}

        def device_row(ip: str) -> dict:
            d = devices[ip]
            by = Counter()
            for (_, _, _, kind, _), n in peers[ip].items():
                by[kind] += n
            top = [{"address": peer, "name": self.names.get(peer, "") or _flow_name(flows_by_peer, ip, peer),
                    "port": port, "proto": proto, "kind": kind, "bytes": n, "served": served, "internet": internet(peer)}
                   for (peer, port, proto, kind, served), n in peers[ip].most_common(8)]
            return {"address": ip, "mac": d.mac, "sent": d.sent, "received": d.received, "packets": d.packets,
                    "encrypted": by["encrypted"], "plaintext": by["plaintext"], "unknown": by["unknown"],
                    "connections": flow_count[ip], "top": top,
                    "resolvers": dict(d.resolvers.most_common(10)), "encrypted_dns": dict(dot[ip]),
                    "lookups": d.lookups, "llmnr": d.llmnr, "nbns": d.nbns}

        ranked = sorted(devices, key=lambda ip: -(devices[ip].sent + devices[ip].received))
        res.data.update({
            "packets": self.packets, "bytes": self.bytes, "ipv6_packets": self.ipv6,
            "sees_others": self.others >= 20, "untracked_packets": self.untracked,
            "bucket": self.bucket, "timeline": [b for b, _ in self.timeline], "timeline_packets": [n for _, n in self.timeline],
            "spikes": self._spikes(), "encryption": {k: kinds[k] for k in ("encrypted", "plaintext", "unknown")},
            "devices": [device_row(ip) for ip in ranked[:100]],
            "destinations": [{**d, "devices": sorted(d["devices"]), "ports": sorted(d["ports"])[:10]}
                             for d in sorted(dest.values(), key=lambda d: -d["bytes"])[:200]],
            "dhcp_servers": [{"address": k, **v} for k, v in sorted(self.dhcp.items())],
        })
        checked: list[str] = []
        res.findings += self._login_findings(checked)
        res.findings += self._dns_findings(checked, dot)
        res.findings += self._device_findings(checked)
        res.findings += self._lan_findings(checked)
        res.data["checked"] = checked

    def _spikes(self) -> list[dict]:
        used = self.timeline[:max(1, math.ceil(self.seconds / self.bucket))]
        if len(used) < 6:
            return []
        base = statistics.median(b for b, _ in used)
        hot = [i for i, (b, _) in enumerate(used) if b >= max(SPIKE_FACTOR * base, SPIKE_MIN_BYTES)]
        spikes: list[dict] = []
        for i in hot:
            if spikes and spikes[-1]["end"] == i:
                s = spikes[-1]
            else:
                s = {"start": i, "end": i, "bytes": 0, "by": Counter()}
                spikes.append(s)
            s["end"] = i + 1
            s["bytes"] += used[i][0]
            s["by"].update(self.slot_devices[i])
        out = []
        for s in sorted(spikes, key=lambda s: -s["bytes"])[:5]:
            top = s.pop("by").most_common(1)
            out.append({**s, "start": s["start"] * self.bucket, "end": s["end"] * self.bucket,
                        "baseline": int(base) * (s["end"] - s["start"]),
                        "device": top[0][0] if top else "", "device_bytes": top[0][1] if top else 0})
        return sorted(out, key=lambda s: s["start"])

    def _login_findings(self, checked: list[str]) -> list[Finding]:
        out = []
        for (server, port, proto), e in sorted(self.logins.items()):
            snmp = e["methods"][0].startswith("SNMP")
            what = e["methods"][0]
            out.append(Finding(
                "traffic.plaintext_login", Severity.MEDIUM if snmp else Severity.HIGH, f"{server}:{port}/{proto}",
                f"{what} sent unencrypted" if not what.startswith("Telnet") else "Telnet session in the clear",
                "Anyone who can see this traffic can read the login. The password itself was not recorded.",
                {"seen": e["methods"], "clients": e["clients"], "names": e["names"]}))
        # a port that now speaks TLS no longer carries the plaintext login
        checked += [f"traffic.plaintext_login|{s}:{p}/tcp" for s, p in sorted(self.tls_ports)]
        return out

    def _dns_findings(self, checked: list[str], dot: dict[str, Counter]) -> list[Finding]:
        if not self.dns_servers:
            return []
        out = []
        for ip, d in sorted(self.devices.items()):
            if ip in self.dns_servers:
                continue  # your resolver forwarding upstream is the point of it
            other = {r: n for r, n in d.resolvers.items() if r not in self.dns_servers}
            other.update(dot.get(ip, {}))
            if other:
                out.append(Finding("traffic.dns_bypass", Severity.MEDIUM, ip,
                                   "Device sends DNS past your own resolver",
                                   "These lookups skip Pi-hole or whatever filtering and logging your resolver does.",
                                   {"resolvers": other, "yours": sorted(self.dns_servers)}))
            elif sum(d.resolvers.values()) >= MIN_LOOKUPS:
                checked.append(f"traffic.dns_bypass|{ip}")
        return out

    def _device_findings(self, checked: list[str]) -> list[Finding]:
        out = []
        for ip, d in sorted(self.devices.items()):
            if d.llmnr or d.nbns:
                used = [x for x, n in (("LLMNR", d.llmnr), ("NetBIOS name service", d.nbns)) if n]
                out.append(Finding("traffic.llmnr_nbns", Severity.LOW, ip,
                                   f"Device asks the whole LAN for names ({' and '.join(used)})",
                                   "Any machine on the LAN can answer these broadcasts and trick the device into "
                                   "sending it a Windows password hash.",
                                   {"llmnr_queries": d.llmnr, "nbns_queries": d.nbns}))
            elif d.lookups >= MIN_LOOKUPS:
                checked.append(f"traffic.llmnr_nbns|{ip}")
            if d.risky:
                seen = sorted({f"{RISKY_OUTBOUND[port]} ({port})" for _, port in d.risky})
                out.append(Finding("traffic.risky_outbound", Severity.MEDIUM, ip,
                                   f"Device connects to the internet over {', '.join(seen)}",
                                   "These protocols should not leave your network.",
                                   {"connections": [f"{a}:{p}" for (a, p), _ in d.risky.most_common(10)]}))
            elif d.internet_flows >= MIN_INTERNET_FLOWS:
                checked.append(f"traffic.risky_outbound|{ip}")
        return out

    def _lan_findings(self, checked: list[str]) -> list[Finding]:
        out = []
        for ip, macs in sorted(self.arp.items()):
            if len(macs) > 1:
                gw = ip == self.gateway
                out.append(Finding("traffic.arp_conflict", Severity.HIGH if gw else Severity.MEDIUM, ip,
                                   "Two devices claim your router's address" if gw else "Two devices claim the same address",
                                   "Either an address conflict or ARP spoofing, which puts a machine in the middle of "
                                   "the traffic.", {"macs": sorted(macs), "gateway": gw}))
            else:
                checked.append(f"traffic.arp_conflict|{ip}")
        servers = sorted(self.dhcp)
        rogue = [s for s in servers if s not in self.dhcp_servers] if self.dhcp_servers else servers if len(servers) > 1 else []
        for s in rogue:
            out.append(Finding("traffic.rogue_dhcp", Severity.HIGH if self.dhcp_servers else Severity.MEDIUM, s,
                               "DHCP server that isn't yours" if self.dhcp_servers else "More than one DHCP server answered",
                               "A DHCP server hands out the router and DNS server every device uses, so a rogue one "
                               "can send all traffic through itself.",
                               {"mac": self.dhcp[s]["mac"], "replies": self.dhcp[s]["replies"], "seen": servers,
                                "yours": sorted(self.dhcp_servers)}))
        if servers:
            checked.append("traffic.rogue_dhcp|*")  # DHCP was answered: any server not answering now is gone
        return out


def internet(ip: str) -> bool:
    """A public unicast address. Python counts multicast as global too."""
    addr = ipaddress.ip_address(ip)
    return addr.is_global and not addr.is_multicast


def _flow_name(by_peer: dict, a: str, b: str) -> str:
    return by_peer.get((a, b)) or by_peer.get((b, a)) or ""


# ------------------------------------------------------------------- capture
def tcpdump(iface: str, duration: int, snaplen: int, promiscuous: bool, feed: Callable[[Packet], None],
            monitor: Monitor) -> dict:
    """Run tcpdump for `duration` seconds, feeding each decoded packet. Returns capture statistics."""
    exe = shutil.which("tcpdump")
    if not exe:
        raise RuntimeError("tcpdump is not installed (it is included in the Docker image)")
    cmd = [exe, "-i", iface, "-s", str(snaplen), "-B", "4096", "-U", "-w", "-", *([] if promiscuous else ["-p"])]
    monitor.check()
    monitor.log("running " + " ".join(cmd[1:]).replace("-w -", "-w (memory)"))
    done, ended = threading.Event(), threading.Event()
    count = [0]
    with tempfile.TemporaryFile("w+") as err:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err, start_new_session=True)
        t0 = time.monotonic()

        def clock() -> None:
            while not ended.wait(1):
                elapsed = time.monotonic() - t0
                monitor.progress(elapsed / duration, f"Listening, {_mmss(elapsed)} of {_mmss(duration)} · "
                                                     f"{count[0]:,} packets")
                if elapsed >= duration:
                    done.set()
                    proc.terminate()
                    return

        ticker = threading.Thread(target=clock, daemon=True)
        ticker.start()
        monitor.attach(proc)
        try:
            assert proc.stdout is not None
            try:
                reader = packets.PcapReader(proc.stdout)
            except packets.PcapError:
                reader = None
            if reader:
                for ts, size, data in reader:
                    count[0] += 1
                    if (pkt := packets.decode(reader.linktype, ts, size, data)) is not None:
                        feed(pkt)
            proc.wait()
        finally:
            ended.set()
            monitor.attach(None)
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        monitor.check()  # stopped: the capture is incomplete, so it must not count as a check
        err.seek(0)
        text = err.read()
        if not done.is_set():
            raise RuntimeError(f"tcpdump stopped early ({proc.returncode}): {_tail(text)}")
        if reader is None:
            raise RuntimeError(f"tcpdump produced no capture: {_tail(text)}")
        dropped = _DROPPED.search(text)
        return {"seconds": int(time.monotonic() - t0), "linktype": reader.linktype,
                "dropped": int(dropped[1]) if dropped else None}


def _tail(text: str) -> str:
    lines = [ln for ln in text.strip().splitlines() if not ln.startswith(("tcpdump: listening", "tcpdump: verbose"))]
    return " ".join(lines)[-400:] or "no error output"


def _mmss(seconds: float) -> str:
    s = int(seconds)
    return f"{s // 60}:{s % 60:02d}"


def _number(t: dict, key: str, default: int, lo: int, hi: int) -> int:
    v = t.get(key, default)
    if type(v) is not int or not lo <= v <= hi:
        raise ValueError(f"traffic.{key} must be a whole number from {lo} to {hi}")
    return v


def _addresses(t: dict, key: str) -> list[str]:
    try:
        return [str(ipaddress.ip_address(str(x))) for x in t.get(key) or []]
    except ValueError as e:
        raise ValueError(f"traffic.{key}: {e}") from None


def interface(t: dict) -> tuple[str, str]:
    """(interface, gateway) to listen on: traffic.interface, or the one the default route uses."""
    name = str(t.get("interface") or "auto")
    route = netif.default_route()
    if name == "auto":
        if not route:
            raise ValueError("could not find the default route's interface; set traffic.interface in config.yaml")
        return route.interface, route.gateway
    if not netif.IFACE_NAME.fullmatch(name):
        raise ValueError(f"traffic.interface {name!r} is not an interface name")
    return name, route.gateway if route and route.interface == name else ""


def run(cfg: dict, scope: Scope, monitor: Monitor | None = None, capture=None, addresses=None) -> ScanResult:
    monitor = monitor or Monitor()
    t = cfg.get("traffic") or {}
    duration = _number(t, "duration", 300, 10, 86400)
    snaplen = _number(t, "snaplen", 1024, 128, 65535)
    dns_servers, dhcp_servers = _addresses(t, "dns_servers"), _addresses(t, "dhcp_servers")
    iface, gateway = interface(t)
    mine = (addresses or netif.addresses)().get(iface)
    if not mine:
        raise ValueError(f"interface {iface} has no IPv4 address, so there is no network to check against your scope")
    networks = sorted({a.network for a in mine if not a.ip.is_link_local and not a.ip.is_loopback})
    if not networks:
        raise ValueError(f"interface {iface} has only link-local or loopback addresses")
    # Listening sends nothing, but it reads everyone's traffic on the segment, so the segment must be yours.
    outside = [str(n) for n in networks if not scope.network_allowed(str(n))]
    if outside:
        raise OutOfScopeError(f"interface {iface} is on {', '.join(outside)}, which is outside scope.networks; "
                              "refusing to listen to it")
    res = ScanResult("traffic", _now(), "")
    analyzer = Analyzer(scope, networks, {str(a.ip) for a in mine}, gateway=gateway, dns_servers=dns_servers,
                        dhcp_servers=dhcp_servers, duration=duration)
    monitor.log(f"listening on {iface} ({', '.join(map(str, networks))}) for {_mmss(duration)}; nothing is sent")
    stats = (capture or tcpdump)(iface, duration, snaplen, bool(t.get("promiscuous", True)), analyzer.feed, monitor)
    res.data.update({"interface": iface, "networks": [str(n) for n in networks], "gateway": gateway,
                     "duration": duration, "snaplen": snaplen, "dns_servers": dns_servers,
                     "dhcp_servers_expected": dhcp_servers, **stats})
    analyzer.seconds = max(1, int(stats.get("seconds") or duration))
    analyzer.result(res)
    if stats.get("dropped"):
        res.errors.append(f"the kernel dropped {stats['dropped']} packets, so the capture is incomplete")
    if not res.data["sees_others"]:
        monitor.log("only this machine's own traffic and broadcasts were visible (no switch port mirroring)")
    monitor.log(f"{res.data['packets']:,} packets, {len(res.data['devices'])} devices, "
                f"{len(res.findings)} finding{'' if len(res.findings) == 1 else 's'}")
    res.finished = _now()
    return res
