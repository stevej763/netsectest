"""Reads a pcap stream (as tcpdump -w - writes it) and decodes the headers the traffic check needs.

Everything here comes off the network, so every parser expects garbage: a short or malformed packet
gives None or an empty result, never an exception.
"""
from __future__ import annotations

import re
import socket
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from typing import BinaryIO

import dns.exception
import dns.message
import dns.rdatatype

# pcap magic number read as little-endian -> (the file's byte order, timestamp fractions per second)
_MAGIC = {0xA1B2C3D4: ("<", 1e6), 0xD4C3B2A1: (">", 1e6), 0xA1B23C4D: ("<", 1e9), 0x4D3CB2A1: (">", 1e9)}
ETHERNET, RAW, RAW_BSD, NULL, LINUX_SLL, LINUX_SLL2 = 1, 101, 12, 0, 113, 276
MAX_RECORD = 262144


class PcapError(Exception):
    pass


class PcapReader:
    """Iterates (timestamp, wire length, captured bytes) from a pcap stream. A record cut short at the
    end of the stream (tcpdump was stopped mid-write) ends the iteration quietly."""

    def __init__(self, stream: BinaryIO) -> None:
        self.stream = stream
        head = self._read(24)
        if head is None:
            raise PcapError("no pcap header (the capture did not start)")
        magic = struct.unpack("<I", head[:4])[0]
        if magic not in _MAGIC:
            raise PcapError("not a pcap stream")
        self._order, self._frac = _MAGIC[magic]
        self.linktype = struct.unpack(self._order + "I", head[20:24])[0] & 0x0FFFFFFF
        self._rec = struct.Struct(self._order + "IIII")

    def _read(self, n: int) -> bytes | None:
        data = self.stream.read(n)
        while data and len(data) < n:  # pipes can return less than asked
            more = self.stream.read(n - len(data))
            if not more:
                break
            data += more
        return data if data and len(data) == n else None

    def __iter__(self) -> Iterator[tuple[float, int, bytes]]:
        while True:
            head = self._read(16)
            if head is None:
                return
            sec, frac, caplen, wirelen = self._rec.unpack(head)
            if caplen > MAX_RECORD:
                raise PcapError(f"pcap record of {caplen} bytes")
            data = self._read(caplen) if caplen else b""
            if data is None:
                return
            yield sec + frac / self._frac, wirelen, data


@dataclass(slots=True)
class Packet:
    ts: float
    size: int                    # length on the wire
    src_mac: str = ""
    dst_mac: str = ""
    version: int = 0             # 4 or 6 for IP, 0 otherwise
    src: str = ""
    dst: str = ""
    proto: str = ""              # tcp, udp, icmp, arp or another protocol name/number
    sport: int = 0
    dport: int = 0
    flags: int = 0               # TCP flags
    payload: bytes = b""
    arp: tuple[int, str, str] | None = None  # (operation, sender MAC, sender IP)


SYN, ACK, RST, FIN = 0x02, 0x10, 0x04, 0x01
_PROTOS = {1: "icmp", 2: "igmp", 6: "tcp", 17: "udp", 58: "icmp6", 47: "gre", 50: "esp"}
_V6_EXT = {0, 43, 60}  # hop-by-hop, routing, destination options


def _mac(b: bytes) -> str:
    return b.hex(":")


def decode(linktype: int, ts: float, size: int, data: bytes) -> Packet | None:
    try:
        return _decode(linktype, ts, size, data)
    except (IndexError, struct.error, ValueError, OSError):
        return None


def _decode(linktype: int, ts: float, size: int, data: bytes) -> Packet | None:
    p = Packet(ts, size)
    if linktype == ETHERNET:
        if len(data) < 14:
            return None
        p.dst_mac, p.src_mac = _mac(data[0:6]), _mac(data[6:12])
        etype, off = struct.unpack_from("!H", data, 12)[0], 14
        while etype in (0x8100, 0x88A8) and len(data) >= off + 4:  # VLAN tags
            etype, off = struct.unpack_from("!H", data, off + 2)[0], off + 4
    elif linktype == LINUX_SLL:
        if len(data) < 16:
            return None
        etype, off = struct.unpack_from("!H", data, 14)[0], 16
        if struct.unpack_from("!H", data, 4)[0] == 6:  # link-layer address is a MAC
            p.src_mac = _mac(data[6:12])
    elif linktype == LINUX_SLL2:
        if len(data) < 20:
            return None
        etype, off = struct.unpack_from("!H", data, 0)[0], 20
        if data[11] == 6:
            p.src_mac = _mac(data[12:18])
    elif linktype in (RAW, RAW_BSD):
        etype, off = {4: 0x0800, 6: 0x86DD}.get(data[0] >> 4, 0), 0
    elif linktype == NULL:
        family = struct.unpack_from("<I", data, 0)[0]
        if family > 0xFFFF:
            family = struct.unpack_from(">I", data, 0)[0]
        etype, off = (0x0800 if family == 2 else 0x86DD if family in (10, 24, 28, 30) else 0), 4
    else:
        return None

    if etype == 0x0806:
        return _arp(p, data, off)
    if etype == 0x0800:
        return _ipv4(p, data, off)
    if etype == 0x86DD:
        return _ipv6(p, data, off)
    p.proto = f"ethertype 0x{etype:04x}"
    return p


def _arp(p: Packet, data: bytes, off: int) -> Packet | None:
    if len(data) < off + 28 or data[off + 4] != 6 or data[off + 5] != 4:  # Ethernet + IPv4 only
        return None
    p.proto = "arp"
    op = struct.unpack_from("!H", data, off + 6)[0]
    p.src = socket.inet_ntoa(data[off + 14:off + 18])
    p.dst = socket.inet_ntoa(data[off + 24:off + 28])
    p.arp = (op, _mac(data[off + 8:off + 14]), p.src)
    return p


def _ipv4(p: Packet, data: bytes, off: int) -> Packet | None:
    if len(data) < off + 20 or data[off] >> 4 != 4:
        return None
    ihl = (data[off] & 0x0F) * 4
    total = struct.unpack_from("!H", data, off + 2)[0]
    frag = struct.unpack_from("!H", data, off + 6)[0] & 0x1FFF
    p.version, proto = 4, data[off + 9]
    p.src, p.dst = socket.inet_ntoa(data[off + 12:off + 16]), socket.inet_ntoa(data[off + 16:off + 20])
    end = off + total if total >= ihl else len(data)  # drops Ethernet padding
    if frag:  # a later fragment carries no transport header
        p.proto = _PROTOS.get(proto, str(proto))
        return p
    return _transport(p, proto, data[off + ihl:end])


def _ipv6(p: Packet, data: bytes, off: int) -> Packet | None:
    if len(data) < off + 40 or data[off] >> 4 != 6:
        return None
    length, nxt = struct.unpack_from("!HB", data, off + 4)
    p.version = 6
    p.src = socket.inet_ntop(socket.AF_INET6, data[off + 8:off + 24])
    p.dst = socket.inet_ntop(socket.AF_INET6, data[off + 24:off + 40])
    end, off = off + 40 + length, off + 40
    for _ in range(8):
        if nxt in _V6_EXT and len(data) >= off + 2:
            nxt, off = data[off], off + 8 * (data[off + 1] + 1)
        elif nxt == 44 and len(data) >= off + 8:  # fragment header
            if struct.unpack_from("!H", data, off + 2)[0] & 0xFFF8:
                p.proto = _PROTOS.get(data[off], str(data[off]))
                return p
            nxt, off = data[off], off + 8
        else:
            break
    return _transport(p, nxt, data[off:end])


def _transport(p: Packet, proto: int, seg: bytes) -> Packet:
    p.proto = _PROTOS.get(proto, str(proto))
    if proto == 6 and len(seg) >= 20:
        p.sport, p.dport = struct.unpack_from("!HH", seg, 0)
        p.flags = seg[13]
        p.payload = seg[(seg[12] >> 4) * 4:]
    elif proto == 17 and len(seg) >= 8:
        p.sport, p.dport = struct.unpack_from("!HH", seg, 0)
        p.payload = seg[8:]
    return p


# ------------------------------------------------------------ application layer
def is_tls(payload: bytes) -> bool:
    """A TLS record (handshake, alert or application data) starts this segment."""
    return len(payload) >= 5 and payload[0] in (0x15, 0x16, 0x17) and payload[1] == 3 and payload[2] <= 4


def tls_sni(payload: bytes) -> str:
    """The server name from a TLS ClientHello, or ""."""
    try:
        if payload[0] != 0x16 or payload[5] != 0x01:
            return ""
        i = 9 + 2 + 32                                   # record + handshake headers, version, random
        i += 1 + payload[i]                              # session id
        i += 2 + struct.unpack_from("!H", payload, i)[0]  # cipher suites
        i += 1 + payload[i]                              # compression methods
        end = i + 2 + struct.unpack_from("!H", payload, i)[0]
        i += 2
        while i + 4 <= min(end, len(payload)):
            kind, length = struct.unpack_from("!HH", payload, i)
            if kind == 0:  # server_name: list length, name type, name length, name
                n = struct.unpack_from("!H", payload, i + 7)[0]
                return clean_name(payload[i + 9:i + 9 + n].decode("ascii"))
            i += 4 + length
    except (IndexError, struct.error, UnicodeDecodeError):
        pass
    return ""


_NAME = re.compile(r"[a-z0-9_*]([a-z0-9_.-]{0,251}[a-z0-9])?")


def clean_name(name: str) -> str:
    """A hostname from a packet, lower-cased, or "" when it isn't one."""
    name = name.strip().lower().rstrip(".")
    return name if _NAME.fullmatch(name) else ""


_METHODS = (b"GET ", b"POST ", b"PUT ", b"PATCH ", b"DELETE ", b"HEAD ", b"OPTIONS ")


def http_request(payload: bytes) -> tuple[bytes, dict[bytes, bytes], bytes] | None:
    """(request line, headers with lower-case names, body so far) for a plain HTTP request."""
    if not payload.startswith(_METHODS):
        return None
    head, _, body = payload.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    headers: dict[bytes, bytes] = {}
    for line in lines[1:]:
        name, sep, value = line.partition(b":")
        if sep:
            headers[name.strip().lower()] = value.strip()
    return lines[0], headers, body


def dns_answers(payload: bytes) -> list[tuple[str, str]]:
    """(address, name asked for) for each A/AAAA record in a DNS response."""
    try:
        msg = dns.message.from_wire(payload, ignore_trailing=True)
    except (dns.exception.DNSException, ValueError, IndexError, UnicodeError):
        return []
    if not msg.question:
        return []
    asked = clean_name(msg.question[0].name.to_text())
    out = []
    for rrset in msg.answer:
        if rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            out += [(r.address, asked) for r in rrset]
    return out if asked else []


def dhcp_reply(payload: bytes) -> tuple[int, str] | None:
    """(message type, server identifier) for a DHCP server reply; the server id may be ""."""
    if len(payload) < 240 or payload[0] != 2 or payload[236:240] != b"\x63\x82\x53\x63":
        return None
    kind, server, i = 0, "", 240
    while i < len(payload) and payload[i] != 255:
        if payload[i] == 0:
            i += 1
            continue
        if i + 1 >= len(payload):
            break
        code, length = payload[i], payload[i + 1]
        value = payload[i + 2:i + 2 + length]
        if code == 53 and length == 1:
            kind = value[0]
        elif code == 54 and length == 4:
            server = socket.inet_ntoa(value)
        i += 2 + length
    return (kind, server) if kind else None


def snmp_community_version(payload: bytes) -> int | None:
    """SNMP version (0 = v1, 1 = v2c) of a message that carries a community string; None for v3 or not SNMP."""
    try:
        if payload[0] != 0x30:
            return None
        i = 2 + (payload[1] & 0x7F if payload[1] & 0x80 else 0)  # long-form length
        if payload[i:i + 2] != b"\x02\x01" or payload[i + 3] != 0x04:
            return None
        return payload[i + 2] if payload[i + 2] in (0, 1) else None
    except IndexError:
        return None


def mqtt_connect_has_password(payload: bytes) -> bool:
    try:
        if payload[0] != 0x10:
            return False
        i = 1
        while payload[i] & 0x80 and i < 4:  # remaining length, 1 to 4 bytes
            i += 1
        i += 1
        n = struct.unpack_from("!H", payload, i)[0]
        if payload[i + 2:i + 2 + n] not in (b"MQTT", b"MQIsdp"):
            return False
        return bool(payload[i + 2 + n + 1] & 0x40)  # protocol level, then connect flags
    except (IndexError, struct.error):
        return False
