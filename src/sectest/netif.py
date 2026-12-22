"""This machine's network interfaces and default route, without root and without extra packages.

Used by the traffic capture, which must know which network it is listening to before it starts.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import ipaddress
import re
import socket
import subprocess
import sys
from dataclasses import dataclass

IFACE_NAME = re.compile(r"[A-Za-z0-9][\w.:@-]{0,31}")  # never starts with "-", so tcpdump can't read it as an option


@dataclass
class Route:
    interface: str
    gateway: str = ""


class _Sockaddr(ctypes.Structure):
    _fields_ = [("head", ctypes.c_uint8 * 2), ("port", ctypes.c_uint16), ("addr", ctypes.c_uint8 * 4)]


class _Ifaddrs(ctypes.Structure):
    pass


_Ifaddrs._fields_ = [("next", ctypes.POINTER(_Ifaddrs)), ("name", ctypes.c_char_p), ("flags", ctypes.c_uint),
                     ("addr", ctypes.POINTER(_Sockaddr)), ("netmask", ctypes.POINTER(_Sockaddr))]


def _family(sa: _Sockaddr) -> int:
    # BSD/macOS: one length byte, then a one-byte family. Linux: a two-byte family in host order.
    return sa.head[1] if sys.platform == "darwin" else int.from_bytes(bytes(sa.head), sys.byteorder)


def addresses() -> dict[str, list[ipaddress.IPv4Interface]]:
    """IPv4 addresses (with their network) of every interface, from getifaddrs(3)."""
    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    head = ctypes.POINTER(_Ifaddrs)()
    if libc.getifaddrs(ctypes.byref(head)) != 0:
        raise OSError(ctypes.get_errno(), "getifaddrs failed")
    out: dict[str, list[ipaddress.IPv4Interface]] = {}
    try:
        node = head
        while node:
            ifa = node.contents
            if ifa.addr and ifa.netmask and _family(ifa.addr.contents) == socket.AF_INET:
                ip = ipaddress.IPv4Address(bytes(ifa.addr.contents.addr))
                mask = ipaddress.IPv4Address(bytes(ifa.netmask.contents.addr))
                out.setdefault(ifa.name.decode(errors="replace"), []).append(ipaddress.IPv4Interface(f"{ip}/{mask}"))
            node = ifa.next
    finally:
        libc.freeifaddrs(head)
    return out


def default_route() -> Route | None:
    """The interface (and gateway) of the IPv4 default route."""
    try:
        with open("/proc/net/route") as f:  # Linux
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) >= 3 and parts[1] == "00000000":
                    gw = ipaddress.IPv4Address(int(parts[2], 16).to_bytes(4, "little"))
                    return Route(parts[0], "" if int(gw) == 0 else str(gw))
        return None
    except FileNotFoundError:
        pass
    try:  # macOS and the BSDs
        out = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    iface = re.search(r"interface:\s*(\S+)", out)
    gw = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", out)
    return Route(iface[1], gw[1] if gw else "") if iface else None
