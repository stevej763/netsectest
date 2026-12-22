import base64
import io
import ipaddress
import socket
import struct
import time

import dns.message
import dns.rrset
import pytest

from sectest import netif
from sectest.findings import ScanResult
from sectest.monitor import Monitor, ScanStopped
from sectest.scanners import packets, traffic
from sectest.scope import OutOfScopeError, Scope
from sectest.store import Store, finding_id

ME, NAS, TV, PIHOLE, ROUTER = "192.168.1.10", "192.168.1.20", "192.168.1.30", "192.168.1.5", "192.168.1.1"
MACS = {ME: "02:00:00:00:00:10", NAS: "02:00:00:00:00:20", TV: "02:00:00:00:00:30", PIHOLE: "02:00:00:00:00:05",
        ROUTER: "02:00:00:00:00:01"}
SCOPE = Scope.from_config({"networks": ["192.168.1.0/24"]})
NET = [ipaddress.ip_network("192.168.1.0/24")]


# ------------------------------------------------------------- packet builders
def eth(src_mac, dst_mac, etype, body):
    return bytes.fromhex(dst_mac.replace(":", "")) + bytes.fromhex(src_mac.replace(":", "")) + struct.pack("!H", etype) + body


def ipv4(src, dst, proto, seg):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(seg), 0, 0, 64, proto, 0,
                       socket.inet_aton(src), socket.inet_aton(dst))
    return head + seg


def tcp(sport, dport, flags=0x18, data=b""):
    return struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 65535, 0, 0) + data


def udp(sport, dport, data=b""):
    return struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data


def mac_of(ip):
    return MACS.get(ip, "02:00:00:00:00:99")


def frame(src, dst, proto, sport, dport, data=b"", flags=0x18, dst_mac=None):
    seg = tcp(sport, dport, flags, data) if proto == "tcp" else udp(sport, dport, data)
    return eth(mac_of(src), dst_mac or mac_of(dst), 0x0800, ipv4(src, dst, 6 if proto == "tcp" else 17, seg))


def arp(sender_ip, sender_mac, target_ip, op=2):
    body = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, op, bytes.fromhex(sender_mac.replace(":", "")),
                       socket.inet_aton(sender_ip), b"\0" * 6, socket.inet_aton(target_ip))
    return eth(sender_mac, "ff:ff:ff:ff:ff:ff", 0x0806, body)


def pcap(frames, t0=1000.0, step=0.01):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, f in enumerate(frames):
        ts = t0 + i * step
        out += struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(f), len(f)) + f
    return out


def analyse(frames, *, step=0.01, duration=60, **kw):
    a = traffic.Analyzer(SCOPE, NET, {ME}, gateway=ROUTER, duration=duration, t0=1000.0, **kw)
    reader = packets.PcapReader(io.BytesIO(pcap(frames, step=step)))
    for ts, size, data in reader:
        if (p := packets.decode(reader.linktype, ts, size, data)) is not None:
            a.feed(p)
    res = ScanResult("traffic", "", "")
    a.result(res)
    return res


def by_check(res, check):
    return {f.target: f for f in res.findings if f.check == check}


def client_hello(sni: str) -> bytes:
    name = sni.encode()
    ext = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    body = b"\x03\x03" + b"\0" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00" + struct.pack("!H", len(ext)) + ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def dns_response(name, address):
    q = dns.message.make_query(name, "A")
    r = dns.message.make_response(q)
    r.answer.append(dns.rrset.from_text(name, 60, "IN", "A", address))
    return r.to_wire()


# ------------------------------------------------------------------- decoding
def test_decode_tcp_udp_arp_and_garbage():
    p = packets.decode(1, 1.0, 100, frame(ME, NAS, "tcp", 50000, 80, b"GET / HTTP/1.1\r\n\r\n", flags=0x18))
    assert (p.src, p.dst, p.proto, p.sport, p.dport, p.src_mac) == (ME, NAS, "tcp", 50000, 80, MACS[ME])
    assert p.payload.startswith(b"GET /")
    assert packets.decode(1, 1.0, 60, arp(NAS, MACS[NAS], ME)).arp == (2, MACS[NAS], NAS)
    for junk in (b"", b"\x00" * 13, frame(ME, NAS, "udp", 1, 2)[:20], b"\xff" * 80):
        packets.decode(1, 1.0, 80, junk)  # must not raise
    assert packets.decode(999, 1.0, 10, b"abc") is None


def test_reader_stops_quietly_on_a_cut_record():
    data = pcap([frame(ME, NAS, "udp", 1, 2, b"x")] * 3)
    assert len(list(packets.PcapReader(io.BytesIO(data[:-5])))) == 2
    with pytest.raises(packets.PcapError):
        packets.PcapReader(io.BytesIO(b""))


def test_tls_sni_dns_and_dhcp_parsers():
    assert packets.tls_sni(client_hello("Example.COM")) == "example.com"
    assert packets.tls_sni(client_hello("x")[:30]) == ""
    assert packets.dns_answers(dns_response("cdn.example.net.", "93.184.216.34")) == [("93.184.216.34", "cdn.example.net")]
    assert packets.dns_answers(b"\x00" * 5) == []
    assert packets.clean_name("bad name<script>") == ""


# ------------------------------------------------------------------- analysis
def test_plaintext_logins_are_found_without_keeping_the_secret():
    basic = b"GET /admin HTTP/1.1\r\nHost: nas.lan:8080\r\nAuthorization: Basic " + base64.b64encode(b"admin:hunter2") + b"\r\n\r\n"
    form_head = b"POST /login HTTP/1.1\r\nHost: router\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"
    mqtt = b"\x10\x1a\x00\x04MQTT\x04\xc2\x00\x3c" + b"\x00\x02id\x00\x04user\x00\x04pass"
    res = analyse([
        frame(ME, NAS, "tcp", 50001, 8080, basic),
        frame(ME, ROUTER, "tcp", 50002, 80, form_head),
        frame(ME, ROUTER, "tcp", 50002, 80, b"user=admin&password=hunter2"),
        frame(TV, NAS, "tcp", 50003, 21, b"PASS hunter2\r\n"),
        frame(TV, NAS, "tcp", 50004, 1883, mqtt),
        frame(TV, "8.8.4.4", "tcp", 50005, 110, b"USER bob\r\n"),  # USER alone is not the password
        frame(ME, NAS, "tcp", 50006, 80, b"GET / HTTP/1.1\r\nHost: nas\r\nCookie: bypass=1\r\n\r\n"),
    ])
    found = by_check(res, "traffic.plaintext_login")
    assert set(found) == {f"{NAS}:8080/tcp", f"{ROUTER}:80/tcp", f"{NAS}:21/tcp", f"{NAS}:1883/tcp"}
    assert found[f"{NAS}:8080/tcp"].evidence == {"seen": ["HTTP Basic auth"], "clients": [ME], "names": ["nas.lan"]}
    assert found[f"{ROUTER}:80/tcp"].evidence["seen"] == ["Password in an HTTP form"]
    assert found[f"{NAS}:21/tcp"].title == "FTP password sent unencrypted"
    assert "hunter2" not in repr(res.to_dict()) and "admin:" not in repr(res.to_dict())


def test_tls_on_the_port_rechecks_a_plaintext_login():
    res = analyse([frame(ME, NAS, "tcp", 50001, 8443, client_hello("nas.example.com"))])
    assert "traffic.plaintext_login|192.168.1.20:8443/tcp" in res.data["checked"]
    assert res.data["encryption"]["encrypted"] > 0 and res.data["encryption"]["plaintext"] == 0


def test_dns_bypass_only_when_resolvers_are_configured():
    frames = [frame(TV, "8.8.8.8", "udp", 40000 + i, 53, b"q") for i in range(3)]
    frames += [frame(ME, PIHOLE, "udp", 41000 + i, 53, b"q") for i in range(6)]
    frames += [frame(PIHOLE, "1.1.1.1", "udp", 42000, 53, b"q")]  # Pi-hole forwarding upstream is fine
    assert not by_check(analyse(frames), "traffic.dns_bypass")
    res = analyse(frames, dns_servers=[PIHOLE])
    assert set(by_check(res, "traffic.dns_bypass")) == {TV}
    assert by_check(res, "traffic.dns_bypass")[TV].evidence["resolvers"] == {"8.8.8.8": 3}
    assert f"traffic.dns_bypass|{ME}" in res.data["checked"]


def test_dns_over_tls_and_known_doh_count_as_bypass():
    res = analyse([frame(TV, "9.9.9.9", "tcp", 40000, 853, flags=0x02), frame(ME, "1.1.1.1", "tcp", 40001, 443, flags=0x02)],
                  dns_servers=[PIHOLE])
    got = by_check(res, "traffic.dns_bypass")
    assert got[TV].evidence["resolvers"] == {"9.9.9.9 (DNS over TLS)": 1}
    assert got[ME].evidence["resolvers"] == {"1.1.1.1 (likely DNS over HTTPS)": 1}


def test_llmnr_and_netbios_queries():
    llmnr = frame(TV, "224.0.0.252", "udp", 50000, 5355, b"\x00\x01\x00\x00", dst_mac="01:00:5e:00:00:fc")
    nbns = frame(NAS, "192.168.1.255", "udp", 137, 137, b"\x00\x01\x01\x10", dst_mac="ff:ff:ff:ff:ff:ff")
    lookups = [frame(ME, PIHOLE, "udp", 50000 + i, 53, b"q") for i in range(5)]
    res = analyse([llmnr, nbns, *lookups])
    got = by_check(res, "traffic.llmnr_nbns")
    assert set(got) == {TV, NAS} and "LLMNR" in got[TV].title and "NetBIOS" in got[NAS].title
    assert f"traffic.llmnr_nbns|{ME}" in res.data["checked"]
    assert "192.168.1.255" not in {d["address"] for d in res.data["devices"]}


def test_risky_outbound_needs_the_device_to_open_it():
    res = analyse([frame(TV, "93.184.216.50", "tcp", 50000, 445, flags=0x02),
                   frame("93.184.216.51", NAS, "tcp", 445, 50000, flags=0x10)])  # mid-flow, direction unknown
    got = by_check(res, "traffic.risky_outbound")
    assert set(got) == {TV} and got[TV].evidence["connections"] == ["93.184.216.50:445"]
    many = [frame(ME, "93.184.216.34", "tcp", 50000 + i, 443, flags=0x02) for i in range(20)]
    assert f"traffic.risky_outbound|{ME}" in analyse(many).data["checked"]


def test_arp_conflict_on_the_router_is_high():
    res = analyse([arp(ROUTER, MACS[ROUTER], ME), arp(ROUTER, "02:66:66:66:66:66", ME), arp(NAS, MACS[NAS], ME)])
    got = by_check(res, "traffic.arp_conflict")
    assert set(got) == {ROUTER} and got[ROUTER].severity.name == "HIGH"
    assert got[ROUTER].evidence["macs"] == sorted([MACS[ROUTER], "02:66:66:66:66:66"])
    assert f"traffic.arp_conflict|{NAS}" in res.data["checked"]


def dhcp_offer(server):
    body = b"\x02\x01\x06\x00" + b"\0" * 232 + b"\x63\x82\x53\x63" + b"\x35\x01\x02" + b"\x36\x04" + socket.inet_aton(server) + b"\xff"
    return frame(server, "255.255.255.255", "udp", 67, 68, body, dst_mac="ff:ff:ff:ff:ff:ff")


def test_rogue_dhcp():
    two = [dhcp_offer(ROUTER), dhcp_offer("192.168.1.77")]
    assert {f.severity.name for f in by_check(analyse(two), "traffic.rogue_dhcp").values()} == {"MEDIUM"}
    assert set(by_check(analyse(two), "traffic.rogue_dhcp")) == {ROUTER, "192.168.1.77"}
    res = analyse(two, dhcp_servers=[ROUTER])
    assert set(by_check(res, "traffic.rogue_dhcp")) == {"192.168.1.77"} and "traffic.rogue_dhcp|*" in res.data["checked"]
    assert not by_check(analyse([dhcp_offer(ROUTER)]), "traffic.rogue_dhcp")


def test_out_of_scope_devices_are_not_reported():
    a = traffic.Analyzer(Scope.from_config({"networks": ["192.168.1.0/25"]}), NET, {ME}, duration=60, t0=1000.0)
    for f in (frame("192.168.1.200", NAS, "tcp", 5000, 21, b"PASS x\r\n"), frame("192.168.1.200", "192.168.1.201", "tcp", 5000, 21, b"PASS x\r\n")):
        a.feed(packets.decode(1, 1000.0, len(f), f))
    res = ScanResult("traffic", "", "")
    a.result(res)
    assert [f.target for f in res.findings] == [f"{NAS}:21/tcp"]  # the in-scope server, not the 192.168.1.201 one
    assert {d["address"] for d in res.data["devices"]} == {NAS}


def test_summary_names_destinations_and_spikes():
    quiet = [frame(ME, PIHOLE, "udp", 50000, 53, b"q") for _ in range(60)]
    burst = [frame("93.184.216.34", NAS, "tcp", 443, 50001, b"\x17\x03\x03" + b"x" * 1400) for _ in range(500)]
    frames = [frame(PIHOLE, ME, "udp", 53, 50000, dns_response("cdn.example.net.", "93.184.216.34"))]
    frames += [frame(NAS, "93.184.216.34", "tcp", 50001, 443, client_hello("cdn.example.net"), flags=0x02)]
    frames += quiet[:30] + burst + quiet[30:]
    res = analyse(frames, step=0.001, duration=60)
    d = res.data
    assert d["destinations"][0]["address"] == "93.184.216.34" and d["destinations"][0]["name"] == "cdn.example.net"
    assert d["destinations"][0]["devices"] == [NAS]
    nas = next(x for x in d["devices"] if x["address"] == NAS)
    assert nas["received"] > 700_000 and nas["encrypted"] > nas["plaintext"]
    assert nas["top"][0]["name"] == "cdn.example.net" and nas["top"][0]["internet"] is True
    assert len(d["timeline"]) == 60 and sum(d["timeline"]) == d["bytes"]


def test_spike_is_called_out_with_its_device():
    frames, a = [], traffic.Analyzer(SCOPE, NET, {ME}, duration=60, t0=0.0)
    for second in range(60):
        n = 400 if second == 30 else 2
        for _ in range(n):
            f = frame("93.184.216.34", NAS, "tcp", 443, 50001, b"\x17\x03\x03" + b"x" * 1400)
            a.feed(packets.decode(1, second + 0.5, len(f), f))
    res = ScanResult("traffic", "", "")
    a.result(res)
    (spike,) = res.data["spikes"]
    assert (spike["start"], spike["end"], spike["device"]) == (30, 31, NAS)
    assert spike["bytes"] > 10 * spike["baseline"]


def test_sees_others_only_with_a_mirror_port():
    own = [frame(ME, NAS, "tcp", 50000, 22, b"x") for _ in range(30)]
    assert analyse(own).data["sees_others"] is False
    mirrored = [frame(TV, NAS, "tcp", 50000, 22, b"x") for _ in range(30)]
    assert analyse(mirrored).data["sees_others"] is True


# ------------------------------------------------------------------- run()
CFG = {"traffic": {"interface": "eth0", "duration": 10}}


def fake_addresses(nets="192.168.1.10/24"):
    return lambda: {"eth0": [ipaddress.IPv4Interface(n) for n in nets.split()]}


def test_run_refuses_an_interface_outside_scope(monkeypatch):
    monkeypatch.setattr(netif, "default_route", lambda: netif.Route("eth0", ROUTER))
    with pytest.raises(OutOfScopeError):
        traffic.run(CFG, SCOPE, capture=lambda *a: pytest.fail("listened"), addresses=fake_addresses("10.0.0.5/24"))
    with pytest.raises(OutOfScopeError):  # one in-scope network is not enough when the interface is on another too
        traffic.run(CFG, SCOPE, capture=lambda *a: pytest.fail("listened"), addresses=fake_addresses("192.168.1.10/24 10.0.0.5/24"))
    with pytest.raises(ValueError):
        traffic.run({"traffic": {"interface": "-w/tmp/x"}}, SCOPE, capture=lambda *a: pytest.fail("listened"))
    with pytest.raises(ValueError):
        traffic.run({"traffic": {"interface": "eth0", "duration": 5}}, SCOPE, capture=lambda *a: pytest.fail("listened"))


def test_run_feeds_the_capture_into_findings(monkeypatch):
    monkeypatch.setattr(netif, "default_route", lambda: netif.Route("eth0", ROUTER))

    def capture(iface, duration, snaplen, promiscuous, feed, monitor):
        assert (iface, duration, snaplen, promiscuous) == ("eth0", 10, 1024, True)
        f = frame(TV, NAS, "tcp", 50000, 23, b"\xff\xfb\x01login")
        feed(packets.decode(1, time.time(), len(f), f))
        return {"seconds": 10, "linktype": 1, "dropped": 3}

    res = traffic.run(CFG, SCOPE, capture=capture, addresses=fake_addresses())
    assert [f.title for f in res.findings] == ["Telnet session in the clear"]
    assert res.data["interface"] == "eth0" and res.data["networks"] == ["192.168.1.0/24"] and res.data["gateway"] == ROUTER
    assert res.errors == ["the kernel dropped 3 packets, so the capture is incomplete"]


# ------------------------------------------------------------------- history
def record(store, res):
    return store.finish_run(store.start_run("manual", ["traffic"], []), "done", [], [res])


def test_store_only_fixes_what_the_capture_rechecked():
    store = Store(":memory:")
    login = analyse([frame(ME, NAS, "tcp", 50000, 21, b"PASS x\r\n")])
    fid = finding_id("traffic.plaintext_login", f"{NAS}:21/tcp")
    assert record(store, login)["new"] == 1
    assert record(store, analyse([frame(ME, NAS, "tcp", 50000, 22, b"SSH-2.0-x")]))["fixed"] == 0  # other port: unknown
    assert store.finding(fid)["state"] == "open"
    assert record(store, analyse([frame(ME, NAS, "tcp", 50001, 21, client_hello("nas"))]))["fixed"] == 1  # FTPS now


def test_wildcard_check_closes_a_dhcp_server_that_went_quiet():
    store = Store(":memory:")
    record(store, analyse([dhcp_offer(ROUTER), dhcp_offer("192.168.1.77")], dhcp_servers=[ROUTER]))
    fid = finding_id("traffic.rogue_dhcp", "192.168.1.77")
    assert record(store, analyse([frame(ME, NAS, "tcp", 1, 2)], dhcp_servers=[ROUTER]))["fixed"] == 0  # no DHCP seen
    assert record(store, analyse([dhcp_offer(ROUTER)], dhcp_servers=[ROUTER]))["fixed"] == 1
    assert store.finding(fid)["state"] == "fixed"


# ------------------------------------------------------------------- tcpdump
def test_tcpdump_missing(monkeypatch):
    monkeypatch.setattr(traffic.shutil, "which", lambda _: None)
    with pytest.raises(RuntimeError, match="tcpdump is not installed"):
        traffic.tcpdump("eth0", 10, 1024, True, lambda p: None, Monitor())


def fake_tcpdump(tmp_path, monkeypatch, body: str):
    exe = tmp_path / "tcpdump"
    exe.write_text("#!/bin/sh\n" + body)
    exe.chmod(0o755)
    monkeypatch.setattr(traffic.shutil, "which", lambda _: str(exe))


def test_tcpdump_stream_is_decoded_and_stopped_at_the_deadline(tmp_path, monkeypatch):
    stream = tmp_path / "cap.pcap"
    stream.write_bytes(pcap([frame(ME, NAS, "tcp", 50000, 21, b"PASS x\r\n")]))
    # writes the capture, then waits like tcpdump until it is told to stop
    fake_tcpdump(tmp_path, monkeypatch, f"trap 'echo \"3 packets dropped by kernel\" >&2; exit 0' TERM\n"
                                        f"cat {stream}\nwhile true; do sleep 0.1; done\n")
    seen, labels = [], []
    stats = traffic.tcpdump("eth0", 1, 1024, True, seen.append, Monitor(on_progress=lambda f, label: labels.append(label)))
    assert [p.dport for p in seen] == [21] and stats["dropped"] == 3 and stats["linktype"] == 1
    assert any("1 packets" in x for x in labels)


def test_tcpdump_that_fails_reports_why(tmp_path, monkeypatch):
    fake_tcpdump(tmp_path, monkeypatch, "echo 'tcpdump: eth9: No such device exists' >&2\nexit 1\n")
    with pytest.raises(RuntimeError, match="No such device"):
        traffic.tcpdump("eth9", 5, 1024, True, lambda p: None, Monitor())


def test_stopping_a_capture_throws_it_away(tmp_path, monkeypatch):
    fake_tcpdump(tmp_path, monkeypatch, "while true; do sleep 0.1; done\n")
    m = Monitor(on_progress=lambda f, label: m.stop())
    with pytest.raises(ScanStopped):
        traffic.tcpdump("eth0", 30, 1024, True, lambda p: None, m)


def test_multicast_is_not_an_internet_destination():
    res = analyse([frame(TV, "224.0.0.252", "udp", 5355, 5355, b"\0\1\0\0", dst_mac="01:00:5e:00:00:fc"),
                   frame(ME, PIHOLE, "udp", 41000, 53, b"q")])
    assert res.data["destinations"] == []
    pihole = next(d for d in res.data["devices"] if d["address"] == PIHOLE)
    assert (pihole["top"][0]["address"], pihole["top"][0]["port"], pihole["top"][0]["served"]) == (ME, 53, True)
