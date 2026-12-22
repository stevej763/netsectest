"""Plain-language "why it matters" and "how to fix" for each check."""
from __future__ import annotations

_BIND = "Bind it to localhost or an internal Docker network so only the apps that need it can connect."
_FIREWALL = "If other machines need it, allow only those addresses in the host firewall."

# port -> (why, steps) for lan.risky_port
_PORTS: dict[int, tuple[str, list[str]]] = {
    21: ("FTP sends usernames, passwords and files unencrypted.", ["Switch to SFTP, then turn the FTP server off."]),
    23: ("Telnet sends everything, including the password, unencrypted.",
         ["Turn Telnet off and use SSH.", "If the device only supports Telnet, isolate it on its own VLAN."]),
    445: ("File shares are a common way for malware to spread between machines on a network.",
          ["Check guest access is off and SMBv1 is disabled.", _FIREWALL]),
    1883: ("MQTT is often left without a password, and messages are unencrypted. Anyone on the LAN may be able to "
           "read sensors or control devices.",
           ["Require a username and password on the broker.", "Use MQTT over TLS (port 8883) where devices support it."]),
    2375: ("Anyone who can reach this port can start a container that mounts the host's disk, which is the same as "
           "having root on the machine. There is no password.",
           ["Remove the tcp://0.0.0.0:2375 listener from the Docker daemon settings and restart Docker.",
            "For remote access use an SSH context: docker context create box --docker host=ssh://user@host."]),
    2376: ("This is the Docker API over TLS. It is only safe if client certificates are required.",
           ["Check the daemon runs with tlsverify, or switch to an SSH context."]),
    5900: ("VNC often has a weak password or none, and gives full control of the screen.",
           ["Turn VNC off if you don't use it.", "Otherwise bind it to localhost and connect through SSH or your VPN."]),
    6379: ("Redis has no password by default. Someone who can connect can read or change the data, and can sometimes "
           "take over the host.", [_BIND, "Set requirepass or ACL users in redis.conf."]),
    11211: ("Memcached has no login, so anyone who connects can read what is cached.", [_BIND]),
}
_DB = ("A database reachable from the whole LAN can be attacked directly, without going through the app in front of it.",
       [_BIND, _FIREWALL, "Make sure every account has a strong password."])
_PORTS.update({p: _DB for p in (3306, 5432, 8086, 9200, 27017)})

_CHECKS: dict[str, tuple[str, list[str]]] = {
    "lan.risky_port": ("This kind of service is a common target once someone is on your network.",
                       ["Turn the service off if you don't need it.", _FIREWALL]),
    "lan.plaintext_http": (
        "Anyone on the LAN can read logins and session cookies sent to this page.",
        ["Reach the service through your TLS reverse proxy.",
         "Stop publishing the port on the LAN: bind it to localhost or the proxy's Docker network.",
         "If you accept this on your LAN, mark it as expected."]),
    "lan.unidentified_service": ("nmap could not tell what is listening here.",
                                 ["On the host, run: sudo ss -tlnp, and look up the port.", "Close it if you don't recognise it."]),
    "external.unexpected_open": (
        "Anyone on the internet can reach this port directly, without the TLS, login or rate limits your reverse "
        "proxy adds.",
        ["Remove the port-forward on your router, and check UPnP hasn't added it back.",
         "Reach the service through the reverse proxy or your VPN instead.",
         "If it should be open, add the port to external.expected_open in config.yaml."]),
    "external.expected_open": ("This port is on your expected list, so it is only recorded.", []),
    "external.internetdb_ports": (
        "Internet-wide scanners have seen these ports open on your address, so attackers can look them up without "
        "scanning you. The record can be days or weeks old.",
        ["Check your router's port-forwards and UPnP list for these ports.",
         "If your ISP changes your address, the record may belong to its previous user."]),
    "external.internetdb_vulns": (
        "Shodan matched version numbers it saw on your address to known vulnerabilities. These are guesses from "
        "banners, not proof.",
        ["Compare the CVE list with the versions you run.", "Update anything that matches."]),
    "external.internetdb": ("What Shodan's free database holds about your address.", []),
    "subdomains.dangling_cname": (
        "If the name this record points at can be registered by someone else, they can put their own site on your domain.",
        ["Delete the CNAME record, or point it at something you control."]),
    "subdomains.not_via_proxy": (
        "Traffic to this name skips your reverse proxy and any login or filtering on it.",
        ["If the service should be behind the proxy, point the record at the proxy's address.",
         "If it is a VPN endpoint or hosted elsewhere on purpose, mark it as expected."]),
    "subdomains.private_ip_in_public_dns": (
        "Public DNS shows part of your internal addressing to anyone who looks.",
        ["Move the record to your internal DNS, for example Pi-hole local DNS records.",
         "If you rely on it for internal TLS names, mark it as expected."]),
    "subdomains.stale_ct_name": ("Certificate logs are public, so this name can be found even though it no longer resolves.",
                                 ["Nothing to fix. Use a wildcard certificate if you want to keep future names private."]),
    "subdomains.wildcard_dns": ("Every name under this domain resolves.", ["Fine if your proxy rejects unknown hostnames."]),
    "subdomains.found": ("Part of your public inventory.", []),
    "traffic.plaintext_login": (
        "The login crossed the network unencrypted. Anyone who can see the traffic (a compromised device on the "
        "LAN, someone on your Wi-Fi, or anything between you and an internet server) can read it and reuse it. "
        "sectest did not keep the password.",
        ["Switch the service to its TLS version: HTTPS through your reverse proxy, FTPS or SFTP, IMAPS (993), "
         "POP3S (995), SMTP on 465 or with STARTTLS, MQTT over TLS (8883), SNMPv3.",
         "Change the password, since it has been sent in the clear.",
         "This closes once a capture sees the same port speaking TLS. If you retire the port instead, mark this "
         "as expected."]),
    "traffic.dns_bypass": (
        "Lookups that skip your own resolver skip its ad and malware blocking and its logs. Devices that ignore "
        "the DNS server DHCP gives them are often smart TVs or IoT gadgets with a resolver built in, or browsers "
        "using DNS over HTTPS.",
        ["In the router's firewall, block outbound port 53 and 853 from everything except your resolver, or "
         "redirect port 53 to it.",
         "For browsers, turn off secure DNS / DNS over HTTPS, or set it to use your resolver.",
         "Your resolvers are listed in traffic.dns_servers in config.yaml."]),
    "traffic.llmnr_nbns": (
        "When a normal DNS lookup fails, this device shouts the name to the whole LAN. Tools like Responder answer "
        "those shouts and get the device to send them a Windows password hash.",
        ["Windows: Group Policy > Computer Configuration > Administrative Templates > Network > DNS Client > "
         "Turn off multicast name resolution.",
         "Windows: in the network adapter's IPv4 > Advanced > WINS settings, choose Disable NetBIOS over TCP/IP.",
         "Linux: set LLMNR=no in /etc/systemd/resolved.conf."]),
    "traffic.risky_outbound": (
        "SMB and NetBIOS to the internet can send Windows password hashes to whoever runs the server. Telnet is "
        "unencrypted, and IRC is a common way for malware to take orders.",
        ["Find out what on the device made the connection.",
         "Block outbound TCP 135, 137-139 and 445 at the router; there is almost never a reason to allow them.",
         "If the device looks compromised, take it off the network and reinstall it."]),
    "traffic.arp_conflict": (
        "Two network cards answered for the same address. That is either an address conflict, or ARP spoofing: a "
        "machine claiming to be another, often the router, so traffic passes through it.",
        ["Look up both MAC addresses in your router's client list to see which devices they are.",
         "If one is unknown, unplug it or block it, then check who has been on your network.",
         "Give fixed addresses as DHCP reservations so devices can't clash."]),
    "traffic.rogue_dhcp": (
        "DHCP tells every device which router and DNS server to use. A second DHCP server, whether a misconfigured "
        "access point or an attacker, can send devices through itself.",
        ["Find the device by its MAC address and turn its DHCP server off (access points and mesh nodes often have "
         "one on by default).",
         "List your real DHCP server in traffic.dhcp_servers in config.yaml.",
         "Managed switches can block DHCP replies from other ports (DHCP snooping)."]),
}


def for_finding(check: str, target: str) -> dict:
    why, steps = _CHECKS.get(check, ("", []))
    if check == "lan.risky_port":
        port = int(target.rsplit(":", 1)[1].split("/")[0])
        why, steps = _PORTS.get(port, (why, steps))
    return {"why": why, "fix": steps}
