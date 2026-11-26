#!/usr/bin/env python3
"""Commtel Log Simulator: sends realistic firewall syslog events to a lab SIEM.

Use only against lab or test SIEMs. Never send simulated events to a production SIEM.
Python 3.8+, standard library only.
Author: Hassan Kaleem, Detection Engineer at Commtel. MIT License.
"""
import argparse
import ipaddress
import random
import socket
import sys
import time
from datetime import datetime, timezone

VERSION = "1.0.0"
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
SERVICES = {22: "SSH", 23: "TELNET", 53: "DNS", 80: "HTTP", 443: "HTTPS", 445: "SMB", 3389: "RDP", 3306: "MYSQL", 1433: "MSSQL", 8080: "HTTP-ALT"}


# ---------------------------------------------------------------- helpers
def now():
    return datetime.now()


def bsd_header(pri, host, ts):
    return f"<{pri}>{MONTHS[ts.month - 1]} {ts.day:2d} {ts:%H:%M:%S} {host} "


def proto_num(p):
    return {"tcp": 6, "udp": 17, "icmp": 1}.get(p, 6)


def service(port, proto="tcp"):
    return SERVICES.get(port, f"{proto}/{port}")


# ---------------------------------------------------------------- vendors
class PaloAlto:
    name, host = "Palo Alto (PAN-OS)", "PA-FW01"
    serial = "007951000123456"
    seq = 7000000

    def emit(self, e, ts):
        PaloAlto.seq += 1
        t = f"{ts:%Y/%m/%d %H:%M:%S}"
        if e["kind"] == "traffic":
            subtype = "end" if e["action"] == "allow" else "drop"
            action = "allow" if e["action"] == "allow" else "deny"
            rule = e.get("rule") or ("Allow-Outbound" if action == "allow" else "Deny-All")
            szone, dzone = ("trust", "untrust") if e.get("dir") == "out" else ("untrust", "trust")
            sent = e.get("bytes", 0)
            fields = ["1", t, self.serial, "TRAFFIC", subtype, "2561", t, e["src"], e["dst"],
                      "0.0.0.0", "0.0.0.0", rule, e.get("user", ""), "", e.get("app", "incomplete"),
                      "vsys1", szone, dzone, "ethernet1/1", "ethernet1/2", "Log-Forwarding", t,
                      str(random.randint(10000, 999999)), "1", str(e["sport"]), str(e["dport"]), "0", "0",
                      "0x0", e.get("proto", "tcp"), action, str(sent), str(sent), "0", "1", t, "0",
                      "any", "0", str(PaloAlto.seq), "0x0", "Pakistan" if e.get("dir") == "out" else "United States",
                      "Pakistan", "0", "1", "0",
                      "policy-deny" if action == "deny" else ("aged-out" if e.get("proto") == "udp" else "tcp-fin")]
            return bsd_header(14, self.host, ts) + ",".join(fields)
        ok = e["kind"] == "vpn_success"
        evid = "globalprotectgateway-auth-succ" if ok else "globalprotectgateway-auth-fail"
        desc = (f"GlobalProtect gateway user authentication {'succeeded' if ok else 'failed'}. "
                f"Login from: {e['src']}, Source region: US, User name: {e['user']}, Auth type: profile"
                + ("." if ok else ", Reason: Authentication failed: Invalid username or password."))
        fields = ["1", t, self.serial, "SYSTEM", "globalprotect", "0", t, "", evid, "GP-Gateway", "0", "0",
                  "general", "informational", f'"{desc}"', str(PaloAlto.seq), "0x0", "0", "0", "0", "0", "", self.host]
        return bsd_header(14, self.host, ts) + ",".join(fields)


class FortiGate:
    name, host = "Fortinet FortiGate (FortiOS)", "FGT-01"
    devid = "FGVM02TM21000001"

    def emit(self, e, ts):
        base = (f'date={ts:%Y-%m-%d} time={ts:%H:%M:%S} devname="{self.host}" devid="{self.devid}" '
                f'eventtime={int(ts.timestamp() * 1e9)} tz="+0500" ')
        if e["kind"] == "traffic":
            out = e.get("dir") == "out"
            action = "accept" if e["action"] == "allow" else "deny"
            body = (f'logid="{"0000000013" if action == "accept" else "0000000013"}" type="traffic" subtype="forward" '
                    f'level="{"notice" if action == "accept" else "warning"}" vd="root" '
                    f'srcip={e["src"]} srcport={e["sport"]} srcintf="{"port2" if out else "port1"}" '
                    f'srcintfrole="{"lan" if out else "wan"}" dstip={e["dst"]} dstport={e["dport"]} '
                    f'dstintf="{"port1" if out else "port2"}" dstintfrole="{"wan" if out else "lan"}" '
                    f'sessionid={random.randint(100000, 9999999)} proto={proto_num(e.get("proto", "tcp"))} '
                    f'action="{action}" policyid={1 if action == "accept" else 0} policytype="policy" '
                    f'service="{service(e["dport"], e.get("proto", "tcp"))}" trandisp="noop" duration=0 '
                    f'sentbyte={e.get("bytes", 0)} rcvdbyte=0 sentpkt={1 if action == "deny" else 4}'
                    + (f' user="{e["user"]}"' if e.get("user") else ""))
            return bsd_header(189, self.host, ts) + base + body
        ok = e["kind"] == "vpn_success"
        body = (f'logid="{"0101039947" if ok else "0101039426"}" type="event" subtype="vpn" '
                f'level="{"information" if ok else "alert"}" vd="root" logdesc="{"SSL VPN tunnel up" if ok else "SSL VPN login fail"}" '
                f'action="{"tunnel-up" if ok else "ssl-login-fail"}" tunneltype="ssl-web" remip={e["src"]} '
                f'user="{e["user"]}" group="N/A" dst_host="N/A" reason="{"N/A" if ok else "sslvpn_login_permission_denied"}" '
                f'msg="{"SSL tunnel established" if ok else "SSL user failed to logged in"}"')
        return bsd_header(185 if not ok else 190, self.host, ts) + base + body


class Sophos:
    name, host = "Sophos Firewall (SFOS)", "SFW-01"
    devid = "C01001K234RXPA1"

    def emit(self, e, ts):
        base = (f'device="SFW" date={ts:%Y-%m-%d} time={ts:%H:%M:%S} timezone="PKT" '
                f'device_name="XGS2100" device_id={self.devid} ')
        if e["kind"] == "traffic":
            allow = e["action"] == "allow"
            body = (f'log_id={"010101600001" if allow else "010102600002"} log_type="Firewall" '
                    f'log_component="Firewall Rule" log_subtype="{"Allowed" if allow else "Denied"}" '
                    f'status="{"Allow" if allow else "Deny"}" priority=Information duration=0 '
                    f'fw_rule_id={5 if allow else 0} policy_type=1 user_name="{e.get("user", "")}" '
                    f'in_interface="{"Port1" if e.get("dir") == "out" else "Port2"}" '
                    f'out_interface="{"Port2" if e.get("dir") == "out" else "Port1"}" '
                    f'src_ip={e["src"]} dst_ip={e["dst"]} protocol="{e.get("proto", "tcp").upper()}" '
                    f'src_port={e["sport"]} dst_port={e["dport"]} sent_bytes={e.get("bytes", 0)} recv_bytes=0')
            return bsd_header(30, self.host, ts) + base + body
        ok = e["kind"] == "vpn_success"
        body = (f'log_id={"062910617701" if ok else "062910617703"} log_type="Event" log_component="SSL VPN" '
                f'log_subtype="Authentication" status="{"Successful" if ok else "Failed"}" priority={"Information" if ok else "Notice"} '
                f'user_name="{e["user"]}" usergroupname="" auth_client="SSLVPN" auth_mechanism="Local" '
                f'src_ip={e["src"]} message="User {e["user"]} {"logged in" if ok else "failed to login"} to SSL VPN through Local authentication mechanism"')
        return bsd_header(30, self.host, ts) + base + body


class CheckPoint:
    name, host = "Check Point (Log Exporter syslog)", "cp-gw01"

    def emit(self, e, ts):
        iso = ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        head = f"<134>1 {iso} {self.host} CheckPoint {random.randint(1000, 30000)} - "
        if e["kind"] == "traffic":
            allow = e["action"] == "allow"
            kv = {"action": "Accept" if allow else "Drop", "ifdir": "outbound" if e.get("dir") == "out" else "inbound",
                  "ifname": "eth1" if e.get("dir") == "out" else "eth0", "origin": "10.0.0.1",
                  "originsicname": "CN=cp-gw01,O=cp-mgmt..abcd12", "product": "VPN-1 & FireWall-1",
                  "proto": str(proto_num(e.get("proto", "tcp"))), "s_port": str(e["sport"]), "service": str(e["dport"]),
                  "service_id": service(e["dport"]).lower(), "src": e["src"], "dst": e["dst"],
                  "rule_name": "Allow Outbound" if allow else "Cleanup rule", "layer_name": "Network",
                  "sent_bytes": str(e.get("bytes", 0))}
        else:
            ok = e["kind"] == "vpn_success"
            kv = {"action": "Log In" if ok else "Failed Log In", "product": "Mobile Access", "src": e["src"],
                  "user": e["user"], "auth_method": "Password",
                  "reason": "" if ok else "Wrong user name or password", "origin": "10.0.0.1"}
        body = "; ".join(f'{k}:"{v}"' for k, v in kv.items() if v != "")
        return head + "[" + body + "]"


class CiscoASA:
    name, host = "Cisco ASA", "ASA-FW01"

    def emit(self, e, ts):
        head = bsd_header(166, self.host, ts) + f"{ts:%b %d %Y %H:%M:%S}: "
        if e["kind"] == "traffic":
            p = e.get("proto", "tcp")
            if e["action"] == "allow":
                msg = "302015" if p == "udp" else "302013"
                return head + (f"%ASA-6-{msg}: Built outbound {p.upper()} connection {random.randint(100000, 999999)} "
                               f"for outside:{e['dst']}/{e['dport']} ({e['dst']}/{e['dport']}) "
                               f"to inside:{e['src']}/{e['sport']} ({e['src']}/{e['sport']})")
            return head + (f'%ASA-4-106023: Deny {p} src outside:{e["src"]}/{e["sport"]} '
                           f'dst inside:{e["dst"]}/{e["dport"]} by access-group "outside_access_in" [0x0, 0x0]')
        if e["kind"] == "vpn_success":
            return head + f"%ASA-6-113004: AAA user authentication Successful : server = 10.0.0.10 : user = {e['user']}"
        return head + (f"%ASA-6-113015: AAA user authentication Rejected : reason = Invalid password : "
                       f"server = 10.0.0.10 : user = {e['user']} : user IP = {e['src']}")


VENDORS = {"paloalto": PaloAlto, "fortigate": FortiGate, "sophos": Sophos, "checkpoint": CheckPoint, "ciscoasa": CiscoASA}


# ---------------------------------------------------------------- scenarios
def sport():
    return random.randint(40000, 65000)


def internal_ip(net):
    hosts = list(ipaddress.ip_network(net, strict=False).hosts())
    return str(random.choice(hosts[1:50]))


def sc_baseline(a, n):
    for _ in range(n):
        dport = random.choice([443, 443, 443, 80, 53])
        yield {"kind": "traffic", "action": "allow", "dir": "out", "src": internal_ip(a.internal),
               "sport": sport(), "dst": f"198.51.100.{random.randint(1, 254)}", "dport": dport,
               "proto": "udp" if dport == 53 else "tcp", "bytes": random.randint(400, 90000),
               "app": {53: "dns", 80: "web-browsing"}.get(dport, "ssl")}


def sc_port_scan(a, n):
    ports = random.sample(range(1, 65536), min(n, 65535))
    for p in ports:
        yield {"kind": "traffic", "action": "deny", "dir": "in", "src": a.attacker, "sport": sport(),
               "dst": a.victim, "dport": p, "proto": "tcp", "bytes": 0}


def sc_host_sweep(a, n):
    hosts = list(ipaddress.ip_network(a.internal, strict=False).hosts())[:n]
    for h in hosts:
        yield {"kind": "traffic", "action": "deny", "dir": "in", "src": a.attacker, "sport": sport(),
               "dst": str(h), "dport": a.sweep_port, "proto": "tcp", "bytes": 0}


def sc_vpn_bruteforce(a, n):
    for _ in range(n):
        yield {"kind": "vpn_fail", "src": a.attacker, "user": a.user}
    if a.success:
        yield {"kind": "vpn_success", "src": a.attacker, "user": a.user}


def sc_password_spray(a, n):
    users = ["ali.khan", "sara.ahmed", "usman", "admin", "it.support", "hr.user", "finance", "test", "backup", "svc_vpn"]
    for i in range(n):
        yield {"kind": "vpn_fail", "src": a.attacker, "user": users[i % len(users)]}


def sc_deny_flood(a, n):
    for _ in range(n):
        yield {"kind": "traffic", "action": "deny", "dir": "in", "src": a.attacker, "sport": sport(),
               "dst": a.victim, "dport": 443, "proto": "tcp", "bytes": 0}


def sc_ioc_traffic(a, n):
    for _ in range(n):
        yield {"kind": "traffic", "action": "allow", "dir": "out", "src": a.victim, "sport": sport(),
               "dst": a.ioc_ip, "dport": random.choice([443, 80, 8080]), "proto": "tcp",
               "bytes": random.randint(500, 20000), "app": "ssl"}


def sc_demo(a, n):
    yield from sc_baseline(a, 30)
    yield from sc_port_scan(a, 150)
    yield from sc_vpn_bruteforce(a, 25)
    yield from sc_ioc_traffic(a, 5)


SCENARIOS = {
    "baseline": (sc_baseline, 50, "Normal outbound allowed traffic (background noise)"),
    "port_scan": (sc_port_scan, 200, "One source hits many destination ports on one host, denied"),
    "host_sweep": (sc_host_sweep, 50, "One source hits many internal hosts on the same port, denied"),
    "vpn_bruteforce": (sc_vpn_bruteforce, 25, "Many failed VPN logins for one user from one IP (--success adds a final success)"),
    "password_spray": (sc_password_spray, 30, "Failed VPN logins for many users from one IP"),
    "deny_flood": (sc_deny_flood, 500, "High volume of denied connections from one source"),
    "ioc_traffic": (sc_ioc_traffic, 5, "Internal host allowed outbound to an IOC IP (e.g. regulator advisory)"),
    "demo": (sc_demo, 0, "Baseline, then port scan, VPN brute force and IOC traffic in one run"),
}


# ---------------------------------------------------------------- sending
class Sender:
    def __init__(self, a):
        self.a, self.sock, self.fh = a, None, None
        if a.stdout:
            return
        if a.file:
            self.fh = open(a.file, "a", encoding="utf-8")
            return
        if a.proto == "udp":
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        else:
            self.sock = socket.create_connection((a.target, a.port), timeout=10)

    def send(self, line):
        if self.a.stdout:
            print(line)
        elif self.fh:
            self.fh.write(line + "\n")
        elif self.a.proto == "udp":
            self.sock.sendto(line.encode("utf-8"), (self.a.target, self.a.port))
        else:
            self.sock.sendall((line + "\n").encode("utf-8"))

    def close(self):
        if self.sock:
            self.sock.close()
        if self.fh:
            self.fh.close()


def main():
    p = argparse.ArgumentParser(description="Commtel Log Simulator: realistic firewall syslog for lab SIEM testing.")
    p.add_argument("--vendor", choices=list(VENDORS) + ["all"], help="firewall format to generate")
    p.add_argument("--scenario", choices=list(SCENARIOS), help="attack or traffic scenario")
    p.add_argument("--target", help="lab SIEM or collector IP")
    p.add_argument("--port", type=int, default=514, help="syslog port (default 514)")
    p.add_argument("--proto", choices=["udp", "tcp"], default="udp", help="syslog transport (default udp)")
    p.add_argument("--count", type=int, help="number of events (scenario default if omitted)")
    p.add_argument("--rate", type=float, default=20, help="events per second, 0 = as fast as possible (default 20)")
    p.add_argument("--attacker", default="203.0.113.50", help="attacker IP (default from TEST-NET-3)")
    p.add_argument("--victim", default="10.10.10.25", help="internal victim IP")
    p.add_argument("--internal", default="10.10.10.0/24", help="internal network for sweeps and baseline")
    p.add_argument("--sweep-port", type=int, default=445, help="port used by host_sweep (default 445)")
    p.add_argument("--user", default="ali.khan", help="username used by vpn_bruteforce")
    p.add_argument("--success", action="store_true", help="vpn_bruteforce ends with a successful login")
    p.add_argument("--ioc-ip", default="192.0.2.66", help="IOC IP for ioc_traffic (default from TEST-NET-1)")
    p.add_argument("--stdout", action="store_true", help="print events instead of sending")
    p.add_argument("--file", help="append events to a file instead of sending")
    p.add_argument("--list", action="store_true", help="list vendors and scenarios")
    p.add_argument("--version", action="version", version=f"Commtel Log Simulator {VERSION}")
    a = p.parse_args()

    if a.list:
        print("Vendors:")
        for k, v in VENDORS.items():
            print(f"  {k:<12} {v.name}")
        print("Scenarios:")
        for k, v in SCENARIOS.items():
            print(f"  {k:<15} {v[2]}")
        return 0
    if not a.vendor or not a.scenario:
        p.error("--vendor and --scenario are required (use --list to see options)")
    if not (a.stdout or a.file or a.target):
        p.error("give --target <lab SIEM IP>, or use --stdout / --file")
    for ip in (a.attacker, a.victim, a.ioc_ip):
        ipaddress.ip_address(ip)

    fn, default_n, _ = SCENARIOS[a.scenario]
    n = a.count if a.count is not None else default_n
    vendors = list(VENDORS) if a.vendor == "all" else [a.vendor]
    sender = Sender(a)
    delay = 1.0 / a.rate if a.rate > 0 else 0
    sent = 0
    if not a.stdout:
        dest = a.file or f"{a.target}:{a.port}/{a.proto}"
        print(f"Commtel Log Simulator {VERSION} | {','.join(vendors)} | {a.scenario} -> {dest}", file=sys.stderr)
    try:
        for vk in vendors:
            v = VENDORS[vk]()
            for e in fn(a, n):
                sender.send(v.emit(e, now()))
                sent += 1
                if delay:
                    time.sleep(delay)
    except KeyboardInterrupt:
        print("\nStopped by user.", file=sys.stderr)
    finally:
        sender.close()
    if not a.stdout:
        print(f"Sent {sent} events.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
