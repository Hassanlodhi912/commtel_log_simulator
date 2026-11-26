# Commtel Firewall Log Simulator

Commtel Firewall Log Simulator is a free Python tool that generates sample firewall syslog logs for Palo Alto, FortiGate, Sophos, Check Point and Cisco ASA. Use it to test SIEM use cases and detection rules in QRadar, Wazuh, FortiSIEM, LogRhythm or Splunk, and for SOC demos.

Built by **Hassan Kaleem**, Detection Engineer at Commtel.

- **Vendors:** Palo Alto (PAN-OS), Fortinet FortiGate, Sophos Firewall (SFOS), Check Point, Cisco ASA
- **Scenarios:** port scan, host sweep, VPN brute force, password spray, deny flood, IOC traffic, normal baseline
- **Output:** screen, file, or live syslog (UDP/TCP) to a lab SIEM
- **Requirements:** Python 3.8 or later. No extra packages.

> **Lab use only.** Send simulated logs only to lab or test SIEMs. Never send them to a client or production SIEM, or the SOC will treat them as real incidents.

## Quick start

```bash
# See vendors and scenarios
python commtel_log_simulator.py --list

# Preview 5 Palo Alto port scan logs on screen
python commtel_log_simulator.py --vendor paloalto --scenario port_scan --count 5 --stdout

# Save 200 FortiGate port scan logs to a file
python commtel_log_simulator.py --vendor fortigate --scenario port_scan --count 200 --file fortigate_portscan.log

# Live demo: stream a FortiGate port scan to a lab SIEM at 20 events per second
python commtel_log_simulator.py --vendor fortigate --scenario port_scan --target 192.168.109.130 --rate 20
```

## Scenarios

| Scenario | What it generates | Default events |
|---|---|---|
| `baseline` | Normal outbound allowed traffic (background noise) | 50 |
| `port_scan` | One source, many destination ports, one host, denied | 200 |
| `host_sweep` | One source, many internal hosts, same port, denied | 50 |
| `vpn_bruteforce` | Many failed VPN logins for one user from one IP | 25 |
| `password_spray` | Failed VPN logins for many users from one IP | 30 |
| `deny_flood` | High volume of denied connections from one source | 500 |
| `ioc_traffic` | Internal host allowed outbound to an IOC IP | 5 |
| `demo` | Baseline, port scan, VPN brute force and IOC traffic in one run | 210 |

## Options

| Option | Purpose | Default |
|---|---|---|
| `--vendor` | `paloalto`, `fortigate`, `sophos`, `checkpoint`, `ciscoasa`, or `all` | required |
| `--scenario` | Scenario name from the table above | required |
| `--stdout` / `--file` / `--target` | Print, save to a file, or send to a syslog receiver | one is required |
| `--port`, `--proto` | Syslog port and transport | `514`, `udp` |
| `--count` | Number of events | scenario default |
| `--rate` | Events per second, `0` for as fast as possible | `20` |
| `--attacker` | Attacker IP | `203.0.113.50` |
| `--victim` | Internal victim IP | `10.10.10.25` |
| `--internal` | Internal network for sweeps and baseline | `10.10.10.0/24` |
| `--sweep-port` | Port used by `host_sweep` | `445` |
| `--user` | Username for `vpn_bruteforce` | `ali.khan` |
| `--success` | End `vpn_bruteforce` with a successful login | off |
| `--ioc-ip` | IOC IP for `ioc_traffic` | `192.0.2.66` |

Default IPs come from documentation ranges (RFC 5737), so they never point at real systems.

## Examples

```bash
# VPN brute force followed by a successful login (compromised account)
python commtel_log_simulator.py --vendor sophos --scenario vpn_bruteforce --success --target 10.0.0.5

# Traffic to an advisory IOC IP
python commtel_log_simulator.py --vendor checkpoint --scenario ioc_traffic --ioc-ip 192.0.2.10 --target 10.0.0.5

# Same scenario for every vendor
python commtel_log_simulator.py --vendor all --scenario port_scan --count 50 --file all_vendors.log
```

## Log formats

| Vendor | Format | Logs generated |
|---|---|---|
| Palo Alto | PAN-OS syslog CSV | TRAFFIC, SYSTEM (GlobalProtect login) |
| FortiGate | FortiOS key=value | traffic forward, event vpn |
| Sophos | SFOS key=value | Firewall, SSL VPN authentication |
| Check Point | Log Exporter syslog (RFC 5424) | Firewall, Mobile Access login |
| Cisco ASA | `%ASA` syslog | 106023, 302013, 113015, 113004 |

Formats follow vendor documentation, but fields and order change between firmware versions. Before building a production rule, compare with one real log from the client firewall and map the field names.

## Adding a vendor or scenario

- **Vendor:** add a class with `name`, `host` and an `emit(event, timestamp)` method, then register it in `VENDORS`.
- **Scenario:** add a generator that yields event dictionaries, then register it in `SCENARIOS`.

## Author

**Hassan Kaleem**, Detection Engineer at Commtel. Free to use under the MIT License. Issues and pull requests are welcome.
