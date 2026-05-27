#!/usr/bin/env python3
"""
HomeLab Network Scanner
Discovers devices, scans ports, fingerprints services, and generates security reports.
"""

import socket
import struct
import fcntl
import os
import sys
import json
import csv
import time
import ipaddress
import argparse
import threading
import subprocess
import re
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from typing import Optional

# ── ANSI palette ───────────────────────────────────────────────────────────────
R="\033[0m"; BOLD="\033[1m"; DIM="\033[2m"
RED="\033[31m"; YEL="\033[33m"; GRN="\033[32m"
CYN="\033[36m"; MGN="\033[35m"; WHT="\033[97m"
BLU="\033[34m"; GRY="\033[90m"

# ── Well-known services & risk ratings ────────────────────────────────────────
SERVICE_DB = {
    21:   ("FTP",        "HIGH",   "Plaintext file transfer — often anonymous login"),
    22:   ("SSH",        "LOW",    "Encrypted remote shell — ensure key-auth only"),
    23:   ("Telnet",     "CRITICAL","Plaintext remote shell — disable immediately"),
    25:   ("SMTP",       "MED",    "Mail relay — check for open relay"),
    53:   ("DNS",        "MED",    "DNS server — check for zone transfer"),
    67:   ("DHCP",       "LOW",    "DHCP server"),
    80:   ("HTTP",       "MED",    "Plaintext web — redirect to HTTPS"),
    110:  ("POP3",       "HIGH",   "Plaintext mail retrieval"),
    111:  ("RPC",        "HIGH",   "RPC portmapper — common attack surface"),
    135:  ("MSRPC",      "HIGH",   "Windows RPC — lateral movement risk"),
    137:  ("NetBIOS-NS", "HIGH",   "NetBIOS name service — info disclosure"),
    139:  ("NetBIOS",    "HIGH",   "NetBIOS session — SMB precursor"),
    143:  ("IMAP",       "MED",    "Plaintext mail access"),
    443:  ("HTTPS",      "LOW",    "Encrypted web — verify certificate"),
    445:  ("SMB",        "CRITICAL","File sharing — EternalBlue/ransomware risk"),
    512:  ("rexec",      "CRITICAL","Remote exec — plaintext, disable"),
    513:  ("rlogin",     "CRITICAL","Remote login — plaintext, disable"),
    514:  ("Syslog",     "MED",    "Log aggregation"),
    548:  ("AFP",        "HIGH",   "Apple file sharing — often over-exposed"),
    554:  ("RTSP",       "MED",    "IP camera stream"),
    587:  ("SMTP-sub",   "LOW",    "Mail submission with auth"),
    631:  ("IPP",        "MED",    "Printer sharing"),
    993:  ("IMAPS",      "LOW",    "Encrypted IMAP"),
    995:  ("POP3S",      "LOW",    "Encrypted POP3"),
    1080: ("SOCKS",      "HIGH",   "Proxy — often misconfigured"),
    1194: ("OpenVPN",    "LOW",    "VPN server"),
    1433: ("MSSQL",      "CRITICAL","SQL Server — never expose to internet"),
    1521: ("Oracle",     "CRITICAL","Oracle DB — never expose to internet"),
    1883: ("MQTT",       "HIGH",   "IoT messaging — often unauthenticated"),
    2049: ("NFS",        "CRITICAL","Network file system — check exports"),
    2375: ("Docker",     "CRITICAL","Docker API — full host compromise risk"),
    2376: ("Docker-TLS", "HIGH",   "Docker TLS API — verify client certs"),
    3000: ("Dev-HTTP",   "MED",    "Dev server — should not be internet-facing"),
    3306: ("MySQL",      "CRITICAL","MySQL — never expose to internet"),
    3389: ("RDP",        "CRITICAL","Windows remote desktop — brute-force target"),
    4443: ("Alt-HTTPS",  "LOW",    "Alternate HTTPS port"),
    4840: ("OPC-UA",     "HIGH",   "Industrial control — check auth"),
    5000: ("Dev-HTTP",   "MED",    "Dev/Flask server"),
    5432: ("PostgreSQL", "CRITICAL","PostgreSQL — never expose to internet"),
    5555: ("ADB",        "CRITICAL","Android Debug Bridge — full device control"),
    5900: ("VNC",        "HIGH",   "Remote desktop — often weak auth"),
    5985: ("WinRM-HTTP", "HIGH",   "Windows remote management plaintext"),
    5986: ("WinRM-HTTPS","MED",    "Windows remote management encrypted"),
    6379: ("Redis",      "CRITICAL","Redis — commonly unauthenticated"),
    7547: ("TR-069",     "CRITICAL","ISP router management — often exploited"),
    8080: ("HTTP-alt",   "MED",    "Alternate HTTP"),
    8443: ("HTTPS-alt",  "LOW",    "Alternate HTTPS"),
    8883: ("MQTT-TLS",   "MED",    "MQTT over TLS"),
    8888: ("Jupyter",    "HIGH",   "Jupyter notebook — RCE if exposed"),
    9000: ("PHP-FPM",    "HIGH",   "PHP FastCGI — direct access risk"),
    9090: ("Prometheus", "MED",    "Metrics server — info disclosure"),
    9100: ("Printer",    "MED",    "RAW printing port"),
    9200: ("Elasticsearch","CRITICAL","Elasticsearch — commonly unauthenticated"),
    9300: ("ES-cluster", "CRITICAL","Elasticsearch cluster comms"),
    27017:("MongoDB",    "CRITICAL","MongoDB — commonly unauthenticated"),
    32400:("Plex",       "LOW",    "Plex media server"),
    49152:("WSD",        "MED",    "Windows service discovery"),
    51820:("WireGuard",  "LOW",    "WireGuard VPN"),
}

RISK_ORDER = {"CRITICAL": 4, "HIGH": 3, "MED": 2, "LOW": 1, "INFO": 0}
RISK_COLOR = {"CRITICAL": RED, "HIGH": YEL, "MED": CYN, "LOW": GRN, "INFO": GRY}

COMMON_PORTS = [
    21,22,23,25,53,67,80,110,111,135,137,139,143,443,445,512,513,514,
    548,554,587,631,993,995,1080,1194,1433,1521,1883,2049,2375,2376,
    3000,3306,3389,4443,4840,5000,5432,5555,5900,5985,5986,6379,7547,
    8080,8443,8888,9000,9090,9100,9200,9300,27017,32400,49152,51820,
]

# ── Data model ─────────────────────────────────────────────────────────────────
@dataclass
class Port:
    number: int
    state: str            # open / closed / filtered
    service: str = "unknown"
    risk: str = "INFO"
    note: str = ""
    banner: str = ""

@dataclass
class Host:
    ip: str
    hostname: str = ""
    mac: str = ""
    vendor: str = ""
    os_hint: str = ""
    latency_ms: float = 0.0
    ports: list = field(default_factory=list)
    scan_time: str = ""

    @property
    def open_ports(self):
        return [p for p in self.ports if p.state == "open"]

    @property
    def highest_risk(self):
        if not self.open_ports:
            return "INFO"
        return max((p.risk for p in self.open_ports), key=lambda r: RISK_ORDER.get(r, 0))

# ── Network utilities ──────────────────────────────────────────────────────────
def get_local_networks():
    """Return list of (iface, ip, cidr) for all non-loopback interfaces."""
    networks = []
    try:
        output = subprocess.check_output(["ip", "addr"], text=True, stderr=subprocess.DEVNULL)
        iface = None
        for line in output.splitlines():
            m = re.match(r'\d+: (\S+):', line)
            if m:
                iface = m.group(1)
            m = re.match(r'\s+inet (\d+\.\d+\.\d+\.\d+)/(\d+)', line)
            if m and iface and iface != "lo":
                ip, prefix = m.group(1), int(m.group(2))
                net = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
                networks.append((iface, ip, str(net)))
    except Exception:
        pass
    # fallback: hostname resolution
    if not networks:
        try:
            local_ip = socket.gethostbyname(socket.gethostname())
            networks.append(("eth0", local_ip, f"{local_ip}/24"))
        except Exception:
            networks.append(("eth0", "127.0.0.1", "127.0.0.1/24"))
    return networks


def arp_ping(ip: str, timeout: float = 1.0) -> tuple[bool, float]:
    """Check host liveness via ICMP ping subprocess."""
    try:
        start = time.monotonic()
        r = subprocess.run(
            ["ping", "-c", "1", "-W", str(int(timeout)), ip],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=timeout + 0.5
        )
        latency = (time.monotonic() - start) * 1000
        return r.returncode == 0, round(latency, 1)
    except Exception:
        return False, 0.0


def tcp_ping(ip: str, port: int = 80, timeout: float = 0.5) -> tuple[bool, float]:
    """TCP connect check — fallback host discovery."""
    try:
        start = time.monotonic()
        with socket.create_connection((ip, port), timeout=timeout):
            latency = (time.monotonic() - start) * 1000
            return True, round(latency, 1)
    except Exception:
        return False, 0.0


def resolve_hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def get_arp_mac(ip: str) -> str:
    """Read ARP cache for MAC address."""
    try:
        with open("/proc/net/arp") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 4 and parts[0] == ip:
                    mac = parts[3]
                    return mac if mac != "00:00:00:00:00:00" else ""
    except Exception:
        pass
    return ""


def grab_banner(ip: str, port: int, timeout: float = 2.0) -> str:
    """Attempt to grab service banner."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            # Send HTTP request for web ports
            if port in (80, 8080, 3000, 5000, 8888, 9090):
                s.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            try:
                data = s.recv(256)
                banner = data.decode("utf-8", errors="replace").strip()
                # Extract first useful line
                for line in banner.splitlines():
                    line = line.strip()
                    if line and not line.startswith("\x00"):
                        return line[:120]
            except Exception:
                pass
    except Exception:
        pass
    return ""


# ── Port scanner ───────────────────────────────────────────────────────────────
def scan_port(ip: str, port: int, timeout: float = 0.5, grab_banners: bool = True) -> Port:
    svc, risk, note = SERVICE_DB.get(port, ("unknown", "INFO", ""))
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            banner = ""
            if grab_banners and port not in (445, 135, 139):  # skip Windows ports for speed
                banner = grab_banner(ip, port, timeout=1.5)
            return Port(port, "open", svc, risk, note, banner)
    except socket.timeout:
        return Port(port, "filtered", svc, risk, note)
    except ConnectionRefusedError:
        return Port(port, "closed", svc, risk, note)
    except Exception:
        return Port(port, "filtered", svc, risk, note)


def scan_host(ip: str, ports: list[int], timeout: float, threads: int,
              grab_banners: bool) -> Host:
    alive, latency = arp_ping(ip, timeout=1.0)
    if not alive:
        # Try TCP fallback on common ports
        for p in (80, 22, 443, 8080):
            if p in ports:
                alive, latency = tcp_ping(ip, p, timeout=0.5)
                if alive:
                    break

    host = Host(
        ip=ip,
        scan_time=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        latency_ms=latency,
    )

    if not alive:
        return None  # skip dead hosts

    host.hostname = resolve_hostname(ip)
    host.mac = get_arp_mac(ip)

    with ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(scan_port, ip, p, timeout, grab_banners): p for p in ports}
        for f in as_completed(futures):
            result = f.result()
            if result.state == "open":
                host.ports.append(result)

    host.ports.sort(key=lambda p: p.number)
    return host


# ── Discovery ─────────────────────────────────────────────────────────────────
def discover_network(cidr: str, ping_threads: int = 64, timeout: float = 1.0) -> list[str]:
    """Ping-sweep a CIDR block and return live IPs."""
    try:
        network = ipaddress.IPv4Network(cidr, strict=False)
    except ValueError as e:
        print(f"{RED}Invalid network: {e}{R}")
        sys.exit(1)

    hosts = list(network.hosts())
    if len(hosts) > 1024:
        print(f"{YEL}⚠  Large subnet ({len(hosts)} hosts). This may take a while.{R}")

    live = []
    lock = threading.Lock()

    def probe(ip_obj):
        ip = str(ip_obj)
        alive, _ = arp_ping(ip, timeout=timeout)
        if alive:
            with lock:
                live.append(ip)

    with ThreadPoolExecutor(max_workers=ping_threads) as ex:
        list(ex.map(probe, hosts))

    return sorted(live, key=lambda ip: ipaddress.IPv4Address(ip))


# ── Output ────────────────────────────────────────────────────────────────────
def risk_badge(risk: str) -> str:
    c = RISK_COLOR.get(risk, GRY)
    return f"{c}{BOLD}[{risk:^8}]{R}"

def print_host(host: Host, verbose: bool = False) -> None:
    rc = RISK_COLOR.get(host.highest_risk, GRY)
    name = f"  {GRY}({host.hostname}){R}" if host.hostname else ""
    mac  = f"  {GRY}{host.mac}{R}" if host.mac else ""
    lat  = f"  {GRY}{host.latency_ms}ms{R}"
    print(f"\n{rc}{BOLD}◈ {host.ip}{R}{name}{mac}{lat}")
    print(f"  {GRY}{'─'*60}{R}")

    if not host.open_ports:
        print(f"  {GRY}No open ports detected{R}")
        return

    for p in host.open_ports:
        rc2 = RISK_COLOR.get(p.risk, GRY)
        svc = f"{CYN}{p.service:<14}{R}"
        badge = risk_badge(p.risk)
        banner_str = f"\n    {GRY}↳ {p.banner[:90]}{R}" if p.banner and verbose else ""
        note_str   = f"\n    {GRY}  {p.note}{R}" if p.note and verbose else ""
        print(f"  {WHT}{p.number:<6}{R} {svc} {badge}{banner_str}{note_str}")


def print_summary(hosts: list[Host], elapsed: float) -> None:
    total_open = sum(len(h.open_ports) for h in hosts)
    risk_counts = {r: 0 for r in RISK_ORDER}
    for h in hosts:
        for p in h.open_ports:
            risk_counts[p.risk] = risk_counts.get(p.risk, 0) + 1

    print(f"\n{BOLD}{'═'*64}{R}")
    print(f"{BOLD}  Scan Summary{R}")
    print(f"{'─'*64}")
    print(f"  Hosts discovered : {WHT}{len(hosts)}{R}")
    print(f"  Open ports found : {WHT}{total_open}{R}")
    print(f"  Scan duration    : {WHT}{elapsed:.1f}s{R}")
    print()
    for risk in ("CRITICAL", "HIGH", "MED", "LOW", "INFO"):
        c = risk_counts.get(risk, 0)
        if c:
            print(f"  {RISK_COLOR[risk]}{BOLD}{risk:<10}{R} {WHT}{c}{R} ports")
    print(f"{BOLD}{'═'*64}{R}\n")


# ── Export ─────────────────────────────────────────────────────────────────────
def export_json(hosts: list[Host], path: str) -> None:
    data = []
    for h in hosts:
        d = asdict(h)
        d["highest_risk"] = h.highest_risk
        data.append(d)
    with open(path, "w") as f:
        json.dump({"scan_time": datetime.now().isoformat(), "hosts": data}, f, indent=2)
    print(f"{GRN}✔ JSON report saved: {path}{R}")


def export_csv(hosts: list[Host], path: str) -> None:
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["IP","Hostname","MAC","Latency(ms)","Port","Service","Risk","Note","Banner"])
        for h in hosts:
            if not h.open_ports:
                w.writerow([h.ip,h.hostname,h.mac,h.latency_ms,"","","","",""])
            for p in h.open_ports:
                w.writerow([h.ip,h.hostname,h.mac,h.latency_ms,
                            p.number,p.service,p.risk,p.note,p.banner])
    print(f"{GRN}✔ CSV report saved: {path}{R}")


def export_html(hosts: list[Host], path: str) -> None:
    risk_badge_html = lambda r: {
        "CRITICAL": '<span style="background:#fee2e2;color:#991b1b;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600">CRITICAL</span>',
        "HIGH":     '<span style="background:#fef3c7;color:#92400e;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600">HIGH</span>',
        "MED":      '<span style="background:#dbeafe;color:#1e40af;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600">MED</span>',
        "LOW":      '<span style="background:#d1fae5;color:#065f46;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600">LOW</span>',
        "INFO":     '<span style="background:#f3f4f6;color:#374151;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600">INFO</span>',
    }.get(r, r)

    rows = ""
    for h in hosts:
        for p in h.open_ports:
            rows += f"""<tr>
              <td>{h.ip}</td><td>{h.hostname or '—'}</td><td>{h.mac or '—'}</td>
              <td>{p.number}</td><td>{p.service}</td>
              <td>{risk_badge_html(p.risk)}</td>
              <td style="font-size:12px;color:#6b7280">{p.note}</td>
              <td style="font-family:monospace;font-size:11px;max-width:200px;overflow:hidden;text-overflow:ellipsis">{p.banner or '—'}</td>
            </tr>"""

    html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>HomeLab Scan Report</title>
<style>
body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:2rem}}
h1{{font-size:1.5rem;color:#38bdf8;margin-bottom:.25rem}}
.meta{{color:#64748b;font-size:.8rem;margin-bottom:2rem}}
table{{width:100%;border-collapse:collapse;font-size:.85rem;background:#1e293b;border-radius:8px;overflow:hidden}}
th{{background:#0f172a;color:#94a3b8;font-weight:500;padding:10px 14px;text-align:left;font-size:.75rem;text-transform:uppercase;letter-spacing:.05em}}
td{{padding:9px 14px;border-bottom:1px solid #334155;vertical-align:top}}
tr:last-child td{{border-bottom:none}}
tr:hover td{{background:#263044}}
</style></head><body>
<h1>🔍 HomeLab Network Scan Report</h1>
<div class="meta">Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} · {len(hosts)} hosts · {sum(len(h.open_ports) for h in hosts)} open ports</div>
<table><thead><tr><th>IP</th><th>Hostname</th><th>MAC</th><th>Port</th><th>Service</th><th>Risk</th><th>Note</th><th>Banner</th></tr></thead>
<tbody>{rows}</tbody></table>
</body></html>"""

    with open(path, "w") as f:
        f.write(html)
    print(f"{GRN}✔ HTML report saved: {path}{R}")


# ── CLI ────────────────────────────────────────────────────────────────────────
def parse_ports(spec: str) -> list[int]:
    """Parse port spec: '22,80,443' or '1-1024' or 'common'."""
    if spec == "common":
        return COMMON_PORTS
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.update(range(int(lo), int(hi) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)


def main():
    ap = argparse.ArgumentParser(
        prog="netscanner",
        description="HomeLab Network Scanner — device discovery, port scanning & security assessment",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s                          # Auto-detect network, scan common ports
  %(prog)s 192.168.1.0/24           # Scan specific subnet
  %(prog)s 192.168.1.1              # Scan single host
  %(prog)s 192.168.1.0/24 -p 22,80,443,3306
  %(prog)s 192.168.1.0/24 -p 1-1024 --threads 200 -v
  %(prog)s 192.168.1.0/24 --json report.json --html report.html
        """
    )
    ap.add_argument("target", nargs="?", help="IP, CIDR block, or omit to auto-detect")
    ap.add_argument("-p", "--ports", default="common",
                    help="Ports: 'common' (default), '22,80,443', or '1-1024'")
    ap.add_argument("-t", "--timeout", type=float, default=0.5,
                    help="Port timeout in seconds (default: 0.5)")
    ap.add_argument("--threads", type=int, default=100,
                    help="Port scan threads per host (default: 100)")
    ap.add_argument("--ping-threads", type=int, default=64,
                    help="Host discovery threads (default: 64)")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="Show banners and service notes")
    ap.add_argument("--no-banners", action="store_false", dest="banners",
                    help="Skip banner grabbing (faster)")
    ap.add_argument("--json", metavar="FILE", help="Export JSON report")
    ap.add_argument("--csv",  metavar="FILE", help="Export CSV report")
    ap.add_argument("--html", metavar="FILE", help="Export HTML report")
    ap.add_argument("--open-only", action="store_true",
                    help="Only display hosts with open ports")
    args = ap.parse_args()

    # ── Banner ─────────────────────────────────────────────────────────────────
    print(f"""
{CYN}{BOLD}
  ██╗  ██╗ ██████╗ ███╗   ███╗███████╗██╗      █████╗ ██████╗ 
  ██║  ██║██╔═══██╗████╗ ████║██╔════╝██║     ██╔══██╗██╔══██╗
  ███████║██║   ██║██╔████╔██║█████╗  ██║     ███████║██████╔╝
  ██╔══██║██║   ██║██║╚██╔╝██║██╔══╝  ██║     ██╔══██║██╔══██╗
  ██║  ██║╚██████╔╝██║ ╚═╝ ██║███████╗███████╗██║  ██║██████╔╝
  ╚═╝  ╚═╝ ╚═════╝ ╚═╝     ╚═╝╚══════╝╚══════╝╚═╝  ╚═╝╚═════╝ 
{R}{GRY}  Network Scanner · Device Discovery · Security Assessment{R}
""")

    ports = parse_ports(args.ports)

    # ── Determine target ───────────────────────────────────────────────────────
    if args.target:
        target = args.target
        if "/" not in target:
            target = target + "/32"
    else:
        networks = get_local_networks()
        if not networks:
            print(f"{RED}Could not detect local network.{R}")
            sys.exit(1)
        print(f"{GRN}Detected networks:{R}")
        for i, (iface, ip, cidr) in enumerate(networks):
            print(f"  {i+1}. {WHT}{cidr}{R}  via {GRY}{iface} ({ip}){R}")
        if len(networks) == 1:
            target = networks[0][2]
        else:
            try:
                choice = int(input(f"\n  Select network [1-{len(networks)}]: ").strip()) - 1
                target = networks[choice][2]
            except (ValueError, IndexError):
                target = networks[0][2]
        print()

    # ── Discovery ──────────────────────────────────────────────────────────────
    network = ipaddress.IPv4Network(target, strict=False)
    is_single = network.num_addresses == 1

    print(f"  {GRY}Target  :{R} {WHT}{target}{R}")
    print(f"  {GRY}Ports   :{R} {WHT}{len(ports)} ports{R}  ({GRY}{args.ports}{R})")
    print(f"  {GRY}Timeout :{R} {WHT}{args.timeout}s{R}  Threads: {WHT}{args.threads}{R}")
    print()

    start = time.monotonic()

    if is_single:
        candidate_ips = [str(network.network_address)]
    else:
        print(f"{CYN}[1/2] Discovering live hosts…{R}")
        candidate_ips = discover_network(target, args.ping_threads, timeout=1.0)
        print(f"      {GRN}{len(candidate_ips)} hosts alive{R}\n")

    # ── Port scan ──────────────────────────────────────────────────────────────
    print(f"{CYN}[2/2] Scanning ports on {len(candidate_ips)} host(s)…{R}\n")

    hosts = []
    for i, ip in enumerate(candidate_ips, 1):
        sys.stdout.write(f"\r  Scanning {ip} ({i}/{len(candidate_ips)})…    ")
        sys.stdout.flush()
        host = scan_host(ip, ports, args.timeout, args.threads, args.banners)
        if host:
            if not args.open_only or host.open_ports:
                hosts.append(host)
    sys.stdout.write("\r" + " "*60 + "\r")

    # ── Results ────────────────────────────────────────────────────────────────
    elapsed = time.monotonic() - start

    hosts.sort(key=lambda h: (RISK_ORDER.get(h.highest_risk, 0)), reverse=True)
    for h in hosts:
        print_host(h, verbose=args.verbose)

    print_summary(hosts, elapsed)

    # ── Exports ────────────────────────────────────────────────────────────────
    if args.json:  export_json(hosts, args.json)
    if args.csv:   export_csv(hosts, args.csv)
    if args.html:  export_html(hosts, args.html)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{YEL}Scan interrupted.{R}")
        sys.exit(0)
