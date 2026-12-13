#!/usr/bin/env python3
"""Python Route - enhanced traceroute with per-hop enrichment.

Security notes
--------------
* Raw sockets need root or CAP_NET_RAW. When started with sudo, the script
  opens its raw socket first and then drops root (back to the user who ran
  sudo) before it touches anything that comes from the network: DNS answers,
  HTTP responses, JSON parsing.
* Everything that comes from the network (reverse-DNS names, geolocation
  fields) is treated as untrusted: control characters are stripped before
  printing, so a hostile PTR record cannot inject terminal escape sequences.
* Lookups leak what you are tracing to third parties. Use --no-dns and
  --geo none (or --offline) to keep a trace quiet, or --geo maxmind with a
  local GeoLite2 database to look up locations without sending hop IPs out.
"""
import argparse
import ipaddress
import json
import os
import random
import socket
import sys
import unicodedata
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from datetime import datetime, timezone
from statistics import mean, stdev

IPINFO_URL = "https://ipinfo.io/{ip}/json"
HTTP_TIMEOUT = 5          # seconds per geolocation request
DNS_TIMEOUT = 3           # seconds per reverse-DNS lookup
MAX_FIELD_LEN = 120       # longest text we print from any network source

LIMITS = {"max_hops": (1, 64), "probes": (1, 10), "timeout": (0.1, 10.0), "port": (1, 65535)}


# --------------------------------------------------------------------------
# Output helpers
# --------------------------------------------------------------------------

class _NoColor:
    def __getattr__(self, _name):
        return ""


Fore = Style = _NoColor()


def enable_color():
    global Fore, Style
    try:
        from colorama import Fore as F, Style as S, init
        init(autoreset=True)
        Fore, Style = F, S
    except ImportError:
        pass


def clean(text, limit=MAX_FIELD_LEN):
    """Make untrusted text safe to print: drop control/format characters
    (including ESC, which starts terminal escape sequences) and cap length."""
    if text is None:
        return ""
    text = str(text)
    out = "".join(ch for ch in text if not unicodedata.category(ch).startswith("C"))
    return out[:limit] + ("…" if len(out) > limit else "")


def status(msg, color="CYAN", stream=sys.stderr):
    print(f"{getattr(Fore, color)}{msg}{Style.RESET_ALL}", file=stream)


# --------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------

def bounded(name, cast):
    lo, hi = LIMITS[name]

    def parse(value):
        try:
            v = cast(value)
        except ValueError:
            raise argparse.ArgumentTypeError(f"not a number: {value!r}")
        if not lo <= v <= hi:
            raise argparse.ArgumentTypeError(f"must be between {lo} and {hi}")
        return v
    return parse


def is_public(ip):
    """True only for globally routable addresses. Handles 172.16/12 correctly,
    loopback, link-local, CGNAT (100.64/10), multicast, IPv6 and so on."""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def resolve_target(target, family):
    """Resolve the target to one IP of the requested family (0 = either)."""
    try:
        infos = socket.getaddrinfo(target, None, family, socket.SOCK_RAW)
    except socket.gaierror as e:
        raise SystemExit(f"Unable to resolve {clean(target)}: {e.strerror}")
    if not infos:
        raise SystemExit(f"Unable to resolve {clean(target)}")
    # Prefer IPv4 when both exist and no family was forced (wider ICMP support).
    infos.sort(key=lambda i: i[0] != socket.AF_INET)
    return infos[0][4][0]


# --------------------------------------------------------------------------
# Privileges
# --------------------------------------------------------------------------

def open_raw_socket(ipv6):
    """Open the one raw socket the trace needs. Must run while privileged.

    Uses Scapy's L3RawSocket, not its default L3PacketSocket: the default one
    resolves the next hop's MAC address itself before every send, which opens
    new privileged sockets and so fails once root has been dropped (Scapy then
    falls back to broadcast and every probe times out). L3RawSocket opens both
    of its sockets up front and lets the kernel do routing and ARP."""
    from scapy.supersocket import L3RawSocket, L3RawSocket6
    try:
        return L3RawSocket6() if ipv6 else L3RawSocket()
    except PermissionError:
        raise SystemExit(
            "Raw sockets need privileges. Either run with sudo (root is dropped\n"
            "right after the socket opens), or grant only the raw-socket\n"
            "capability to a dedicated Python, e.g. in a venv:\n"
            "  sudo setcap cap_net_raw+ep \"$(readlink -f .venv/bin/python3)\"")


def drop_privileges():
    """If running as root via sudo, switch back to the invoking user.
    The raw socket opened earlier stays usable after this."""
    if os.name != "posix" or os.geteuid() != 0:
        return None
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if not uid or not gid or int(uid) == 0:
        status("! Running as real root (not via sudo): cannot drop privileges. "
               "Prefer sudo or setcap.", "YELLOW")
        return None
    os.setgroups([])
    os.setgid(int(gid))
    os.setuid(int(uid))
    if os.getuid() == 0 or os.geteuid() == 0:          # paranoia: must be irreversible
        raise SystemExit("Failed to drop root privileges; refusing to continue.")
    os.environ["HOME"] = os.path.expanduser(f"~{os.environ.get('SUDO_USER', '')}")
    return int(uid)


# --------------------------------------------------------------------------
# Enrichment (all of it untrusted)
# --------------------------------------------------------------------------

_dns_pool = ThreadPoolExecutor(max_workers=2)


def reverse_dns(ip):
    """Reverse DNS with a hard timeout (gethostbyaddr has none of its own)."""
    fut = _dns_pool.submit(socket.gethostbyaddr, ip)
    try:
        return clean(fut.result(timeout=DNS_TIMEOUT)[0])
    except (FutureTimeout, OSError):
        return ""


class GeoLookup:
    """Geolocation / ASN lookups. Providers:
    ipinfo  - HTTPS to ipinfo.io (sends every public hop IP to a third party)
    maxmind - local GeoLite2 .mmdb files, nothing leaves the machine
    none    - no lookups
    """

    def __init__(self, provider, maxmind_dir=None):
        self.provider = provider
        self.cache = {}
        self.session = None
        self.city_db = self.asn_db = None
        if provider == "ipinfo":
            import requests
            self.requests = requests
            self.session = requests.Session()
            token = os.environ.get("IPINFO_TOKEN")      # never hard-code tokens
            if token:
                self.session.headers["Authorization"] = f"Bearer {token}"
        elif provider == "maxmind":
            try:
                import geoip2.database
            except ImportError:
                raise SystemExit("--geo maxmind needs the 'geoip2' package (pip install geoip2).")
            base = maxmind_dir or "/usr/share/GeoIP"
            city = os.path.join(base, "GeoLite2-City.mmdb")
            asn = os.path.join(base, "GeoLite2-ASN.mmdb")
            if not os.path.exists(city):
                raise SystemExit(f"GeoLite2 database not found: {city}")
            self.city_db = geoip2.database.Reader(city)
            self.asn_db = geoip2.database.Reader(asn) if os.path.exists(asn) else None

    def lookup(self, ip):
        empty = {"hostname": "", "city": "", "region": "", "country": "",
                 "org": "", "timezone": "", "abuse": ""}
        if self.provider == "none" or not is_public(ip):
            return empty
        if ip in self.cache:
            return self.cache[ip]
        info = dict(empty)
        try:
            if self.provider == "ipinfo":
                info.update(self._ipinfo(ip))
            else:
                info.update(self._maxmind(ip))
        except Exception as e:                      # enrichment must never kill the trace
            status(f"! Lookup failed for {ip}: {clean(e)}", "YELLOW")
        info = {k: clean(v) for k, v in info.items()}
        self.cache[ip] = info
        return info

    def _ipinfo(self, ip):
        r = self.session.get(IPINFO_URL.format(ip=ip), timeout=HTTP_TIMEOUT)
        r.raise_for_status()
        data = r.json()
        if not isinstance(data, dict):
            raise ValueError("unexpected response format")
        abuse = data.get("abuse")
        return {
            "hostname": data.get("hostname", ""),
            "city": data.get("city", ""),
            "region": data.get("region", ""),
            "country": data.get("country", ""),
            "org": data.get("org", ""),
            "timezone": data.get("timezone", ""),
            "abuse": abuse.get("email", "") if isinstance(abuse, dict) else "",
        }

    def _maxmind(self, ip):
        out = {}
        try:
            c = self.city_db.city(ip)
            out.update(city=c.city.name or "", country=c.country.iso_code or "",
                       region=c.subdivisions.most_specific.name or "",
                       timezone=c.location.time_zone or "")
        except Exception:
            pass
        if self.asn_db:
            try:
                a = self.asn_db.asn(ip)
                out["org"] = f"AS{a.autonomous_system_number} {a.autonomous_system_organization or ''}".strip()
            except Exception:
                pass
        return out


# --------------------------------------------------------------------------
# Tracing
# --------------------------------------------------------------------------

def classify(reply, ipv6):
    """Return 'hop', 'dest', 'unreachable' or 'other' for a probe reply.

    ICMP is checked first: a router's ICMP error quotes our probe, and Scapy
    decodes that quote as TCPerror, not TCP, so it can't pass for a TCP answer."""
    from scapy.layers.inet import ICMP, TCP
    if ipv6:
        from scapy.layers.inet6 import ICMPv6TimeExceeded, ICMPv6EchoReply, ICMPv6DestUnreach
        if reply.haslayer(ICMPv6TimeExceeded):
            return "hop"
        if reply.haslayer(ICMPv6DestUnreach):
            return "unreachable"
        if reply.haslayer(ICMPv6EchoReply) or reply.haslayer(TCP):
            return "dest"
        return "other"
    if reply.haslayer(ICMP):
        return {0: "dest", 11: "hop", 3: "unreachable"}.get(reply[ICMP].type, "other")
    if reply.haslayer(TCP):          # SYN-ACK or RST straight from the target
        return "dest"
    return "other"


def tcp_port_state(reply):
    """For a TCP answer from the target: 'open' (SYN-ACK) or 'closed' (RST)."""
    from scapy.layers.inet import TCP
    if not reply.haslayer(TCP):
        return None
    flags = reply[TCP].flags
    if flags.S and flags.A:
        return "open"
    if flags.R:
        return "closed"
    return None


def make_probe(dest_ip, ipv6, ttl, tcp_port, ident, seq):
    """ICMP echo request, or a TCP SYN to tcp_port, with the given TTL.

    TCP mode looks like the start of an ordinary connection, so it gets
    through firewalls that drop ICMP. Each probe uses its own source port and
    sequence number so replies match exactly one probe. When the target
    answers SYN-ACK, the kernel (which has no matching connection) replies
    with a RST, so no half-open connection is left behind."""
    from scapy.layers.inet import IP, ICMP, TCP
    from scapy.layers.inet6 import IPv6, ICMPv6EchoRequest
    ip = IPv6(dst=dest_ip, hlim=ttl) if ipv6 else IP(dst=dest_ip, ttl=ttl)
    if tcp_port:
        sport = 33000 + (ident + seq) % 28000       # stays inside 33000-60999
        return ip / TCP(sport=sport, dport=tcp_port, flags="S",
                        seq=random.getrandbits(32), window=64240)
    return ip / (ICMPv6EchoRequest(id=ident, seq=seq) if ipv6 else ICMP(id=ident, seq=seq))


def trace(sock, dest_ip, ipv6, max_hops, timeout, probes, on_hop, tcp_port=None):
    from scapy.layers.inet import IP
    from scapy.layers.inet6 import IPv6

    ident = os.getpid() & 0xFFFF
    seq = 0
    hops = []
    outcome = "max-hops"
    for ttl in range(1, max_hops + 1):
        rtts, responders, kinds, port_state = [], [], set(), None
        for _ in range(probes):
            seq += 1
            pkt = make_probe(dest_ip, ipv6, ttl, tcp_port, ident, seq)
            ans, _ = sock.sr(pkt, timeout=timeout, verbose=0)
            if not ans:
                rtts.append(None)
                continue
            sent, reply = ans[0]
            # Packet timestamps, so Python/Scapy overhead isn't counted as latency.
            rtts.append((reply.time - sent.sent_time) * 1000)
            src = reply[IPv6].src if ipv6 else reply[IP].src
            if src not in responders:
                responders.append(src)
            kind = classify(reply, ipv6)
            kinds.add(kind)
            if kind == "dest" and tcp_port:
                port_state = port_state or tcp_port_state(reply)
        hop = {"ttl": ttl, "responders": responders, "rtts_ms": rtts, "kinds": sorted(kinds)}
        if tcp_port and "dest" in kinds:
            hop["tcp_port"], hop["tcp_state"] = tcp_port, port_state
        hops.append(hop)
        on_hop(hop)
        if "dest" in kinds:
            outcome = "reached"
            break
        if "unreachable" in kinds and "hop" not in kinds:
            outcome = "unreachable"
            break
    return hops, outcome


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def summarize(hop, probes):
    got = [r for r in hop["rtts_ms"] if r is not None]
    loss = 100 * (1 - len(got) / probes)
    return {
        "avg_ms": round(mean(got), 2) if got else None,
        "stdev_ms": round(stdev(got), 2) if len(got) > 1 else None,
        "loss_pct": round(loss),
    }


def print_hop(hop, details, stats):
    kinds = hop["kinds"]
    if not hop["responders"]:
        print(f"🛑{Fore.RED} {hop['ttl']:<3} * request timed out{Style.RESET_ALL}\n")
        return
    if "dest" in kinds:
        mark = "🏁"
    elif "unreachable" in kinds:
        mark = "⛔"
    elif stats["loss_pct"]:
        mark = "⚠️ "
    else:
        mark = "✈️ "
    for i, d in enumerate(details):
        prefix = f"{hop['ttl']:<3}" if i == 0 else "   "
        name = f" ({d['hostname']})" if d["hostname"] else ""
        print(f"{mark if i == 0 else '  '}{Fore.CYAN} {prefix} {d['ip']}{name}{Style.RESET_ALL}")
        geo = ", ".join(x for x in (d["city"], d["region"], d["country"]) if x)
        if d["timezone"]:
            geo = f"{geo} | {d['timezone']}" if geo else d["timezone"]
        if geo:
            print(f"{Fore.MAGENTA}       Geo: {geo}{Style.RESET_ALL}")
        if d["org"] or d["abuse"]:
            print(f"{Fore.YELLOW}       ASN: {d['org'] or '-'} | Abuse: {d['abuse'] or '-'}{Style.RESET_ALL}")
    rtt = "*" if stats["avg_ms"] is None else f"{stats['avg_ms']:.2f} ms"
    if stats["stdev_ms"] is not None:
        rtt += f" (±{stats['stdev_ms']:.2f})"
    if stats["loss_pct"]:
        rtt += f" [{stats['loss_pct']}% loss]"
    if len(details) > 1:
        rtt += f"  {Fore.YELLOW}[{len(details)} routers answered: load-balanced path]{Style.RESET_ALL}"
    if "unreachable" in kinds:
        rtt += f"  {Fore.RED}[destination unreachable]{Style.RESET_ALL}"
    if hop.get("tcp_state"):
        color = Fore.GREEN if hop["tcp_state"] == "open" else Fore.YELLOW
        rtt += f"  {color}[port {hop['tcp_port']} {hop['tcp_state']}]{Style.RESET_ALL}"
    print(f"{Fore.GREEN}       RTT: {rtt}{Style.RESET_ALL}\n")


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description="Enhanced traceroute with geolocation, ASN and reverse-DNS per hop.",
        epilog="Lookups reveal the hops you trace to ipinfo.io and DNS servers; "
               "use --offline for a quiet trace. Set IPINFO_TOKEN for higher ipinfo limits.")
    p.add_argument("target", nargs="?", help="host name or IP address to trace (prompted if omitted)")
    p.add_argument("-m", "--max-hops", type=bounded("max_hops", int), default=30,
                   help="maximum hops, 1-64 (default 30)")
    p.add_argument("-t", "--timeout", type=bounded("timeout", float), default=1.0,
                   help="seconds to wait per probe, 0.1-10 (default 1)")
    p.add_argument("-p", "--probes", type=bounded("probes", int), default=3,
                   help="probes per hop, 1-10 (default 3)")
    p.add_argument("-T", "--tcp", action="store_true",
                   help="TCP SYN probes instead of ICMP: gets through firewalls that drop ping")
    p.add_argument("--port", type=bounded("port", int), default=443,
                   help="destination port for --tcp, 1-65535 (default 443)")
    fam = p.add_mutually_exclusive_group()
    fam.add_argument("-4", dest="family", action="store_const", const=socket.AF_INET, help="IPv4 only")
    fam.add_argument("-6", dest="family", action="store_const", const=socket.AF_INET6, help="IPv6 only")
    p.add_argument("--geo", choices=("ipinfo", "maxmind", "none"), default="ipinfo",
                   help="geolocation source (default ipinfo; maxmind = local GeoLite2, no data sent)")
    p.add_argument("--maxmind-dir", help="folder with GeoLite2-City.mmdb / GeoLite2-ASN.mmdb")
    p.add_argument("--no-dns", action="store_true", help="skip reverse-DNS lookups")
    p.add_argument("--offline", action="store_true", help="no lookups at all (same as --geo none --no-dns)")
    p.add_argument("--json", action="store_true", help="print results as JSON on stdout (no colors/banner)")
    p.add_argument("--no-color", action="store_true", help="disable colored output")
    p.add_argument("--no-banner", action="store_true", help="skip the ASCII banner")
    args = p.parse_args(argv)
    args.family = args.family or 0
    if args.offline:
        args.geo, args.no_dns = "none", True
    return args


def main(argv=None):
    args = parse_args(argv)
    pretty = not args.json
    if pretty and not args.no_color and sys.stdout.isatty():
        enable_color()

    if pretty and not args.no_banner:
        try:
            import pyfiglet
            print(f"{Fore.CYAN}{pyfiglet.figlet_format('Python Route')}{Style.RESET_ALL}")
        except ImportError:
            pass

    target = args.target
    if not target:
        if not sys.stdin.isatty():
            raise SystemExit("No target given.")
        target = input("Enter the target address: ").strip()
    if not target or len(target) > 253 or any(c.isspace() for c in target):
        raise SystemExit("Invalid target.")

    dest_ip = resolve_target(target, args.family)
    ipv6 = ipaddress.ip_address(dest_ip).version == 6

    # Privileged part: only the raw socket. Then drop root before any lookup.
    sock = open_raw_socket(ipv6)
    dropped = drop_privileges()
    if dropped is not None:
        status(f"✔ Raw socket open; dropped root privileges (now uid {dropped}).", "GREEN")

    geo = GeoLookup(args.geo, args.maxmind_dir)
    if args.geo == "ipinfo" and pretty:
        status("! Geolocation via ipinfo.io: each public hop IP is sent to a third party "
               "(--geo maxmind or --offline to avoid).", "YELLOW")

    started = datetime.now(timezone.utc)
    if pretty:
        method = f"TCP SYN to port {args.port}" if args.tcp else "ICMP echo"
        print(f"{Fore.CYAN}Traceroute to {clean(target)} ({dest_ip}), {args.max_hops} hops max, "
              f"{args.probes} probes per hop, {method}{Style.RESET_ALL}\n")

    results = []

    def on_hop(hop):
        details = []
        for ip in hop["responders"]:
            info = geo.lookup(ip)
            host = "" if args.no_dns or not is_public(ip) else reverse_dns(ip)
            details.append({"ip": ip, "hostname": host or info["hostname"],
                            "public": is_public(ip), **{k: info[k] for k in
                            ("city", "region", "country", "org", "timezone", "abuse")}})
        stats = summarize(hop, args.probes)
        results.append({**hop, **stats, "details": details})
        if pretty:
            print_hop(hop, details, stats)

    try:
        _, outcome = trace(sock, dest_ip, ipv6, args.max_hops, args.timeout, args.probes, on_hop,
                           tcp_port=args.port if args.tcp else None)
    except KeyboardInterrupt:
        outcome = "cancelled"
    finally:
        sock.close()

    if args.json:
        json.dump({"target": target, "dest_ip": dest_ip, "started": started.isoformat(),
                   "finished": datetime.now(timezone.utc).isoformat(), "outcome": outcome,
                   "settings": {"method": "tcp" if args.tcp else "icmp",
                                "port": args.port if args.tcp else None,
                                "max_hops": args.max_hops, "timeout": args.timeout,
                                "probes": args.probes, "geo": args.geo, "dns": not args.no_dns},
                   "hops": results}, sys.stdout, indent=2)
        print()
    else:
        msg = {"reached": ("✔ Destination reached.", "GREEN"),
               "unreachable": ("⛔ Destination unreachable (blocked or no route).", "RED"),
               "cancelled": ("★ Trace cancelled.", "CYAN"),
               "max-hops": (f"! Trace incomplete: max hops ({args.max_hops}) reached.", "RED")}[outcome]
        print(f"{getattr(Fore, msg[1])}{msg[0]}{Style.RESET_ALL}")
    return 0 if outcome == "reached" else 1


if __name__ == "__main__":
    sys.exit(main())
