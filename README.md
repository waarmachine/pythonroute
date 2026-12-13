# Python Route - Enhanced Traceroute Tool

A Python traceroute with per-hop network intelligence: geolocation, ASN,
reverse DNS, abuse contacts, latency statistics and packet loss.

## Features

- 🚀 ICMP traceroute over IPv4 and IPv6
- 🧱 TCP SYN mode (`--tcp`) for networks whose firewalls drop ping; also reports whether the target port is open or closed
- 🌍 Geolocation and ASN per hop: online (ipinfo.io) or fully offline (MaxMind GeoLite2)
- ⏱️ Round-trip time from packet timestamps (average, standard deviation)
- 📊 Packet loss per hop, and detection of load-balanced paths (several routers on one hop)
- ⛔ Stops on "destination unreachable" instead of probing 30 dead hops
- 🔍 Reverse DNS with a timeout
- 🛡️ Abuse contact per hop
- 💾 JSON output for saving and comparing traces

## Security design

- **Least privilege.** Raw sockets need root or `CAP_NET_RAW`. Under `sudo`, the
  script opens its raw socket and then drops back to your user *before* it
  handles any DNS answer or HTTP response.
- **Untrusted input is sanitized.** Reverse-DNS names are controlled by whoever
  owns the IP, so a hostile PTR record could otherwise inject terminal escape
  sequences. All network-sourced text has control characters stripped.
- **Privacy.** Online lookups send every public hop IP to ipinfo.io and your DNS
  resolver. Use `--offline` (no lookups) or `--geo maxmind` (local database) for
  quiet traces.
- **No secrets in code.** An ipinfo token is read from `IPINFO_TOKEN`.

## Installation

```bash
git clone https://github.com/waarmachine/pythonroute.git
cd pythonroute
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Usage

Option A, sudo (root is dropped right after the socket opens):

```bash
sudo .venv/bin/python pythonroute.py example.com
```

Option B, no sudo per run: give only the raw-socket capability to the venv's Python:

```bash
sudo setcap cap_net_raw+ep "$(readlink -f .venv/bin/python3)"
.venv/bin/python pythonroute.py example.com
```

> This applies to the real interpreter the venv links to, so any script run
> with that interpreter gets raw sockets. Use a dedicated Python build if that
> matters on your machine.

### Options

| Option | Meaning |
|---|---|
| `target` | Host or IP to trace (prompted if omitted) |
| `-m N` | Max hops, 1–64 (default 30) |
| `-t S` | Seconds to wait per probe, 0.1–10 (default 1) |
| `-p N` | Probes per hop, 1–10 (default 3) |
| `-4` / `-6` | Force IPv4 / IPv6 |
| `-T`, `--tcp` | Probe with TCP SYN packets instead of ICMP ping |
| `--port N` | Destination port for `--tcp`, 1–65535 (default 443) |
| `--geo ipinfo\|maxmind\|none` | Geolocation source (default ipinfo) |
| `--maxmind-dir DIR` | Folder with `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` (default `/usr/share/GeoIP`) |
| `--no-dns` | Skip reverse DNS |
| `--offline` | No lookups at all |
| `--json` | JSON on stdout |
| `--no-color`, `--no-banner` | Plain output |

### Examples

```bash
# Quiet trace: nothing sent anywhere except the probes themselves
sudo .venv/bin/python pythonroute.py --offline 1.1.1.1

# Firewall drops ping? Trace with TCP SYN to the web port instead
sudo .venv/bin/python pythonroute.py --tcp example.com
sudo .venv/bin/python pythonroute.py --tcp --port 22 server.example.org

# Save a trace as evidence
sudo .venv/bin/python pythonroute.py --json example.com > trace-$(date +%F).json

# Offline geolocation (pip install geoip2, plus free GeoLite2 databases from MaxMind)
sudo .venv/bin/python pythonroute.py --geo maxmind --maxmind-dir ~/geoip example.com
```

Exit code is 0 when the destination is reached, 1 otherwise.

### About TCP mode

Each probe is the first packet of a normal TCP connection (a SYN), so it
passes firewalls that only allow web or SSH traffic. The target counts as
reached whether it answers SYN-ACK (port open) or RST (port closed). No
connection is ever completed: when a SYN-ACK arrives, your kernel answers
it with a RST. TCP SYN probes look like a port scan to intrusion
detection systems, so only trace networks you're allowed to probe.
