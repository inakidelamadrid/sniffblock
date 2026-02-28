# WiFi Blocker/Sniffer — Implementation Plan

## Context
Building a Python-based network security tool from scratch for macOS. The tool detects devices
connected to the local WiFi, monitors their DNS activity, identifies unauthorized connections, and
blocks malicious/pornographic sites via a local DNS server. Interface: CLI + Web dashboard.
Blocking method: DNS-based (user configures router to use this machine as DNS server).

---

## Architecture

```
wifi-blocker/
├── src/
│   ├── scanner.py       # ARP scanning — discovers devices on LAN
│   ├── sniffer.py       # Passive packet sniffer — captures DNS queries in promiscuous mode
│   ├── dns_server.py    # DNS server (dnslib) — blocks domains, logs queries, forwards clean ones
│   ├── database.py      # SQLite layer — devices, dns_queries, blocklist, settings tables
│   ├── blocklist.py     # Blocklist manager — load from file, add/remove/check domains
│   └── web/
│       ├── app.py       # Flask + Flask-SocketIO web dashboard
│       ├── templates/   # Jinja2 HTML (dashboard, devices, traffic, blocklist pages)
│       └── static/      # CSS + JS (Tailwind via CDN, Chart.js for stats)
├── blocklists/
│   ├── malware.txt      # Seed list of known malware domains (hosts format)
│   └── adult.txt        # Seed list of adult domains (hosts format)
├── requirements.txt
├── setup.sh             # Creates venv, installs deps, checks permissions
├── main.py              # Orchestrator — starts all threads
└── sniffblock.py        # Click CLI — scan, monitor, serve, block, unblock, devices
```

---

## Components

### 1. Database (`src/database.py`)
SQLite via stdlib `sqlite3`. Tables:
- `devices(mac, ip, hostname, device_type, first_seen, last_seen, authorized BOOL)`
- `dns_queries(id, timestamp, device_ip, domain, was_blocked, category)`
- `blocklist(domain, category, added_at, enabled BOOL)`

### 2. Network Scanner (`src/scanner.py`)
- Uses `scapy` ARP broadcast (`Ether/ARP`) to find all devices on the subnet
- Detects local subnet automatically via `netifaces` on `en0` (WiFi)
- OUI prefix lookup (built-in dict of common vendors) for device type hints
- Reverse DNS + socket for hostname resolution
- Runs in a background thread, rescanning every 60s
- Updates `devices` table; flags new/unknown devices

### 3. Passive Sniffer (`src/sniffer.py`)
- `scapy` in promiscuous mode, BPF filter `udp port 53`
- Parses DNS query packets, extracts: source IP → domain name
- Logs to `dns_queries` table (even queries not going through our DNS server)
- Used for monitoring mode when DNS server is not the active resolver

### 4. DNS Server (`src/dns_server.py`)
- Built with `dnslib.server.DNSServer` + custom `DNSResolver`
- Listens on port 5353 (no root needed) or 53 (root)
- On each query:
  1. Check domain against blocklist (exact + suffix match)
  2. If blocked → return `NXDOMAIN` + log with category
  3. If clean → forward to upstream 8.8.8.8 and return response
- Logs all queries to `dns_queries` with `was_blocked` flag

### 5. Blocklist Manager (`src/blocklist.py`)
- Load domains from `blocklists/malware.txt` and `blocklists/adult.txt` (hosts format: `0.0.0.0 domain`)
- Insert into DB on startup
- `is_blocked(domain)` checks exact match + parent domain suffixes
- `add_domain(domain, category)` / `remove_domain(domain)` for runtime changes

### 6. Web Dashboard (`src/web/app.py`)
Flask + Flask-SocketIO. Pages:
- `/` — Dashboard: device count, blocked queries today, live feed via WebSocket
- `/devices` — Table of detected devices; toggle authorized/unauthorized
- `/traffic` — DNS query log with device/domain/blocked filters
- `/blocklist` — View, add, remove, enable/disable blocked domains

Real-time: SocketIO emits `new_query` and `new_device` events to update dashboard live.

### 7. CLI (`sniffblock.py`)
Built with `click`:
```
python sniffblock.py scan          # One-shot ARP scan, print devices
python sniffblock.py monitor       # Live DNS query stream in terminal
python sniffblock.py devices       # List known devices from DB
python sniffblock.py serve         # Start DNS server + web dashboard
python sniffblock.py block <domain> [--category malware|adult|custom]
python sniffblock.py unblock <domain>
python sniffblock.py blocklist     # Show current blocklist
```

### 8. Orchestrator (`main.py`)
Starts threads:
1. Scanner thread (daemon, every 60s)
2. Sniffer thread (daemon, continuous)
3. DNS server thread (daemon)
4. Flask web server (main thread, port 5000)

---

## Dependencies (`requirements.txt`)
```
scapy>=2.5
dnslib>=0.9
flask>=3.0
flask-socketio>=5.3
netifaces>=0.11
click>=8.1
requests>=2.31   # for future blocklist downloads
```

---

## macOS Notes
- Scapy ARP scanning + promiscuous sniffing require `sudo`
- DNS server on port 53 requires `sudo`; port 5353 does not
- Default WiFi interface: `en0` (auto-detected, user-overridable)
- Setup script creates venv and reminds user to run with `sudo`

---

## DNS Blocking Setup (user instructions in README)
The user must configure their router's DHCP settings to push this machine's local IP as the
primary DNS server. Alternatively, manually set DNS on each device to point here.

---

## Seed Blocklists
`blocklists/malware.txt` and `blocklists/adult.txt` ship with ~20-50 well-known domains each
as seeds. The CLI/web UI allows adding more. Future: download updated lists from public sources.

---

## Verification
1. `./setup.sh` — creates venv, installs deps
2. `sudo python sniffblock.py scan` — should detect devices on the LAN
3. `sudo python sniffblock.py serve` — starts DNS server on :5353 and web on :5000
4. Configure a test device to use this machine as DNS
5. Visit a blocked domain (e.g. a domain in malware.txt) — should get NXDOMAIN
6. Check web dashboard at http://localhost:5000 — device and query should appear
