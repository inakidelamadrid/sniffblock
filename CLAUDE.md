# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Setup

```bash
./setup.sh                        # creates .venv, installs deps, initializes DB
source .venv/bin/activate
```

Requires Python 3.10+. The DB (`wifi_blocker.db`) is auto-created at the project root via `src/database.init_db()`.

## Running

```bash
# Full stack: DNS server (port 53) + blocked-page servers (80/443) + dashboard (8080)
sudo .venv/bin/python sniffblock.py serve

# DNS server only
sudo .venv/bin/python sniffblock.py dns start

# Override ports via env vars
DNS_PORT=5353 WEB_PORT=5000 sudo .venv/bin/python sniffblock.py serve

# Manage blocklist (no sudo needed)
python sniffblock.py block example.com --category malware
python sniffblock.py unblock example.com
python sniffblock.py blocklist
python sniffblock.py logs --limit 100 --domain ads
```

Port 53, 80, and 443 require `sudo` on macOS. Dashboard (8080) does not.

## macOS Service (launchd)

Install as a `LaunchDaemon` (root, auto-starts at boot, DNS auto-configured):

```bash
sudo .venv/bin/python sniffblock.py service install   # install + start
sudo sniffblock service status                         # check running
sudo sniffblock service stop                           # stop (plist stays for next boot)
sudo sniffblock service start                          # restart
sudo sniffblock service uninstall                      # remove completely
```

- Plist: `/Library/LaunchDaemons/com.sniffblock.plist`
- CLI wrapper installed at: `/usr/local/bin/sniffblock`
- Logs: `/var/log/sniffblock.log` and `/var/log/sniffblock.err.log`
- TLS cert for HTTPS blocked pages: `/etc/sniffblock/tls/cert.pem`

`service stop/start` use `launchctl unload/load` (not `stop/start`) to prevent `KeepAlive` from immediately restarting the process.

On `serve` start: runs `networksetup -setdnsservers Wi-Fi 127.0.0.1`
On `serve` stop: runs `networksetup -setdnsservers Wi-Fi Empty` (SIGTERM → `SystemExit` ensures `finally` runs)

## Architecture

The tool is a DNS sinkhole: it runs a DNS server that intercepts queries, blocks matching domains (returning the machine's own IP), and forwards clean queries to `8.8.8.8`.

**Data flow:**
1. `BlocklistManager` (`src/blocklist.py`) maintains an **in-memory `set`** of blocked domains, sourced from the SQLite DB. All DNS lookups hit this set; DB writes trigger a full reload of the set.
2. `DNSServerThread` (`src/dns_server.py`) wraps `dnslib.server.DNSServer` + a custom `BlockingResolver`. On each query it calls `BlocklistManager.is_blocked()`, logs blocked queries to the DB, and forwards clean queries upstream.
3. `src/database.py` is the sole SQLite layer (stdlib `sqlite3`, WAL mode). It owns schema creation and all read/write functions. A module-level `_write_lock` serializes writes across threads.
4. `src/web/blocked_server.py` is a minimal `http.server`-based server that owns **port 80 (HTTP)** and **port 443 (HTTPS, self-signed TLS)**. Browsers that follow the DNS sinkhole to 127.0.0.1 land here and receive `blocked.html` rendered with Jinja2. The TLS cert is generated at `/etc/sniffblock/tls/` on first run.
5. `src/web/app.py` is a Flask app on **port 8080** for the admin dashboard. Wired to the DNS server via `set_dns_server()` and to the `BlocklistManager` via `app.config["BLOCKLIST_MANAGER"]`.
6. `sniffblock.py` is the Click CLI entry point. `main.py` is an alternative programmatic entry point — both do the same wiring.

**Blocking logic** (`BlocklistManager.is_blocked`): checks exact match then progressively strips left labels — `www.ads.example.com` → `ads.example.com` → `example.com`. Minimum two labels required to match.

**Blocklist seeding**: `blocklists/malware.txt` and `blocklists/adult.txt` are hosts-format files (`0.0.0.0 domain` or bare `domain`). They are seeded into the DB on each `serve`/`dns start` invocation (already-present domains are silently skipped).

## DB Schema

```
dns_queries(id, timestamp, domain, source_ip, was_blocked)
blocklist(domain PK, category, added_at, enabled)
```

`wifi_blocker.db` is at the project root. Delete it to reset all state; it is recreated on next run.

## Web Dashboard Routes

| Route | Purpose |
|-------|---------|
| `GET /` | Dashboard: DNS status, recent blocked queries |
| `GET /blocklist` | View all blocked domains |
| `GET /logs` | Query log (last 200 blocked) |
| `POST /api/blocklist` | Add domain `{domain, category}` |
| `DELETE /api/blocklist/<domain>` | Remove domain |
| `POST /api/dns/start` | Start DNS server |
| `POST /api/dns/stop` | Stop DNS server |
| `GET /api/dns/status` | `{"running": bool}` |
| `404` catch-all | Legacy fallback — blocked traffic is now handled by `BlockedPageServer` on ports 80/443 |

## macOS Notes

- Default WiFi interface assumed to be `en0`.
- DNS on port 53 requires `sudo`. Web runs on port 8080 (no sudo needed). Use `DNS_PORT=5353` for fully rootless dev.
- To actually block devices, configure the router's DHCP to advertise this machine's LAN IP as the primary DNS server.
