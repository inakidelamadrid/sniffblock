# Web App Architecture

## Request Flow

```mermaid
flowchart TD
    subgraph browser["Browser"]
        A1([HTTP request\nblocked-site.com:80])
        A2([HTTPS request\nblocked-site.com:443])
        A3([Dashboard\nlocalhost:8080])
    end

    subgraph blocked["BlockedPageServer  (src/web/blocked_server.py)"]
        B1[http.server\nport 80]
        B2[http.server + TLS\nport 443\nself-signed cert]
        T[(TLS cert\n/etc/sniffblock/tls/\nauto-generated)]
        T --> B2
    end

    subgraph flask["Flask App  (src/web/app.py)  port 8080"]
        direction TB
        R1[GET /\nDashboard]
        R2[GET /blocklist]
        R3[GET /logs]
        R4[POST /api/blocklist\nDELETE /api/blocklist/domain]
        R5[POST /api/dns/start\nPOST /api/dns/stop\nGET /api/dns/status]
    end

    subgraph data["Data layer"]
        DB[(SQLite DB\nwifi_blocker.db)]
        BL[BlocklistManager\nin-memory set]
    end

    A1 --> B1
    A2 --> B2
    B1 & B2 -->|render with Host header| P[blocked.html\nJinja2 template]

    A3 --> flask
    R1 & R2 & R3 --> DB
    R4 --> BL --> DB
    R5 --> DNS[DNSServerThread]
```

## Blocked Page (HTTP + HTTPS)

`BlockedPageServer` is a minimal `http.server.BaseHTTPRequestHandler` — no Flask, no routing.
It reads the `Host` header to extract the blocked domain name and renders `blocked.html` via Jinja2.

| Port | Protocol | Notes |
|------|----------|-------|
| 80   | HTTP | Always shows custom blocked page |
| 443  | HTTPS | Self-signed cert → browser shows cert warning, then blocked page for non-HSTS sites |

The TLS cert is generated once at `/etc/sniffblock/tls/` using `openssl` and reused on subsequent starts.

## macOS Service Lifecycle (launchd)

```mermaid
sequenceDiagram
    participant launchd
    participant serve as sniffblock serve
    participant net as networksetup
    participant DNS as DNSServerThread
    participant blocked as BlockedPageServer
    participant flask as Flask (8080)

    launchd->>serve: start (RunAtLoad / boot)
    serve->>net: -setdnsservers Wi-Fi 127.0.0.1
    serve->>DNS: start (port 53)
    serve->>blocked: start (ports 80 + 443)
    serve->>flask: run (port 8080, blocking)

    launchd->>serve: SIGTERM (launchctl unload)
    serve->>serve: SIGTERM → SystemExit(0)
    serve->>flask: shutdown
    serve->>blocked: stop
    serve->>DNS: stop
    serve->>net: -setdnsservers Wi-Fi Empty
```

## Dashboard Routes

| Route | Handler | Purpose |
|-------|---------|---------|
| `GET /` | `index()` | DNS status + recent blocked queries |
| `GET /blocklist` | `blocklist_page()` | All blocked domains |
| `GET /logs` | `logs_page()` | Last 200 blocked queries |
| `POST /api/blocklist` | `api_blocklist_add()` | Add domain `{domain, category}` |
| `DELETE /api/blocklist/<domain>` | `api_blocklist_remove()` | Remove domain |
| `POST /api/dns/start` | `api_dns_start()` | Start DNS server thread |
| `POST /api/dns/stop` | `api_dns_stop()` | Stop DNS server thread |
| `GET /api/dns/status` | `api_dns_status()` | `{"running": bool}` |
