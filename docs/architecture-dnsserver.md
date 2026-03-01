# DNS Server Architecture

## Query Flow

```mermaid
flowchart TD
    A([Device / Browser\nDNS query]) --> B

    subgraph sniffblock["sniffblock — DNS layer"]
        B[DNSServerThread\nport 53\ndnslib.server.DNSServer]
        B --> C{BlocklistManager\n.is_blocked?}

        subgraph blocklist["BlocklistManager  (src/blocklist.py)"]
            C
            D[(in-memory set\nblocked domains)]
            E[(SQLite DB\nblocklist table)]
            E -->|load on start\n+ each write| D
            D --> C
        end

        C -->|blocked| F[Return 127.0.0.1\nsinkhole IP]
        F --> G[(SQLite DB\ndns_queries log)]
    end

    C -->|allowed| H[8.8.8.8\nUpstream DNS]
    H -->|real IP| I([Return real answer])

    F --> J([Browser connects to\n127.0.0.1 — hits\nBlockedPageServer])
```

## Blocking Logic

`BlocklistManager.is_blocked(domain)` strips labels left-to-right until a match or two labels remain:

```
www.ads.example.com
    ads.example.com
        example.com        ← match found → blocked
```

## Blocklist Seeding

`blocklists/malware.txt` and `blocklists/adult.txt` are hosts-format files (`0.0.0.0 domain` or bare `domain`).
They are seeded into the SQLite DB on each `serve` / `dns start` invocation. Already-present rows are silently skipped.

## Thread Model

| Thread | Role |
|--------|------|
| Main thread | Flask dashboard (port 8080), blocks until shutdown |
| `DNSServerThread` (daemon) | Handles UDP DNS queries on port 53 |
| `BlockedPageServer` HTTP (daemon) | Serves `blocked.html` on port 80 |
| `BlockedPageServer` HTTPS (daemon) | Serves `blocked.html` on port 443 (TLS) |

All SQLite writes are serialized via a module-level `threading.Lock` in `src/database.py`.
