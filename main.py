#!/usr/bin/env python3
"""
Programmatic entry point — equivalent to `sniffblock.py serve`.
Use this if you prefer running the tool directly rather than via the CLI.

  sudo python main.py
"""

import os
import signal
import subprocess
import sys
from pathlib import Path

from src import database
from src.blocklist import BlocklistManager
from src.dns_server import DNSServerThread
from src.scanner import ScannerThread
from src.web.app import app, set_dns_server
from src.web.blocked_server import BlockedPageServer

BLOCKLISTS_DIR = str(Path(__file__).parent / "blocklists")
DNS_PORT = int(os.environ.get("DNS_PORT", 53))
WEB_PORT = int(os.environ.get("WEB_PORT", 8080))
BLOCKED_PAGE_PORT = int(os.environ.get("BLOCKED_PAGE_PORT", 80))
HTTPS_PORT = int(os.environ.get("HTTPS_PORT", 443))


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

    print("=== WiFi Blocker ===")

    # 1. Initialize database
    database.init_db()

    # 2. Load blocklist and seed from files
    bl = BlocklistManager()
    bl.seed_from_files(BLOCKLISTS_DIR)

    # 3. Wire DNS server and scanner into Flask app
    dns = DNSServerThread(bl, port=DNS_PORT)
    set_dns_server(dns)
    app.config["BLOCKLIST_MANAGER"] = bl

    scanner = ScannerThread(interval=60)
    app.config["SCANNER"] = scanner

    # 4. Set macOS DNS to local sinkhole, then start all servers
    subprocess.run(["networksetup", "-setdnsservers", "Wi-Fi", "127.0.0.1"], check=True)
    print("DNS → 127.0.0.1 on Wi-Fi")
    dns.start()
    scanner.start()
    blocked_server = BlockedPageServer(http_port=BLOCKED_PAGE_PORT, https_port=HTTPS_PORT)
    blocked_server.start()

    # 5. Start Flask web dashboard (blocking — Ctrl-C to quit)
    print(f"Blocked page:  http://localhost:{BLOCKED_PAGE_PORT}")
    print(f"Web dashboard: http://localhost:{WEB_PORT}")
    try:
        app.run(host="0.0.0.0", port=WEB_PORT, debug=False, use_reloader=False)
    finally:
        blocked_server.stop()
        scanner.stop()
        dns.stop()
        subprocess.run(["networksetup", "-setdnsservers", "Wi-Fi", "Empty"], check=False)
        print("DNS restored. Goodbye.")


if __name__ == "__main__":
    main()
