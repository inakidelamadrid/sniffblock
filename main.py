#!/usr/bin/env python3
"""
Programmatic entry point — equivalent to `sniffblock.py serve`.
Use this if you prefer running the tool directly rather than via the CLI.

  sudo python main.py
"""

import os
from pathlib import Path

from src import database
from src.blocklist import BlocklistManager
from src.dns_server import DNSServerThread
from src.web.app import app, set_dns_server

BLOCKLISTS_DIR = str(Path(__file__).parent / "blocklists")
DNS_PORT = int(os.environ.get("DNS_PORT", 53))
WEB_PORT = int(os.environ.get("WEB_PORT", 80))


def main():
    print("=== WiFi Blocker ===")

    # 1. Initialize database
    database.init_db()

    # 2. Load blocklist and seed from files
    bl = BlocklistManager()
    bl.seed_from_files(BLOCKLISTS_DIR)

    # 3. Wire DNS server into Flask app
    dns = DNSServerThread(bl, port=DNS_PORT)
    set_dns_server(dns)
    app.config["BLOCKLIST_MANAGER"] = bl

    # 4. Start DNS server
    dns.start()

    # 5. Start Flask web dashboard (blocking — Ctrl-C to quit)
    print(f"Web dashboard: http://localhost:{WEB_PORT}")
    try:
        app.run(host="0.0.0.0", port=WEB_PORT, debug=False, use_reloader=False)
    finally:
        dns.stop()
        print("Goodbye.")


if __name__ == "__main__":
    main()
