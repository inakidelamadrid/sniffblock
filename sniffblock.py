#!/usr/bin/env python3
"""
sniffblock — WiFi Blocker CLI

Usage:
  sudo python sniffblock.py serve               # DNS (port 53) + web dashboard (port 80)
  sudo python sniffblock.py dns start           # DNS server only (Ctrl-C to stop)
  python sniffblock.py block <domain>           # Add domain to blocklist
  python sniffblock.py unblock <domain>         # Remove domain from blocklist
  python sniffblock.py blocklist                # Print all blocked domains
  python sniffblock.py dns reset                # Restore macOS DNS to default
  python sniffblock.py logs [--limit N] [--domain FILTER]
"""

import os
import subprocess
import sys
import time
from pathlib import Path

import click

# Allow running from project root without installing the package
sys.path.insert(0, str(Path(__file__).parent))

from src import database
from src.blocklist import BlocklistManager
from src.dns_server import DNSServerThread
from src.web.app import app as flask_app, set_dns_server

BLOCKLISTS_DIR = str(Path(__file__).parent / "blocklists")
DNS_PORT = int(os.environ.get("DNS_PORT", 53))
WEB_PORT = int(os.environ.get("WEB_PORT", 80))


@click.group()
def cli():
    """WiFi Blocker — DNS-based domain blocking tool."""


# ── serve ─────────────────────────────────────────────────────────────────────

@cli.command()
def serve():
    """Start the DNS server and web dashboard together."""
    _init()
    bl = _make_blocklist()

    dns = DNSServerThread(bl, port=DNS_PORT)
    set_dns_server(dns)
    flask_app.config["BLOCKLIST_MANAGER"] = bl

    dns.start()
    click.echo(f"Web dashboard: http://localhost:{WEB_PORT}")

    try:
        flask_app.run(host="0.0.0.0", port=WEB_PORT, debug=False, use_reloader=False)
    finally:
        dns.stop()


# ── dns start ─────────────────────────────────────────────────────────────────

@cli.group()
def dns():
    """DNS server controls."""


@dns.command("start")
def dns_start():
    """Start the DNS server (foreground — Ctrl-C to stop)."""
    _init()
    bl = _make_blocklist()
    server = DNSServerThread(bl, port=DNS_PORT)
    server.start()
    click.echo(f"DNS server running on port {DNS_PORT}. Press Ctrl-C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        server.stop()
        click.echo("\nDNS server stopped.")


@dns.command("reset")
def dns_reset():
    """Restore macOS DNS to its default (DHCP-assigned) configuration."""
    interface = "Wi-Fi"
    click.echo(f"Resetting DNS for interface: {interface}")
    try:
        subprocess.run(
            ["networksetup", "-setdnsservers", interface, "Empty"],
            check=True,
        )
        click.echo("macOS DNS restored to default (router/DHCP).")
    except subprocess.CalledProcessError as e:
        click.echo(f"Failed to reset DNS: {e}", err=True)
        click.echo("Try running manually with sudo:", err=True)
        click.echo("  sudo networksetup -setdnsservers Wi-Fi Empty", err=True)
        return

    click.echo("")
    click.echo("Flush the DNS cache to apply immediately:")
    click.echo("  sudo dscacheutil -flushcache && sudo killall -HUP mDNSResponder")
    click.echo("")
    click.echo("If you disabled DNS-over-HTTPS in Chrome, re-enable it here:")
    click.echo("  1. Open Chrome and go to: chrome://settings/security")
    click.echo('  2. Scroll to "Use secure DNS"')
    click.echo("  3. Toggle it On")
    click.echo('  4. Select your preferred provider (e.g. "With your current service provider")')


# ── block / unblock ───────────────────────────────────────────────────────────

@cli.command()
@click.argument("domain")
@click.option("--category", default="custom",
              type=click.Choice(["custom", "malware", "adult"]),
              show_default=True, help="Blocklist category.")
def block(domain: str, category: str):
    """Add DOMAIN to the blocklist."""
    _init()
    bl = BlocklistManager()
    if bl.add(domain, category):
        click.echo(f"Blocked: {domain} ({category})")
    else:
        click.echo(f"Already blocked: {domain}", err=True)


@cli.command()
@click.argument("domain")
def unblock(domain: str):
    """Remove DOMAIN from the blocklist."""
    _init()
    bl = BlocklistManager()
    if bl.remove(domain):
        click.echo(f"Unblocked: {domain}")
    else:
        click.echo(f"Domain not found: {domain}", err=True)


# ── blocklist ─────────────────────────────────────────────────────────────────

@cli.command("blocklist")
def show_blocklist():
    """Print all blocked domains."""
    _init()
    domains = database.get_all_blocklist_domains()
    if not domains:
        click.echo("Blocklist is empty.")
        return
    _print_table(
        headers=["DOMAIN", "CATEGORY", "ADDED AT"],
        rows=[(d["domain"], d["category"], d["added_at"]) for d in domains],
        widths=[50, 10, 20],
    )
    click.echo(f"\n{len(domains)} domain(s) total.")


# ── logs ──────────────────────────────────────────────────────────────────────

@cli.command()
@click.option("--limit", default=50, show_default=True, help="Number of rows to show.")
@click.option("--domain", default="", help="Filter by domain substring.")
def logs(limit: int, domain: str):
    """Show recent blocked DNS queries."""
    _init()
    rows = database.get_recent_blocked_queries(limit)
    if domain:
        rows = [r for r in rows if domain.lower() in r["domain"].lower()]
    if not rows:
        click.echo("No blocked queries found.")
        return
    _print_table(
        headers=["TIMESTAMP", "DOMAIN", "SOURCE IP"],
        rows=[(r["timestamp"], r["domain"], r["source_ip"]) for r in rows],
        widths=[20, 50, 16],
    )
    click.echo(f"\n{len(rows)} row(s).")


# ── Helpers ───────────────────────────────────────────────────────────────────

def _init():
    database.init_db()


def _make_blocklist() -> BlocklistManager:
    bl = BlocklistManager()
    bl.seed_from_files(BLOCKLISTS_DIR)
    return bl


def _print_table(headers: list, rows: list, widths: list):
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    header_line = fmt.format(*headers)
    click.echo(header_line)
    click.echo("-" * len(header_line))
    for row in rows:
        truncated = tuple(
            str(v)[:w] if len(str(v)) > w else str(v)
            for v, w in zip(row, widths)
        )
        click.echo(fmt.format(*truncated))


if __name__ == "__main__":
    cli()
