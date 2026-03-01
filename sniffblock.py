#!/usr/bin/env python3
"""
sniffblock — WiFi Blocker CLI

Usage:
  sudo python sniffblock.py serve               # DNS (port 53) + web dashboard (port 8080)
  sudo python sniffblock.py dns start           # DNS server only (Ctrl-C to stop)
  python sniffblock.py block <domain>           # Add domain to blocklist
  python sniffblock.py unblock <domain>         # Remove domain from blocklist
  python sniffblock.py blocklist                # Print all blocked domains
  python sniffblock.py dns reset                # Restore macOS DNS to default
  python sniffblock.py logs [--limit N] [--domain FILTER]
"""

import os
import plistlib
import signal
import subprocess
import sys
import time
from pathlib import Path

import click
from src import database
from src.blocklist import BlocklistManager
from src.dns_server import DNSServerThread
from src.scanner import ScannerThread, scan_once
from src.web.app import app as flask_app, set_dns_server
from src.web.blocked_server import BlockedPageServer

# Allow running from project root without installing the package
sys.path.insert(0, str(Path(__file__).parent))


PROJECT_DIR = Path(__file__).parent.resolve()
BLOCKLISTS_DIR = str(PROJECT_DIR / "blocklists")
DNS_PORT = int(os.environ.get("DNS_PORT", 53))
WEB_PORT = int(os.environ.get("WEB_PORT", 8080))
BLOCKED_PAGE_PORT = int(os.environ.get("BLOCKED_PAGE_PORT", 80))
HTTPS_PORT = int(os.environ.get("HTTPS_PORT", 443))

PLIST_LABEL = "com.sniffblock"
PLIST_PATH = Path("/Library/LaunchDaemons/com.sniffblock.plist")
SYMLINK_PATH = Path("/usr/local/bin/sniffblock")
LOG_OUT = Path("/var/log/sniffblock.log")
LOG_ERR = Path("/var/log/sniffblock.err.log")


@click.group()
def cli():
    """WiFi Blocker — DNS-based domain blocking tool."""


# ── serve ─────────────────────────────────────────────────────────────────────


@cli.command()
def serve():
    """Start the DNS server and web dashboard together."""
    # Convert SIGTERM (sent by launchctl stop) into SystemExit so the
    # finally block runs and DNS is restored before the process exits.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

    _init()
    bl = _make_blocklist()

    dns = DNSServerThread(bl, port=DNS_PORT)
    set_dns_server(dns)
    flask_app.config["BLOCKLIST_MANAGER"] = bl

    scanner = ScannerThread(interval=60)
    flask_app.config["SCANNER"] = scanner

    _set_local_dns()
    dns.start()
    scanner.start()
    blocked_server = BlockedPageServer(http_port=BLOCKED_PAGE_PORT, https_port=HTTPS_PORT)
    blocked_server.start()
    click.echo(f"Blocked page:  http://localhost:{BLOCKED_PAGE_PORT}  https://localhost:{HTTPS_PORT}")
    click.echo(f"Web dashboard: http://localhost:{WEB_PORT}")

    try:
        flask_app.run(host="0.0.0.0", port=WEB_PORT, debug=False, use_reloader=False)
    finally:
        blocked_server.stop()
        scanner.stop()
        dns.stop()
        _reset_dns()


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
        _reset_dns(interface)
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
    click.echo(
        '  4. Select your preferred provider (e.g. "With your current service provider")'
    )


# ── block / unblock ───────────────────────────────────────────────────────────


@cli.command()
@click.argument("domain")
@click.option(
    "--category",
    default="custom",
    type=click.Choice(["custom", "malware", "adult"]),
    show_default=True,
    help="Blocklist category.",
)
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


# ── scan ──────────────────────────────────────────────────────────────────────


@cli.command()
@click.option("--iface", default="en0", show_default=True, help="Network interface to scan.")
def scan(iface: str):
    """Run a one-shot ARP scan and print discovered devices."""
    _require_root()
    _init()
    click.echo(f"Scanning {iface}...")
    try:
        devices = scan_once(iface)
    except Exception as e:
        click.echo(f"Scan failed: {e}", err=True)
        sys.exit(1)
    if not devices:
        click.echo("No devices found.")
        return
    _print_table(
        headers=["MAC", "IP", "HOSTNAME", "VENDOR"],
        rows=[(d["mac"], d["ip"], d["hostname"] or "—", d["vendor"] or "—") for d in devices],
        widths=[18, 16, 30, 20],
    )
    click.echo(f"\n{len(devices)} device(s) found.")
    for d in devices:
        database.upsert_device(d["mac"], d["ip"], d["hostname"], d["vendor"])
    click.echo("Results saved to database.")


# ── devices ───────────────────────────────────────────────────────────────────


@cli.command("devices")
def show_devices():
    """Show all known devices from the database."""
    _init()
    devices = database.get_all_devices()
    if not devices:
        click.echo("No devices in database. Run: sudo python sniffblock.py scan")
        return
    _print_table(
        headers=["MAC", "IP", "HOSTNAME", "VENDOR", "AUTH", "LAST SEEN"],
        rows=[
            (
                d["mac"],
                d["ip"],
                d["hostname"] or "—",
                d["vendor"] or "—",
                "yes" if d["authorized"] else "NO",
                d["last_seen"],
            )
            for d in devices
        ],
        widths=[18, 16, 28, 20, 4, 20],
    )
    click.echo(f"\n{len(devices)} device(s).")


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


# ── service ───────────────────────────────────────────────────────────────────


@cli.group()
def service():
    """macOS launchd service management (requires sudo)."""


@service.command("install")
def service_install():
    """Install sniffblock as a launchd daemon that starts at boot."""
    _require_root()

    python_bin = PROJECT_DIR / ".venv" / "bin" / "python"
    if not python_bin.exists():
        click.echo(f"Virtualenv not found at {python_bin}. Run ./setup.sh first.", err=True)
        sys.exit(1)

    plist_data = {
        "Label": PLIST_LABEL,
        "ProgramArguments": [str(python_bin), str(PROJECT_DIR / "sniffblock.py"), "serve"],
        "RunAtLoad": True,
        "KeepAlive": True,
        "WorkingDirectory": str(PROJECT_DIR),
        "StandardOutPath": str(LOG_OUT),
        "StandardErrorPath": str(LOG_ERR),
    }
    PLIST_PATH.write_bytes(plistlib.dumps(plist_data))
    PLIST_PATH.chmod(0o644)
    click.echo(f"Installed plist  → {PLIST_PATH}")

    subprocess.run(["launchctl", "load", "-w", str(PLIST_PATH)], check=True)
    click.echo("Service loaded — will auto-start at boot.")

    _install_bin_wrapper(python_bin)
    click.echo(f"CLI wrapper      → {SYMLINK_PATH}")
    click.echo("\nDone. Check status with: sudo sniffblock service status")


@service.command("uninstall")
def service_uninstall():
    """Stop and remove the launchd service and CLI wrapper."""
    _require_root()

    if PLIST_PATH.exists():
        subprocess.run(["launchctl", "unload", "-w", str(PLIST_PATH)], check=False)
        PLIST_PATH.unlink()
        click.echo(f"Removed {PLIST_PATH}")
    else:
        click.echo("Plist not found — already uninstalled?")

    if SYMLINK_PATH.exists() or SYMLINK_PATH.is_symlink():
        SYMLINK_PATH.unlink()
        click.echo(f"Removed {SYMLINK_PATH}")

    click.echo("sniffblock service uninstalled.")


@service.command("start")
def service_start():
    """Load and start the service (must already be installed)."""
    _require_root()
    subprocess.run(["launchctl", "load", str(PLIST_PATH)], check=True)
    click.echo("sniffblock started.")


@service.command("stop")
def service_stop():
    """Unload and stop the service (keeps the plist installed for next boot)."""
    _require_root()
    subprocess.run(["launchctl", "unload", str(PLIST_PATH)], check=True)
    click.echo("sniffblock stopped.")


@service.command("status")
def service_status():
    """Show whether the launchd service is running."""
    result = subprocess.run(
        ["launchctl", "list", PLIST_LABEL],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        click.echo("sniffblock: not installed (plist not loaded).")
        return
    # launchctl list output contains "PID" = <number> when running
    running = any(
        line.strip().startswith('"PID"') for line in result.stdout.splitlines()
    )
    click.echo(f"sniffblock: {'RUNNING' if running else 'installed, not running'}")
    click.echo(result.stdout.strip())


# ── Helpers ───────────────────────────────────────────────────────────────────


def _require_root():
    if os.geteuid() != 0:
        click.echo("This command requires sudo.", err=True)
        sys.exit(1)


def _install_bin_wrapper(python_bin: Path):
    wrapper = f"#!/bin/bash\nexec {python_bin} {PROJECT_DIR / 'sniffblock.py'} \"$@\"\n"
    SYMLINK_PATH.parent.mkdir(parents=True, exist_ok=True)
    if SYMLINK_PATH.exists() or SYMLINK_PATH.is_symlink():
        SYMLINK_PATH.unlink()
    SYMLINK_PATH.write_text(wrapper)
    SYMLINK_PATH.chmod(0o755)


def _set_local_dns(interface: str = "Wi-Fi") -> None:
    """Point macOS DNS to 127.0.0.1 (the local sinkhole)."""
    subprocess.run(["networksetup", "-setdnsservers", interface, "127.0.0.1"], check=True)
    click.echo(f"DNS → 127.0.0.1 on {interface}")


def _reset_dns(interface: str = "Wi-Fi") -> None:
    """Restore macOS DNS to DHCP default."""
    subprocess.run(["networksetup", "-setdnsservers", interface, "Empty"], check=True)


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
            str(v)[:w] if len(str(v)) > w else str(v) for v, w in zip(row, widths)
        )
        click.echo(fmt.format(*truncated))


if __name__ == "__main__":
    cli()
