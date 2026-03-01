from flask import Flask, render_template, request, jsonify

from src import database
from src.dns_server import DNSServerThread

app = Flask(__name__, template_folder="templates", static_folder="static")

# Injected before app.run() via set_dns_server()
_dns_server: DNSServerThread | None = None


def set_dns_server(dns: DNSServerThread) -> None:
    global _dns_server
    _dns_server = dns


# ── Page routes ────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    running = _dns_server.is_running() if _dns_server else False
    recent = database.get_recent_blocked_queries(10)
    total = len(database.get_recent_blocked_queries(10000))
    return render_template("index.html", running=running, recent=recent, total=total)


@app.route("/blocklist")
def blocklist_page():
    domains = database.get_all_blocklist_domains()
    return render_template("blocklist.html", domains=domains)


@app.route("/logs")
def logs_page():
    queries = database.get_recent_blocked_queries(200)
    return render_template("logs.html", queries=queries)


@app.route("/devices")
def devices_page():
    devices = database.get_all_devices()
    scanner = app.config.get("SCANNER")
    scanner_running = scanner.is_running() if scanner else False
    return render_template("devices.html", devices=devices, scanner_running=scanner_running)


# ── DNS control API ────────────────────────────────────────────────────────────

@app.route("/api/dns/start", methods=["POST"])
def api_dns_start():
    if not _dns_server:
        return jsonify({"error": "DNS server not configured"}), 500
    if _dns_server.start():
        return jsonify({"status": "started"})
    return jsonify({"error": "already running"}), 409


@app.route("/api/dns/stop", methods=["POST"])
def api_dns_stop():
    if not _dns_server:
        return jsonify({"error": "DNS server not configured"}), 500
    if _dns_server.stop():
        return jsonify({"status": "stopped"})
    return jsonify({"error": "not running"}), 409


@app.route("/api/dns/status")
def api_dns_status():
    running = _dns_server.is_running() if _dns_server else False
    return jsonify({"running": running})


# ── Blocklist API ──────────────────────────────────────────────────────────────

@app.route("/api/blocklist", methods=["POST"])
def api_blocklist_add():
    data = request.get_json(silent=True) or {}
    domain = (data.get("domain") or "").strip()
    category = (data.get("category") or "custom").strip()

    if not domain:
        return jsonify({"error": "domain is required"}), 400
    if category not in ("malware", "adult", "custom"):
        category = "custom"

    # Access blocklist manager from the app context (set via add_blocklist_manager)
    bl = app.config.get("BLOCKLIST_MANAGER")
    if bl:
        added = bl.add(domain, category)
    else:
        added = database.add_domain_to_blocklist(domain, category)

    if added:
        return jsonify({"added": True, "domain": domain, "category": category})
    return jsonify({"error": "duplicate", "domain": domain}), 409


@app.route("/api/blocklist/<path:domain>", methods=["DELETE"])
def api_blocklist_remove(domain: str):
    bl = app.config.get("BLOCKLIST_MANAGER")
    if bl:
        removed = bl.remove(domain)
    else:
        removed = database.remove_domain_from_blocklist(domain)

    if removed:
        return jsonify({"removed": True, "domain": domain})
    return jsonify({"error": "not found", "domain": domain}), 404


# ── Devices API ────────────────────────────────────────────────────────────────

@app.route("/api/devices/<path:mac>/authorize", methods=["POST"])
def api_device_authorize(mac: str):
    updated = database.set_device_authorized(mac, True)
    if updated:
        return jsonify({"authorized": True, "mac": mac})
    return jsonify({"error": "not found", "mac": mac}), 404


@app.route("/api/devices/<path:mac>/unauthorize", methods=["POST"])
def api_device_unauthorize(mac: str):
    updated = database.set_device_authorized(mac, False)
    if updated:
        return jsonify({"authorized": False, "mac": mac})
    return jsonify({"error": "not found", "mac": mac}), 404


# ── Blocked page catch-all ─────────────────────────────────────────────────────

@app.errorhandler(404)
def blocked_page(e):
    """
    All HTTP requests arriving here that don't match a known route come from
    browsers following the DNS sinkhole — the blocked domain resolved to our IP.
    We render blocked.html so the user sees a helpful page instead of an error.
    """
    blocked_domain = request.host.split(":")[0]  # strip port if present
    return render_template("blocked.html", blocked_domain=blocked_domain), 200
