"""
HTTP (port 80) + HTTPS (port 443) servers that intercept browser requests
arriving via the DNS sinkhole and render blocked.html.

Flask (dashboard) stays on port 8080. This module owns ports 80 and 443 so
the browser sees the custom blocked page instead of ERR_CONNECTION_REFUSED.

For HTTPS, a self-signed cert is generated on first run and stored at
/etc/sniffblock/tls/. Chrome will show a cert warning — that is expected and
is the signal to the user that the site is blocked. For non-HSTS sites, users
can click "Advanced → Proceed" to see the full custom blocked page.
"""

import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

_TEMPLATE_DIR = Path(__file__).parent / "templates"
_jinja_env = Environment(loader=FileSystemLoader(str(_TEMPLATE_DIR)), autoescape=True)

_TLS_DIR = Path("/etc/sniffblock/tls")
_CERT_FILE = _TLS_DIR / "cert.pem"
_KEY_FILE = _TLS_DIR / "key.pem"


def _ensure_cert() -> tuple[Path, Path]:
    """Generate a self-signed cert + key if they don't already exist."""
    if _CERT_FILE.exists() and _KEY_FILE.exists():
        return _CERT_FILE, _KEY_FILE
    _TLS_DIR.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(_KEY_FILE),
            "-out", str(_CERT_FILE),
            "-days", "3650", "-nodes",
            "-subj", "/CN=sniffblock",
        ],
        check=True,
        capture_output=True,
    )
    _KEY_FILE.chmod(0o600)
    return _CERT_FILE, _KEY_FILE


class _BlockedPageHandler(BaseHTTPRequestHandler):
    def _serve(self):
        host = self.headers.get("Host", "").split(":")[0]
        body = _jinja_env.get_template("blocked.html").render(blocked_domain=host).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _serve
    do_POST = _serve

    def log_message(self, format, *args):
        pass  # suppress access logs


class BlockedPageServer:
    """Serves blocked.html on HTTP (port 80) and HTTPS (port 443) in daemon threads."""

    def __init__(self, http_port: int = 80, https_port: int = 443):
        self._http_server = HTTPServer(("0.0.0.0", http_port), _BlockedPageHandler)
        self._http_thread = threading.Thread(
            target=self._http_server.serve_forever, daemon=True
        )

        self._https_server = None
        self._https_thread = None
        try:
            cert, key = _ensure_cert()
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(cert), str(key))
            self._https_server = HTTPServer(("0.0.0.0", https_port), _BlockedPageHandler)
            self._https_server.socket = ctx.wrap_socket(
                self._https_server.socket, server_side=True
            )
            self._https_thread = threading.Thread(
                target=self._https_server.serve_forever, daemon=True
            )
        except Exception as e:
            print(f"Warning: HTTPS blocked page server failed to start: {e}", file=sys.stderr)

    def start(self) -> None:
        self._http_thread.start()
        if self._https_thread:
            self._https_thread.start()

    def stop(self) -> None:
        self._http_server.shutdown()
        if self._https_server:
            self._https_server.shutdown()
