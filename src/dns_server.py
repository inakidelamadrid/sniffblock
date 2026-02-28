import socket
import threading

import dnslib  # type: ignore[import-untyped]
import dnslib.server  # type: ignore[import-untyped]

from src import database
from src.blocklist import BlocklistManager


def get_local_ip() -> str:
    """Returns the machine's primary LAN IP address."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


def _forward_to_upstream(
    request: dnslib.DNSRecord, upstream_ip: str = "8.8.8.8"
) -> dnslib.DNSRecord:
    """Forwards a DNS query to an upstream resolver and returns its response."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3)
        sock.sendto(request.pack(), (upstream_ip, 53))
        data, _ = sock.recvfrom(4096)
        sock.close()
        return dnslib.DNSRecord.parse(data)
    except OSError:
        reply = request.reply()
        reply.header.rcode = dnslib.RCODE.SERVFAIL
        return reply


class BlockingResolver(dnslib.server.BaseResolver):
    """
    A DNS resolver that blocks domains in a blocklist and forwards others to an upstream resolver.
    """

    def __init__(
        self, blocklist: BlocklistManager, local_ip: str, upstream: str = "8.8.8.8"
    ) -> None:
        self.blocklist = blocklist
        self.local_ip = local_ip
        self.upstream = upstream

    def resolve(self, request: dnslib.DNSRecord, handler) -> dnslib.DNSRecord:
        """Resolves a DNS query, blocking if the domain is in the blocklist or forwarding otherwise."""
        qname = str(request.q.qname).rstrip(".")
        qtype = request.q.qtype

        if self.blocklist.is_blocked(qname):
            reply = request.reply()
            if qtype in (dnslib.QTYPE.A, dnslib.QTYPE.ANY):
                reply.add_answer(
                    dnslib.RR(
                        qname,
                        dnslib.QTYPE.A,
                        rdata=dnslib.A(self.local_ip),
                        ttl=10,
                    )
                )
            try:
                source_ip = handler.client_address[0]
            except (AttributeError, IndexError):
                source_ip = "unknown"
            database.add_blocked_query(qname, source_ip)
            return reply

        return _forward_to_upstream(request, self.upstream)


class DNSServerThread:
    """Manages the DNS server in a separate thread, allowing it to be started and stopped gracefully."""

    def __init__(self, blocklist: BlocklistManager, port: int = 53) -> None:
        self.blocklist = blocklist
        self.port = port
        self._server: dnslib.server.DNSServer | None = None
        self._lock = threading.Lock()
        self.running = False

    def start(self) -> bool:
        """Start the DNS server. Returns False if already running."""
        with self._lock:
            if self.running:
                return False
            local_ip = get_local_ip()
            resolver = BlockingResolver(self.blocklist, local_ip)
            self._server = dnslib.server.DNSServer(
                resolver,
                port=self.port,
                address="0.0.0.0",
            )
            self._server.start_thread()
            self.running = True
            print(
                f"DNS server started on 0.0.0.0:{self.port} (sinkhole IP: {local_ip})"
            )
            return True

    def stop(self) -> bool:
        """Stop the DNS server. Returns False if not running."""
        with self._lock:
            if not self.running:
                return False
            if self._server:
                self._server.stop()
                self._server = None
            self.running = False
            print("DNS server stopped.")
            return True

    def is_running(self) -> bool:
        """Check if the DNS server is currently running."""
        return self.running
