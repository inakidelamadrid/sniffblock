import socket
import sys
import threading
import time
from ipaddress import IPv4Network

from scapy.layers.l2 import ARP, Ether  # type: ignore[import-untyped]
from scapy.sendrecv import srp  # type: ignore[import-untyped]

from src import database

# OUI vendor hints: maps first 3 MAC octets → friendly vendor name.
# After first scan, look up any unknown prefixes at https://maclookup.app
_OUI_VENDORS: dict[str, str] = {
    # Apple (MacBooks + iPad — Apple has many registered prefixes)
    "A4:C3:F0": "Apple",
    "F0:18:98": "Apple",
    "AC:DE:48": "Apple",
    "28:CF:E9": "Apple",
    "3C:22:FB": "Apple",
    "A8:51:AB": "Apple",
    "F4:F1:5A": "Apple",
    "8C:85:90": "Apple",
    "38:C9:86": "Apple",
    "70:EC:E4": "Apple",
    "14:7D:DA": "Apple",
    "48:43:DD": "Apple",
    "F8:FF:C2": "Apple",
    "DC:2B:2A": "Apple",
    "3C:15:C2": "Apple",
    "04:D3:B0": "Apple",
    # Samsung (Galaxy phone)
    "B4:F6:1C": "Samsung",
    "FC:61:98": "Samsung",
    "8C:77:12": "Samsung",
    "A0:82:1F": "Samsung",
    "CC:07:AB": "Samsung",
    "14:49:BC": "Samsung",
    "50:01:BB": "Samsung",
    # Amazon Echo
    "E8:4C:4A": "Amazon Echo",
    "CC:08:8D": "Amazon Echo",
    "FC:A6:67": "Amazon Echo",
    "84:D6:D0": "Amazon Echo",
    "44:65:0D": "Amazon Echo",
    "A4:08:F5": "Amazon Echo",
    "68:37:E9": "Amazon Echo",
    # TP-Link router
    "50:C7:BF": "TP-Link",
    "C4:E9:84": "TP-Link",
    "98:DA:C4": "TP-Link",
    "54:AF:97": "TP-Link",
    "14:EB:B6": "TP-Link",
    "B0:95:75": "TP-Link",
    "EC:08:6B": "TP-Link",
    "F8:D1:11": "TP-Link",
    "AC:84:C6": "TP-Link",
}


def _get_vendor(mac: str) -> str | None:
    prefix = mac.upper()[:8]
    return _OUI_VENDORS.get(prefix)


def _get_hostname(ip: str) -> str | None:
    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(1.0)
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.timeout, OSError):
        return None
    finally:
        socket.setdefaulttimeout(old)


def _get_subnet(iface: str) -> str:
    import netifaces  # type: ignore[import-untyped]

    addrs = netifaces.ifaddresses(iface).get(netifaces.AF_INET, [{}])[0]
    ip = addrs.get("addr", "")
    mask = addrs.get("netmask", "255.255.255.0")
    return str(IPv4Network(f"{ip}/{mask}", strict=False))


def scan_once(iface: str = "en0") -> list[dict]:
    """Send ARP broadcast and return [{mac, ip, hostname, vendor}]. Requires root."""
    subnet = _get_subnet(iface)
    pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)
    answered, _ = srp(pkt, timeout=2, iface=iface, verbose=False)
    devices = []
    for _, rcv in answered:
        mac = rcv.hwsrc
        ip = rcv.psrc
        devices.append(
            {
                "mac": mac,
                "ip": ip,
                "hostname": _get_hostname(ip),
                "vendor": _get_vendor(mac),
            }
        )
    return devices


class ScannerThread:
    def __init__(self, interval: int = 60, iface: str = "en0") -> None:
        self.interval = interval
        self.iface = iface
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self.running = False

    def start(self) -> bool:
        with self._lock:
            if self.running:
                return False
            self.running = True
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()
            print(f"Scanner started (interval={self.interval}s, iface={self.iface})")
            return True

    def stop(self) -> bool:
        with self._lock:
            if not self.running:
                return False
            self.running = False
            print("Scanner stopped.")
            return True

    def is_running(self) -> bool:
        return self.running

    def _loop(self) -> None:
        while self.running:
            try:
                devices = scan_once(self.iface)
                for d in devices:
                    database.upsert_device(
                        d["mac"], d["ip"], d["hostname"], d["vendor"]
                    )
                print(f"Scanner: found {len(devices)} device(s)")
            except Exception as e:
                print(f"Scanner error: {e}", file=sys.stderr)
            for _ in range(self.interval):
                if not self.running:
                    break
                time.sleep(1)
