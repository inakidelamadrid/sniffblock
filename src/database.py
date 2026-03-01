import sqlite3
import threading
from pathlib import Path

DB_PATH = Path(__file__).parent.parent / "wifi_blocker.db"

_write_lock = threading.Lock()


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _connect() as conn:
        conn.executescript("""
            PRAGMA journal_mode=WAL;

            CREATE TABLE IF NOT EXISTS dns_queries (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
                domain      TEXT NOT NULL,
                source_ip   TEXT NOT NULL,
                was_blocked INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS blocklist (
                domain    TEXT PRIMARY KEY,
                category  TEXT NOT NULL DEFAULT 'custom',
                added_at  TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
                enabled   INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS devices (
                mac        TEXT PRIMARY KEY,
                ip         TEXT NOT NULL,
                hostname   TEXT,
                vendor     TEXT,
                first_seen TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                last_seen  TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                authorized INTEGER NOT NULL DEFAULT 1
            );

            CREATE INDEX IF NOT EXISTS idx_queries_timestamp ON dns_queries(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_queries_domain    ON dns_queries(domain);
            CREATE INDEX IF NOT EXISTS idx_devices_ip        ON devices(ip);
        """)


def add_blocked_query(domain: str, source_ip: str) -> None:
    with _write_lock:
        with _connect() as conn:
            conn.execute(
                "INSERT INTO dns_queries (domain, source_ip) VALUES (?, ?)",
                (domain, source_ip),
            )


def get_recent_blocked_queries(limit: int = 200) -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT timestamp, domain, source_ip FROM dns_queries "
            "ORDER BY timestamp DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def add_domain_to_blocklist(domain: str, category: str = "custom") -> bool:
    """Returns False if the domain already exists."""
    with _write_lock:
        with _connect() as conn:
            try:
                conn.execute(
                    "INSERT INTO blocklist (domain, category) VALUES (?, ?)",
                    (domain.lower().strip(), category),
                )
            except sqlite3.IntegrityError:
                return False
    return True


def remove_domain_from_blocklist(domain: str) -> bool:
    """Returns False if the domain was not found."""
    with _write_lock:
        with _connect() as conn:
            cur = conn.execute(
                "DELETE FROM blocklist WHERE domain = ?",
                (domain.lower().strip(),),
            )
    return cur.rowcount > 0


def get_all_blocklist_domains() -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT domain, category, added_at, enabled FROM blocklist ORDER BY added_at DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def get_all_enabled_domains() -> list[str]:
    """Returns all enabled domains as a plain list — used to build the in-memory set."""
    with _connect() as conn:
        rows = conn.execute(
            "SELECT domain FROM blocklist WHERE enabled = 1"
        ).fetchall()
    return [r["domain"] for r in rows]


def upsert_device(mac: str, ip: str, hostname: str | None, vendor: str | None) -> None:
    """Insert a new device or update ip/hostname/vendor/last_seen for an existing one.
    Preserves first_seen and authorized on update."""
    with _write_lock:
        with _connect() as conn:
            conn.execute(
                """
                INSERT INTO devices (mac, ip, hostname, vendor)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(mac) DO UPDATE SET
                    ip        = excluded.ip,
                    hostname  = excluded.hostname,
                    vendor    = excluded.vendor,
                    last_seen = datetime('now','localtime')
                """,
                (mac.upper(), ip, hostname, vendor),
            )


def get_all_devices() -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT mac, ip, hostname, vendor, first_seen, last_seen, authorized "
            "FROM devices ORDER BY last_seen DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def set_device_authorized(mac: str, authorized: bool) -> bool:
    """Returns False if the MAC was not found."""
    with _write_lock:
        with _connect() as conn:
            cur = conn.execute(
                "UPDATE devices SET authorized = ? WHERE mac = ?",
                (int(authorized), mac.upper()),
            )
    return cur.rowcount > 0


def seed_from_file(filepath: str, category: str) -> int:
    """
    Parses a hosts-format file and inserts domains into the blocklist.
    Accepts lines like:
        0.0.0.0 example.com
        example.com
        # comment lines are skipped
    Returns the number of newly inserted domains.
    """
    inserted = 0
    with open(filepath, encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            domain = parts[-1].lower()
            if add_domain_to_blocklist(domain, category):
                inserted += 1
    return inserted
