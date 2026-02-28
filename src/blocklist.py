import threading
from pathlib import Path

from src import database


class BlocklistManager:
    """
    Maintains an in-memory set of blocked domains for fast lookups.
    Writes go through the database layer; the in-memory set is rebuilt after each change.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._blocked: set[str] = set()
        self._load()

    def _load(self) -> None:
        domains = database.get_all_enabled_domains()
        with self._lock:
            self._blocked = set(domains)

    def is_blocked(self, domain: str) -> bool:
        """
        Hot path — called on every DNS query.
        Checks exact match first, then strips labels from the left until a match
        is found or the domain is exhausted.

        Example: "www.ads.example.com" checks:
            "www.ads.example.com" → "ads.example.com" → "example.com"
        """
        domain = domain.lower().rstrip(".")
        with self._lock:
            parts = domain.split(".")
            for i in range(len(parts) - 1):
                candidate = ".".join(parts[i:])
                if candidate in self._blocked:
                    return True
        return False

    def add(self, domain: str, category: str = "custom") -> bool:
        """Returns False if the domain already exists."""
        domain = domain.lower().strip()
        result = database.add_domain_to_blocklist(domain, category)
        if result:
            self._load()
        return result

    def remove(self, domain: str) -> bool:
        """Returns False if the domain was not found."""
        domain = domain.lower().strip()
        result = database.remove_domain_from_blocklist(domain)
        if result:
            self._load()
        return result

    def seed_from_files(self, directory: str) -> None:
        """Load malware.txt and adult.txt from the given directory into the DB."""
        base = Path(directory)
        seed_files = [
            (base / "malware.txt", "malware"),
            (base / "adult.txt", "adult"),
        ]
        for filepath, category in seed_files:
            if filepath.exists():
                count = database.seed_from_file(str(filepath), category)
                if count:
                    print(f"  Seeded {count} domains from {filepath.name} ({category})")
        self._load()
