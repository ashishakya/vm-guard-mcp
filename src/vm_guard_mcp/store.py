"""Keeps sign-ins in a small SQLite file, so that people stay signed in after a restart."""

import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any


class Store:
    """JSON values by kind and secret key. Only a hash of each key is stored.

    Values with the same group can be deleted together. Expired values are never returned.
    """

    def __init__(self, path: Path) -> None:
        # Created first, so that the file is never readable by other users.
        os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        self._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS items (kind TEXT, key TEXT, value TEXT, expires REAL, grp TEXT, "
            "PRIMARY KEY (kind, key))"
        )

    def put(self, kind: str, key: str, value: dict[str, Any], lifetime: float | None, group: str = "") -> None:
        now = time.time()
        self._db.execute("DELETE FROM items WHERE expires < ?", (now,))
        expires = None if lifetime is None else now + lifetime
        self._db.execute(
            "INSERT OR REPLACE INTO items VALUES (?, ?, ?, ?, ?)", (kind, _hash(key), json.dumps(value), expires, group)
        )

    def get(self, kind: str, key: str) -> dict[str, Any] | None:
        row = self._db.execute(
            "SELECT value FROM items WHERE kind = ? AND key = ? AND (expires IS NULL OR expires >= ?)",
            (kind, _hash(key), time.time()),
        ).fetchone()
        return json.loads(row[0]) if row else None

    def take(self, kind: str, key: str) -> dict[str, Any] | None:
        """Get and delete, for values that may be used only once."""
        value = self.get(kind, key)
        deleted = self._db.execute("DELETE FROM items WHERE kind = ? AND key = ?", (kind, _hash(key))).rowcount
        return value if deleted else None

    def expire_within(self, kind: str, key: str, seconds: float) -> None:
        self._db.execute(
            "UPDATE items SET expires = min(expires, ?) WHERE kind = ? AND key = ?",
            (time.time() + seconds, kind, _hash(key)),
        )

    def keep_newest(self, kind: str, count: int) -> None:
        """Limit the number of values that can expire."""
        self._db.execute(
            "DELETE FROM items WHERE kind = ?1 AND expires IS NOT NULL AND rowid NOT IN "
            "(SELECT rowid FROM items WHERE kind = ?1 AND expires IS NOT NULL ORDER BY expires DESC LIMIT ?2)",
            (kind, count),
        )

    def delete_group(self, group: str) -> None:
        self._db.execute("DELETE FROM items WHERE grp = ?", (group,))


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()
