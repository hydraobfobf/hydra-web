"""SQLite storage for API keys and obfuscation job metadata.

Only metadata is stored for jobs: never the submitted script or the
obfuscated output.
"""

from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS api_keys (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL,
    key_hash     TEXT NOT NULL UNIQUE,
    key_prefix   TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at   TEXT
);

CREATE TABLE IF NOT EXISTS obfuscation_jobs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    api_key_id    INTEGER NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
    script_sha256 TEXT NOT NULL,
    script_bytes  INTEGER NOT NULL,
    output_bytes  INTEGER NOT NULL,
    duration_ms   INTEGER NOT NULL,
    status        TEXT NOT NULL,
    created_at    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_jobs_api_key ON obfuscation_jobs(api_key_id);
"""


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Database:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        with self.conn:
            self.conn.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(str(self.path), timeout=10, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=NORMAL")
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=10000")
        return connection

    @property
    def conn(self) -> sqlite3.Connection:
        connection = getattr(self._local, "connection", None)
        if connection is None:
            connection = self._local.connection = self._connect()
        return connection

    # -- API keys ---------------------------------------------------------

    def create_api_key(self, name: str, key_hash: str, key_prefix: str) -> sqlite3.Row:
        cursor = self.conn.execute(
            "INSERT INTO api_keys (name, key_hash, key_prefix, created_at) "
            "VALUES (?, ?, ?, ?)",
            (name, key_hash, key_prefix, _utcnow()),
        )
        row = self.get_api_key(cursor.lastrowid)
        assert row is not None
        return row

    def get_api_key(self, key_id: int) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM api_keys WHERE id = ?", (key_id,)
        ).fetchone()

    def find_active_key(self, key_hash: str) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL",
            (key_hash,),
        ).fetchone()

    def touch_api_key(self, key_id: int) -> None:
        self.conn.execute(
            "UPDATE api_keys SET last_used_at = ? WHERE id = ?",
            (_utcnow(), key_id),
        )

    def list_api_keys(self) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT id, name, key_prefix, created_at, last_used_at, revoked_at "
            "FROM api_keys ORDER BY id DESC"
        ).fetchall()

    def revoke_api_key(self, key_id: int) -> bool:
        cursor = self.conn.execute(
            "UPDATE api_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            (_utcnow(), key_id),
        )
        return cursor.rowcount > 0

    # -- Jobs -------------------------------------------------------------

    def record_job(
        self,
        api_key_id: int,
        script_sha256: str,
        script_bytes: int,
        output_bytes: int,
        duration_ms: int,
        status: str,
    ) -> int:
        cursor = self.conn.execute(
            "INSERT INTO obfuscation_jobs "
            "(api_key_id, script_sha256, script_bytes, output_bytes, duration_ms, status, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                api_key_id,
                script_sha256,
                script_bytes,
                output_bytes,
                duration_ms,
                status,
                _utcnow(),
            ),
        )
        return int(cursor.lastrowid)
