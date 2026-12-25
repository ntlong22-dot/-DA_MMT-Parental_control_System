from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, Protocol

from .models import AgentEvent
from .windows_security import secure_agent_path

MAX_BATCH_EVENTS = 100
MAX_BATCH_BYTES = 255 * 1024


class Protector(Protocol):
    def protect(self, plaintext: bytes) -> bytes: ...

    def unprotect(self, ciphertext: bytes) -> bytes: ...


@dataclass(frozen=True)
class EventBatch:
    batch_id: str
    events: tuple[AgentEvent, ...]


class AgentStore:
    def __init__(
        self,
        path: str | Path,
        protector: Protector,
        *,
        secure_permissions: bool = True,
        allow_current_user: bool = False,
    ):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if secure_permissions:
            secure_agent_path(
                self.path.parent,
                directory=True,
                allow_current_user=allow_current_user,
            )
        self._protector = protector
        self._initialize()
        if secure_permissions:
            secure_agent_path(
                self.path,
                directory=False,
                allow_current_user=allow_current_user,
            )

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connect() as db:
            db.execute("PRAGMA journal_mode = WAL")
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS credentials (
                    key TEXT PRIMARY KEY,
                    ciphertext BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS policies (
                    version INTEGER PRIMARY KEY,
                    document TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS daily_usage (
                    local_date TEXT PRIMARY KEY,
                    used_sec INTEGER NOT NULL CHECK(used_sec >= 0)
                );
                CREATE TABLE IF NOT EXISTS daily_grants (
                    local_date TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    seconds INTEGER NOT NULL CHECK(seconds > 0),
                    PRIMARY KEY(local_date, command_id)
                );
                CREATE TABLE IF NOT EXISTS processed_commands (
                    command_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    batch_id TEXT,
                    payload TEXT NOT NULL,
                    FOREIGN KEY(batch_id) REFERENCES batches(batch_id)
                );
                CREATE TABLE IF NOT EXISTS batches (
                    batch_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                """
            )

    def set_secret(self, key: str, value: str) -> None:
        ciphertext = self._protector.protect(value.encode("utf-8"))
        with self._connect() as db:
            db.execute(
                "INSERT INTO credentials(key, ciphertext) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET ciphertext=excluded.ciphertext",
                (key, ciphertext),
            )

    def get_secret(self, key: str) -> str | None:
        with self._connect() as db:
            row = db.execute("SELECT ciphertext FROM credentials WHERE key=?", (key,)).fetchone()
        return self._protector.unprotect(row["ciphertext"]).decode("utf-8") if row else None

    def get_metadata(self, key: str) -> str | None:
        with self._connect() as db:
            row = db.execute("SELECT value FROM metadata WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None

    def set_metadata(self, key: str, value: str) -> None:
        with self._connect() as db:
            db.execute(
                "INSERT INTO metadata(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )

    def save_policy(self, version: int, document: dict) -> None:
        serialized = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        with self._connect() as db:
            highest_row = db.execute("SELECT MAX(version) AS version FROM policies").fetchone()
            highest = highest_row["version"]
            if highest is not None and version < highest:
                raise ValueError("policy version rollback rejected")
            if highest is not None and version == highest:
                existing = db.execute("SELECT document FROM policies WHERE version=?", (version,)).fetchone()
                if existing["document"] != serialized:
                    raise ValueError("conflicting policy document for existing version")
                return
            db.execute("INSERT INTO policies(version, document) VALUES(?, ?)", (version, serialized))

    def latest_policy(self) -> dict | None:
        with self._connect() as db:
            row = db.execute("SELECT document FROM policies ORDER BY version DESC LIMIT 1").fetchone()
        return json.loads(row["document"]) if row else None

    def usage_for_date(self, local_date: str) -> int:
        with self._connect() as db:
            row = db.execute(
                "SELECT used_sec FROM daily_usage WHERE local_date=?", (local_date,)
            ).fetchone()
        return row["used_sec"] if row else 0

    def add_usage_seconds(self, local_date: str, seconds: int) -> int:
        from datetime import date

        date.fromisoformat(local_date)
        if not isinstance(seconds, int) or isinstance(seconds, bool) or seconds < 0:
            raise ValueError("seconds must be a non-negative integer")
        with self._connect() as db:
            db.execute(
                "INSERT INTO daily_usage(local_date, used_sec) VALUES(?, ?) "
                "ON CONFLICT(local_date) DO UPDATE SET used_sec=used_sec + excluded.used_sec",
                (local_date, seconds),
            )
            row = db.execute(
                "SELECT used_sec FROM daily_usage WHERE local_date=?", (local_date,)
            ).fetchone()
        return row["used_sec"]

    def grant_time(self, local_date: str, command_id: str, seconds: int) -> int:
        from datetime import date

        date.fromisoformat(local_date)
        if not command_id or not isinstance(seconds, int) or isinstance(seconds, bool) or seconds <= 0:
            raise ValueError("command_id and positive integer seconds are required")
        with self._connect() as db:
            db.execute(
                "INSERT OR IGNORE INTO daily_grants(local_date, command_id, seconds) VALUES(?, ?, ?)",
                (local_date, command_id, seconds),
            )
            row = db.execute(
                "SELECT COALESCE(SUM(seconds), 0) AS seconds FROM daily_grants WHERE local_date=?",
                (local_date,),
            ).fetchone()
        return row["seconds"]

    def daily_grant_seconds(self, local_date: str) -> int:
        with self._connect() as db:
            row = db.execute(
                "SELECT COALESCE(SUM(seconds), 0) AS seconds FROM daily_grants WHERE local_date=?",
                (local_date,),
            ).fetchone()
        return row["seconds"]

    def command_status(self, command_id: str) -> str | None:
        with self._connect() as db:
            row = db.execute(
                "SELECT status FROM processed_commands WHERE command_id=?", (command_id,)
            ).fetchone()
        return row["status"] if row else None

    def record_command(self, command_id: str, status: str) -> None:
        if not command_id or status not in {"applied", "rejected", "expired", "failed"}:
            raise ValueError("invalid processed command")
        with self._connect() as db:
            db.execute(
                "INSERT INTO processed_commands(command_id, status) VALUES(?, ?) "
                "ON CONFLICT(command_id) DO NOTHING",
                (command_id, status),
            )

    def enqueue_event(self, event: AgentEvent) -> None:
        serialized = json.dumps(event.as_dict(), separators=(",", ":"), ensure_ascii=True)
        with self._connect() as db:
            db.execute("INSERT INTO events(payload) VALUES(?)", (serialized,))

    def next_batch(self) -> EventBatch | None:
        with self._connect() as db:
            existing = db.execute("SELECT batch_id FROM batches ORDER BY created_at LIMIT 1").fetchone()
            if existing:
                rows = db.execute(
                    "SELECT event_id, payload FROM events WHERE batch_id=? ORDER BY event_id",
                    (existing["batch_id"],),
                ).fetchall()
                return EventBatch(existing["batch_id"], tuple(_decode_event(row["payload"]) for row in rows))

            rows = db.execute(
                "SELECT event_id, payload FROM events WHERE batch_id IS NULL ORDER BY event_id LIMIT ?",
                (MAX_BATCH_EVENTS,),
            ).fetchall()
            if not rows:
                return None

            batch_id = str(uuid.uuid4())
            selected: list[sqlite3.Row] = []
            size = 0
            for row in rows:
                row_size = len(row["payload"].encode("utf-8"))
                if selected and size + row_size > MAX_BATCH_BYTES:
                    break
                if row_size > MAX_BATCH_BYTES:
                    raise ValueError("single event exceeds the API batch size limit")
                selected.append(row)
                size += row_size
            db.execute("INSERT INTO batches(batch_id) VALUES(?)", (batch_id,))
            db.executemany(
                "UPDATE events SET batch_id=? WHERE event_id=?",
                ((batch_id, row["event_id"]) for row in selected),
            )
            return EventBatch(batch_id, tuple(_decode_event(row["payload"]) for row in selected))

    def acknowledge_batch(self, batch_id: str) -> None:
        with self._connect() as db:
            db.execute("DELETE FROM events WHERE batch_id=?", (batch_id,))
            db.execute("DELETE FROM batches WHERE batch_id=?", (batch_id,))

    def purge_expired_events(self, now: datetime | None = None, retention_days: int = 90) -> int:
        if retention_days <= 0:
            raise ValueError("retention_days must be positive")
        current = now or datetime.now(timezone.utc)
        if current.utcoffset() is None:
            raise ValueError("current time must include a timezone")
        cutoff = current.astimezone(timezone.utc) - timedelta(days=retention_days)
        with self._connect() as db:
            rows = db.execute("SELECT event_id, payload FROM events").fetchall()
            expired_ids = []
            for row in rows:
                timestamp = datetime.fromisoformat(json.loads(row["payload"])["ts"].replace("Z", "+00:00"))
                if timestamp < cutoff:
                    expired_ids.append(row["event_id"])
            db.executemany("DELETE FROM events WHERE event_id=?", ((event_id,) for event_id in expired_ids))
            db.execute(
                "DELETE FROM batches WHERE NOT EXISTS "
                "(SELECT 1 FROM events WHERE events.batch_id=batches.batch_id)"
            )
        return len(expired_ids)


def _decode_event(serialized: str) -> AgentEvent:
    return AgentEvent(**json.loads(serialized))
