"""SQLite WAL ledger for the single-process local traffic prototype."""

from __future__ import annotations

import copy
import json
import os
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any


def _encode(data: dict[str, Any]) -> str:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"))


def _partition(ledger: dict) -> tuple[dict, dict, dict]:
    metadata = dict(ledger)
    users = metadata.pop("users")
    runtime = metadata.get("runtimeCounters")
    rows = {}
    if isinstance(runtime, dict) and "rows" in runtime:
        rows = runtime["rows"]
        metadata["runtimeCounters"] = {**runtime, "rows": {}}
    return metadata, users, rows


def _assemble(metadata: dict, users: dict, rows: dict) -> dict:
    ledger = {**metadata, "users": users}
    runtime = metadata.get("runtimeCounters")
    if isinstance(runtime, dict) and "rows" in runtime:
        ledger["runtimeCounters"] = {**runtime, "rows": rows}
    elif rows:
        raise OSError("sqlite_traffic_baselines_without_runtime_state")
    return ledger


def _row_changes(previous: dict, incoming: dict) -> tuple[dict, dict, list]:
    committed = {}
    upserts = {}
    for key, data in incoming.items():
        old = previous.get(key)
        if old is not None and data == old:
            committed[key] = old
        else:
            committed[key] = upserts[key] = copy.deepcopy(data)
    deletes = sorted(previous.keys() - incoming.keys())
    return committed, upserts, deletes


class SQLiteTrafficLedger:
    """Persist usage and counter baselines together, publishing only committed state."""

    def __init__(self, path: Path):
        self.path = path.resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            descriptor = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(descriptor)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.path, timeout=5, isolation_level=None,
                                   check_same_thread=False)
        try:
            if self._db.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                raise OSError("sqlite_traffic_wal_unavailable")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.executescript("""
                CREATE TABLE IF NOT EXISTS traffic_metadata (
                    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                    generation TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    data TEXT
                );
                CREATE TABLE IF NOT EXISTS traffic_users (
                    key TEXT PRIMARY KEY, data TEXT NOT NULL
                ) WITHOUT ROWID;
                CREATE TABLE IF NOT EXISTS traffic_baselines (
                    key TEXT PRIMARY KEY, data TEXT NOT NULL
                ) WITHOUT ROWID;
            """)
            self._db.execute(
                "INSERT OR IGNORE INTO traffic_metadata VALUES(1, ?, 0, NULL)", (uuid.uuid4().hex,)
            )
            self._db.execute("BEGIN")
            generation, revision, raw = self._db.execute(
                "SELECT generation, revision, data FROM traffic_metadata WHERE singleton=1"
            ).fetchone()
            ledger = None
            if raw is not None:
                users = {key: json.loads(value) for key, value in
                         self._db.execute("SELECT key, data FROM traffic_users")}
                baselines = {key: json.loads(value) for key, value in
                             self._db.execute("SELECT key, data FROM traffic_baselines")}
                ledger = _assemble(json.loads(raw), users, baselines)
            self._db.commit()
        except (OSError, sqlite3.Error, ValueError) as error:
            self._db.close()
            raise OSError("sqlite_traffic_open_failed") from error
        self._current = (str(self.path), revision or None, generation), ledger

    def version(self) -> tuple:
        return self._current[0]

    def read(self) -> dict | None:
        # Published state is never mutated. Readers can copy it during a commit.
        return copy.deepcopy(self._current[1])

    def write(self, ledger: dict) -> tuple:
        if ledger.get("connections"):
            raise ValueError("sqlite_traffic_requires_in_memory_connections")
        with self._lock:
            version, previous = self._current
            metadata, users, baselines = _partition(ledger)
            _, old_users, old_baselines = _partition(previous or {"users": {}})
            new_users, user_upserts, user_deletes = _row_changes(old_users, users)
            new_baselines, baseline_upserts, baseline_deletes = _row_changes(old_baselines, baselines)
            frozen = _assemble(copy.deepcopy(metadata), new_users, new_baselines)
            user_rows = [(key, _encode(data)) for key, data in user_upserts.items()]
            baseline_rows = [(key, _encode(data)) for key, data in baseline_upserts.items()]
            path, revision, generation = version
            revision = revision or 0
            try:
                self._db.execute("BEGIN IMMEDIATE")
                cursor = self._db.execute("""
                    UPDATE traffic_metadata SET revision = ?, data = ?
                    WHERE singleton = 1 AND revision = ? AND generation = ?
                """, (revision + 1, _encode(metadata), revision, generation))
                if cursor.rowcount != 1:
                    raise OSError("sqlite_traffic_revision_changed")
                self._db.executemany("DELETE FROM traffic_users WHERE key = ?", ((key,) for key in user_deletes))
                self._db.executemany("""
                    INSERT INTO traffic_users VALUES (?, ?)
                    ON CONFLICT(key) DO UPDATE SET data = excluded.data
                """, user_rows)
                self._db.executemany("DELETE FROM traffic_baselines WHERE key = ?", ((key,) for key in baseline_deletes))
                self._db.executemany("""
                    INSERT INTO traffic_baselines VALUES (?, ?)
                    ON CONFLICT(key) DO UPDATE SET data = excluded.data
                """, baseline_rows)
                self._db.commit()
            except BaseException as error:
                self._db.rollback()
                if isinstance(error, sqlite3.Error):
                    raise OSError("sqlite_traffic_commit_failed") from error
                raise
            self._current = (path, revision + 1, generation), frozen
            return self._current[0]

    def checkpoint(self) -> None:
        with self._lock:
            busy, _, _ = self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            if busy:
                raise OSError("sqlite_traffic_checkpoint_busy")

    def close(self) -> None:
        with self._lock:
            self._db.close()
