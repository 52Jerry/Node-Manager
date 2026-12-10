"""Checksummed append ledger for the single-writer local traffic prototype."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import struct
import tempfile
import threading
import uuid
from pathlib import Path

from .traffic_ledger import _assemble, _encode, _partition, _row_changes


_HEADER = struct.Struct(">II32s")
_MAX_RECORD_BYTES = 128 * 1024 * 1024
_SIZE_MASK = 0xFFFFFFFF


def _write_and_sync(handle, frame: bytes) -> None:
    if handle.write(frame) != len(frame):
        raise OSError("traffic_journal_short_write")
    handle.flush()
    os.fsync(handle.fileno())


def _frame(record: dict) -> bytes:
    payload = _encode(record).encode("utf-8")
    if len(payload) > _MAX_RECORD_BYTES:
        raise ValueError("traffic_journal_record_too_large")
    size = len(payload)
    return _HEADER.pack(size, size ^ _SIZE_MASK, hashlib.sha256(payload).digest()) + payload


def _signature(stat: os.stat_result) -> tuple:
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns


def _sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _replace_durably(source: Path, target: Path) -> None:
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        move = ctypes.WinDLL("kernel32", use_last_error=True).MoveFileExW
        move.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        move.restype = wintypes.BOOL
        replace_existing, write_through = 0x1, 0x8
        if not move(str(source), str(target), replace_existing | write_through):
            raise ctypes.WinError(ctypes.get_last_error())
    else:
        os.replace(source, target)
        _sync_directory(target.parent)


class AppendTrafficLedger:
    """Commit usage and baselines in one frame, then publish the durable state."""

    def __init__(self, path: Path, *, compact_after_bytes: int = 16 * 1024 * 1024,
                 compact_after_commits: int = 32):
        if compact_after_bytes < 1 or compact_after_commits < 1:
            raise ValueError("traffic_journal_invalid_compaction_limits")
        self.path = path.resolve()
        missing = []
        for parent in self.path.parents:
            if parent.exists():
                break
            missing.append(parent)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name != "nt":
            for parent in reversed(missing):
                _sync_directory(parent.parent)
        self._lock = threading.Lock()
        self._compact_after_bytes = compact_after_bytes
        self._compact_after_commits = compact_after_commits
        self._file_signature = None
        self._end = 0
        self._delta_bytes = 0
        self._delta_commits = 0
        self._failed = False
        self._closed = False
        self._current = (str(self.path), None, uuid.uuid4().hex), None
        if self.path.exists():
            self._replay()

    def _replay(self) -> None:
        revision = None
        try:
            with self.path.open("r+b") as handle:
                end = os.fstat(handle.fileno()).st_size
                while handle.tell() < end:
                    header = handle.read(_HEADER.size)
                    if len(header) < _HEADER.size:
                        break
                    size, size_check, checksum = _HEADER.unpack(header)
                    if size ^ _SIZE_MASK != size_check or not 0 < size <= _MAX_RECORD_BYTES:
                        raise OSError("traffic_journal_invalid_record_size")
                    if end - handle.tell() < size:
                        break
                    payload = handle.read(size)
                    if hashlib.sha256(payload).digest() != checksum:
                        raise OSError("traffic_journal_checksum_mismatch")
                    record = json.loads(payload)
                    if revision is None:
                        if record["kind"] != "checkpoint" or type(record["revision"]) is not int:
                            raise OSError("traffic_journal_invalid_checkpoint")
                        generation = record["generation"]
                        if not isinstance(generation, str) or record["revision"] < 1:
                            raise OSError("traffic_journal_invalid_checkpoint")
                        metadata, users, baselines = _partition(record["ledger"])
                    else:
                        if (record["kind"] != "delta" or type(record["revision"]) is not int
                                or record["revision"] != revision + 1):
                            raise OSError("traffic_journal_revision_gap")
                        for key in record["delete_users"]:
                            del users[key]
                        for key in record["delete_baselines"]:
                            del baselines[key]
                        users.update(record["users"])
                        baselines.update(record["baselines"])
                        metadata = record["metadata"]
                        self._delta_bytes += _HEADER.size + size
                        self._delta_commits += 1
                    revision = record["revision"]
                    self._end = handle.tell()
                if revision is None:
                    raise OSError("traffic_journal_missing_checkpoint")
                if self._end != end:
                    handle.truncate(self._end)
                    handle.flush()
                    os.fsync(handle.fileno())
        except (ValueError, TypeError, KeyError) as error:
            raise OSError("traffic_journal_invalid_record") from error
        self._file_signature = _signature(self.path.stat())
        self._current = (str(self.path), revision, generation), _assemble(metadata, users, baselines)

    def version(self) -> tuple:
        return self._current[0]

    def read(self) -> dict | None:
        return copy.deepcopy(self._current[1])

    def _check_writable(self) -> None:
        if self._failed or self._closed:
            raise OSError("traffic_journal_reopen_required")

    def _checkpoint(self, state: dict, revision: int, generation: str) -> None:
        frame = _frame({"kind": "checkpoint", "revision": revision,
                        "generation": generation, "ledger": state})
        if self.path.exists():
            if _signature(self.path.stat()) != self._file_signature:
                raise OSError("traffic_journal_file_changed")
        elif self._file_signature is not None:
            raise OSError("traffic_journal_file_changed")
        fd, name = tempfile.mkstemp(prefix=self.path.name + ".", dir=self.path.parent)
        temporary = Path(name)
        try:
            with os.fdopen(fd, "wb") as handle:
                _write_and_sync(handle, frame)
            try:
                _replace_durably(temporary, self.path)
                self._file_signature = _signature(self.path.stat())
            except BaseException:
                # The old or new checkpoint may be installed. Reopen before appending.
                self._failed = True
                raise
        finally:
            temporary.unlink(missing_ok=True)
        self._end = len(frame)
        self._delta_bytes = self._delta_commits = 0

    def _append(self, frame: bytes) -> None:
        writing = restored = False
        try:
            with self.path.open("r+b", buffering=0) as handle:
                if _signature(os.fstat(handle.fileno())) != self._file_signature:
                    raise OSError("traffic_journal_file_changed")
                handle.seek(self._end)
                writing = True
                try:
                    _write_and_sync(handle, frame)
                except OSError:
                    try:
                        handle.truncate(self._end)
                        os.fsync(handle.fileno())
                        restored = True
                    except OSError:
                        self._failed = True
                    raise
        except BaseException:
            if writing and not restored:
                self._failed = True
            raise
        finally:
            if writing:
                try:
                    self._file_signature = _signature(self.path.stat())
                except OSError:
                    self._failed = True
                    raise
        self._end += len(frame)
        self._delta_bytes += len(frame)
        self._delta_commits += 1

    def write(self, ledger: dict) -> tuple:
        if ledger.get("connections"):
            raise ValueError("traffic_journal_requires_in_memory_connections")
        with self._lock:
            self._check_writable()
            version, previous = self._current
            path, revision, generation = version
            metadata, users, baselines = _partition(ledger)
            _, old_users, old_baselines = _partition(previous or {"users": {}})
            new_users, user_upserts, user_deletes = _row_changes(old_users, users)
            new_baselines, baseline_upserts, baseline_deletes = _row_changes(old_baselines, baselines)
            frozen = _assemble(copy.deepcopy(metadata), new_users, new_baselines)
            next_revision = (revision or 0) + 1
            if revision is None:
                self._checkpoint(frozen, next_revision, generation)
            else:
                frame = _frame({"kind": "delta", "revision": next_revision, "metadata": metadata,
                                "users": user_upserts, "delete_users": user_deletes,
                                "baselines": baseline_upserts, "delete_baselines": baseline_deletes})
                if (self._delta_bytes >= self._compact_after_bytes
                        or self._delta_commits >= self._compact_after_commits):
                    self._checkpoint(previous, revision, generation)
                self._append(frame)
            self._current = (path, next_revision, generation), frozen
            return self._current[0]

    def checkpoint(self) -> None:
        with self._lock:
            self._check_writable()
            version, state = self._current
            if self._delta_commits:
                self._checkpoint(state, version[1], version[2])

    def close(self) -> None:
        with self._lock:
            self._closed = True
