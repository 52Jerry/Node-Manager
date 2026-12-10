import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from test_next_stage import traffic


def ledger():
    return {
        "users": {"alice": {"upload": 10, "download": 20},
                  "bob": {"upload": 3, "download": 4}},
        "connections": {},
        "runtimeCounters": {"instanceId": "core", "rows": {
            "a": {"upload": 10, "download": 20, "userId": "alice"},
            "b": {"upload": 3, "download": 4, "userId": "bob"},
        }},
    }


def test_wal_writes_only_changed_rows_and_deletes_removed_rows(tmp_path):
    store = traffic.SQLiteTrafficLedger(tmp_path / "traffic.sqlite3")
    try:
        assert store._db.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        assert store._db.execute("PRAGMA synchronous").fetchone() == (2,)
        initial = ledger()
        store.write(initial)
        updated = store.read()
        updated["users"]["alice"]["upload"] = 15
        updated["runtimeCounters"]["rows"]["a"]["upload"] = 15
        assert store.read() == initial
        writes = []
        store._db.set_trace_callback(writes.append)
        store.write(updated)
        user_writes = [sql for sql in writes if "INSERT INTO traffic_users" in sql]
        baseline_writes = [sql for sql in writes if "INSERT INTO traffic_baselines" in sql]
        assert len(user_writes) == 1 and "'alice'" in user_writes[0]
        assert len(baseline_writes) == 1 and "'a'" in baseline_writes[0]

        del updated["users"]["bob"]
        del updated["runtimeCounters"]["rows"]["b"]
        store.write(updated)
        reopened = traffic.SQLiteTrafficLedger(store.path)
        try:
            assert reopened.read() == updated
            assert reopened.version() == store.version()
        finally:
            reopened.close()
    finally:
        store.close()


def test_failed_baseline_update_rolls_back_usage_and_revision(tmp_path):
    store = traffic.SQLiteTrafficLedger(tmp_path / "traffic.sqlite3")
    try:
        initial = ledger()
        version = store.write(initial)
        store._db.execute("""
            CREATE TEMP TRIGGER fail_baseline BEFORE UPDATE ON traffic_baselines
            BEGIN SELECT RAISE(ABORT, 'fixture'); END
        """)
        updated = ledger()
        updated["users"]["alice"]["upload"] = 15
        updated["runtimeCounters"]["rows"]["a"]["upload"] = 15
        with pytest.raises(OSError, match="sqlite_traffic_commit_failed"):
            store.write(updated)
        reopened = traffic.SQLiteTrafficLedger(store.path)
        try:
            assert reopened.read() == initial
            assert reopened.version() == store.version() == version
        finally:
            reopened.close()
        store._db.execute("DROP TRIGGER fail_baseline")
        assert store.write(updated) != version
        assert store.read() == updated
    finally:
        store.close()


def test_process_exit_reopens_committed_wal_without_a_checkpoint(tmp_path):
    path = tmp_path / "traffic.sqlite3"
    source = Path(traffic.__file__).resolve().parents[1]
    original = ledger()
    script = (
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "from monitor.traffic_ledger import SQLiteTrafficLedger\n"
        "store = SQLiteTrafficLedger(Path(sys.argv[1]))\n"
        "store.write(json.loads(sys.argv[2]))\n"
        "os._exit(0)\n"
    )
    env = {**os.environ, "PYTHONPATH": str(source), "PYTHONDONTWRITEBYTECODE": "1"}
    subprocess.run([sys.executable, "-c", script, str(path), json.dumps(original)],
                   env=env, check=True, timeout=20)
    assert path.with_suffix(".sqlite3-wal").stat().st_size > 0
    reopened = traffic.SQLiteTrafficLedger(path)
    try:
        assert reopened.read() == original
    finally:
        reopened.close()
