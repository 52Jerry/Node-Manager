import json
import os
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import pytest

from test_traffic_ledger import ledger
from monitor import traffic_journal as journal


def increased(upload):
    state = ledger()
    state["users"]["alice"]["upload"] = upload
    state["runtimeCounters"]["rows"]["a"]["upload"] = upload
    return state


def test_frame_has_only_changed_rows_and_replays_deletes(tmp_path):
    path = tmp_path / "traffic.journal"
    with closing(journal.AppendTrafficLedger(path)) as store:
        store.write(ledger())
        delta_offset = path.stat().st_size
        updated = increased(17)
        version = store.write(updated)
        with path.open("rb") as handle:
            handle.seek(delta_offset)
            size, _, _ = journal._HEADER.unpack(handle.read(journal._HEADER.size))
            delta = json.loads(handle.read(size))
            assert not handle.read()
        assert delta["users"] == {"alice": updated["users"]["alice"]}
        assert delta["baselines"] == {"a": updated["runtimeCounters"]["rows"]["a"]}
        assert delta["revision"] == version[1]
        updated["users"].pop("bob")
        updated["runtimeCounters"]["rows"].pop("b")
        assert store.read() != updated
        version = store.write(updated)
        with closing(journal.AppendTrafficLedger(path)) as reopened:
            assert reopened.read() == updated
            assert reopened.version() == version


@pytest.mark.parametrize("tail", ["header", "payload"])
def test_torn_tail_recovers_both_previous_values_before_retry(tmp_path, tail):
    path = tmp_path / "traffic.journal"
    with closing(journal.AppendTrafficLedger(path)) as store:
        version = store.write(ledger())
        start = path.stat().st_size
        store.write(increased(17))
    with path.open("r+b") as handle:
        handle.truncate(start + 2 if tail == "header" else path.stat().st_size - 1)
    with closing(journal.AppendTrafficLedger(path)) as reopened:
        assert reopened.read() == ledger()
        assert reopened.version() == version
        assert path.stat().st_size == start
        assert reopened.write(increased(17))[1] == version[1] + 1
        assert reopened.read() == increased(17)


def test_bad_checksum_in_complete_frame_fails_closed(tmp_path):
    path = tmp_path / "traffic.journal"
    with closing(journal.AppendTrafficLedger(path)) as store:
        store.write(ledger())
        store.write(increased(17))
    data = path.read_bytes()
    path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    with pytest.raises(OSError, match="checksum_mismatch"):
        journal.AppendTrafficLedger(path)
    assert path.stat().st_size == len(data)


def test_bad_size_cannot_turn_committed_frame_into_torn_tail(tmp_path):
    path = tmp_path / "traffic.journal"
    with closing(journal.AppendTrafficLedger(path)) as store:
        store.write(ledger())
        start = path.stat().st_size
        store.write(increased(17))
    data = bytearray(path.read_bytes())
    data[start + 1] ^= 1
    path.write_bytes(data)
    with pytest.raises(OSError, match="invalid_record_size"):
        journal.AppendTrafficLedger(path)
    assert path.stat().st_size == len(data)


def test_failed_append_fsync_rolls_back_before_retry(tmp_path):
    path = tmp_path / "traffic.journal"
    with closing(journal.AppendTrafficLedger(path)) as store:
        version = store.write(ledger())
        old_bytes = path.read_bytes()
        fsync = os.fsync
        def fail_once(fd):
            fail_once.calls += 1
            if fail_once.calls == 1:
                raise OSError("write fixture")
            fsync(fd)
        fail_once.calls = 0
        with patch.object(journal.os, "fsync", side_effect=fail_once):
            with pytest.raises(OSError, match="write fixture"):
                store.write(increased(17))
        assert path.read_bytes() == old_bytes
        assert store.version() == version
        assert store.read() == ledger()
        store.write(increased(17))
    with closing(journal.AppendTrafficLedger(path)) as reopened:
        assert reopened.read() == increased(17)


@pytest.mark.parametrize("after_replace", [False, True])
def test_compaction_interruption_keeps_last_committed_pair(tmp_path, after_replace):
    path = tmp_path / "traffic.journal"
    replace = journal._replace_durably
    def interrupted(source, target):
        if after_replace:
            replace(source, target)
        raise OSError("checkpoint fixture")
    with closing(journal.AppendTrafficLedger(path, compact_after_commits=1)) as store:
        store.write(ledger())
        version = store.write(increased(17))
        with patch.object(journal, "_replace_durably", side_effect=interrupted):
            with pytest.raises(OSError, match="checkpoint fixture"):
                store.write(increased(19))
        assert store.read() == increased(17)
        with pytest.raises(OSError, match="reopen_required"):
            store.write(increased(19))
    with closing(journal.AppendTrafficLedger(path)) as reopened:
        assert reopened.version() == version
        assert reopened.read() == increased(17)
        assert reopened.write(increased(19))[1] == version[1] + 1


def test_periodic_compaction_publishes_checkpoint_before_next_append(tmp_path):
    path = tmp_path / "traffic.journal"
    with closing(journal.AppendTrafficLedger(path, compact_after_commits=1)) as store:
        store.write(ledger())
        store.write(increased(17))
        assert store._delta_commits == 1
        version = store.write(increased(19))
        assert store._delta_commits == 1
        size = path.stat().st_size
        store.checkpoint()
        assert path.stat().st_size < size
        assert store.version() == version
    with closing(journal.AppendTrafficLedger(path)) as reopened:
        assert reopened.version() == version
        assert reopened.read() == increased(19)


def test_committed_append_replays_after_process_abrupt_exit(tmp_path):
    path = tmp_path / "traffic.journal"
    source = Path(journal.__file__).resolve().parents[1]
    script = (
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "from monitor.traffic_journal import AppendTrafficLedger\n"
        "store = AppendTrafficLedger(Path(sys.argv[1]))\n"
        "for state in json.loads(sys.argv[2]): store.write(state)\n"
        "os._exit(0)\n"
    )
    env = {**os.environ, "PYTHONPATH": str(source), "PYTHONDONTWRITEBYTECODE": "1"}
    subprocess.run([sys.executable, "-c", script, str(path), json.dumps([ledger(), increased(17)])],
                   env=env, check=True, timeout=20)
    with closing(journal.AppendTrafficLedger(path)) as reopened:
        assert reopened.read() == increased(17)
        assert reopened.version()[1] == 2
