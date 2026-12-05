"""Observability caching must not change native accounting or mutable writers."""
import copy
import json
import os
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from test_next_stage import traffic


class ManagerReadSummaryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / "traffic.json"
        self.path_patch = patch.object(traffic, "TRAFFIC_PATH", self.path)
        self.path_patch.start()
        traffic._reset_read_summary_cache()
        traffic.collection_health.pop(str(self.path), None)
        projection_patch = patch.object(traffic, "get_user_monitoring_snapshot",
            side_effect=lambda: SimpleNamespace(policies=traffic.get_user_policies(),
                                                auth_map=traffic.get_user_auth_map()))
        projection_patch.start()
        self.addCleanup(projection_patch.stop)

    def tearDown(self):
        traffic._online_snapshot = None
        traffic._native_observation = None
        traffic._reset_read_summary_cache()
        traffic.collection_health.pop(str(self.path), None)
        traffic.connection_details.pop(str(self.path), None)
        self.path_patch.stop()
        self.directory.cleanup()

    def store(self, upload=7, download=13, connections=2):
        return {
            "version": 1,
            "users": {"alice": {"upload": upload, "download": download}},
            "connections": {
                str(index): {"userId": "alice", "upload": index + 1,
                             "download": 0, "online": True}
                for index in range(connections)
            },
            "collectedAt": datetime.now(timezone.utc).isoformat(),
            "nodeCumulativeCounters": {"upload": 31, "download": 47},
        }

    def write_external(self, store):
        replacement = self.path.with_name("external.json")
        replacement.write_text(json.dumps(store), encoding="utf-8")
        os.replace(replacement, self.path)

    def test_successful_write_publishes_summary_without_another_decode(self):
        store = self.store()
        store["connections"]["1"]["online"] = False
        traffic._write_store(store)
        with patch.object(traffic, "_read_store", side_effect=AssertionError("unexpected reread")), \
             patch.object(traffic.json, "load", side_effect=AssertionError("unexpected decode")):
            connections = traffic.get_proxy_connection_count_snapshot()
            totals = traffic.get_traffic_totals(refresh=False)
        self.assertTrue(connections["available"])
        self.assertEqual(connections["connections"], 1)
        self.assertEqual(connections["collectedAt"], store["collectedAt"])
        self.assertTrue(totals["available"])
        self.assertEqual(totals["total"], 20)

    def test_user_projection_reuses_cache_and_copies_only_requested_rows(self):
        store = self.store(connections=250)
        store["users"]["bob"] = {"upload": 5, "download": 11}
        self.write_external(store)
        original_load = traffic.json.load
        with patch.object(traffic.json, "load", wraps=original_load) as load:
            first = traffic.get_user_traffic_store_snapshot(["alice"])
            second = traffic.get_user_traffic_store_snapshot(["bob"])
        self.assertEqual(load.call_count, 1)
        self.assertEqual(set(first["users"]), {"alice"})
        self.assertEqual(set(second["users"]), {"bob"})
        self.assertEqual(first["connections"], {})
        first["users"]["alice"]["upload"] = 999
        self.assertEqual(
            traffic.get_user_traffic_store_snapshot(["alice"])["users"]["alice"]["upload"],
            7,
        )

    def test_user_read_without_online_details_never_scans_connection_rows(self):
        class ConnectionRows(dict):
            def items(self):
                raise AssertionError("connection details must not be scanned")

        store = self.store(connections=1000)
        store["connections"] = ConnectionRows(store["connections"])
        result = traffic.get_user_traffic(
            "alice", refresh=False, store=store, include_online=False
        )
        self.assertEqual(result["total"], 20)
        self.assertIsNone(result["onlineConnections"])

    def test_runtime_split_store_keeps_connections_only_in_memory(self):
        store = self.store(connections=3)
        store["connectionsCollectedAt"] = store["collectedAt"]
        store["runtimeCounters"] = {"rows": {}}
        with patch.object(traffic, "SPLIT_CONNECTION_STORE", True), \
             patch.object(traffic, "_write_json_atomic", wraps=traffic._write_json_atomic) as write:
            traffic._write_store(store)

        ledger = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(ledger["connectionStorage"], "memory")
        self.assertEqual(ledger["connections"], {})
        self.assertIsNone(ledger["connectionsCollectedAt"])
        self.assertNotIn("connectionCount", ledger)
        write.assert_called_once_with(self.path, ledger)
        self.assertFalse(traffic._connection_store_path().exists())

        merged = traffic._read_store()
        self.assertEqual(len(merged["connections"]), 3)
        self.assertEqual(merged["connectionsCollectedAt"], store["connectionsCollectedAt"])
        self.assertEqual(traffic.traffic_ledger_payload(merged), ledger)
        merged["connections"].clear()
        self.assertEqual(len(traffic._read_store()["connections"]), 3)
        self.assertEqual(traffic._read_store(include_connections=False)["connections"], {})
        self.assertTrue(traffic.get_traffic_totals(refresh=False)["available"])

        traffic.stop_traffic_collector()
        self.assertIsNone(traffic.get_proxy_connection_count_snapshot()["connections"])
        user = traffic.get_user_traffic("alice", policy={})
        self.assertIsNone(user["onlineConnections"])
        self.assertEqual(user["total"], 20)

    def test_disabling_split_restores_inline_connections(self):
        store = self.store(connections=3)
        store["connectionsCollectedAt"] = store["collectedAt"]
        store["runtimeCounters"] = {"rows": {}}
        with patch.object(traffic, "SPLIT_CONNECTION_STORE", True):
            traffic._write_store(store)
        with patch.object(traffic, "SPLIT_CONNECTION_STORE", False):
            combined = traffic._read_store()
            combined["connections"] = {"new": {"userId": "alice", "upload": 9}}
            traffic._write_store(combined)

        ledger = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertNotIn("connectionStorage", ledger)
        self.assertNotIn("connectionCount", ledger)
        self.assertEqual(ledger["connections"], combined["connections"])
        self.assertFalse(traffic._connection_store_path().exists())
        traffic._reset_read_summary_cache()
        self.assertEqual(traffic._read_store()["connections"], combined["connections"])
        self.assertEqual(traffic.get_proxy_connection_count_snapshot()["connections"], 1)

    def test_failed_ledger_write_does_not_publish_uncommitted_connection_sample(self):
        store = self.store()
        store["connectionsCollectedAt"] = store["collectedAt"]
        store["runtimeCounters"] = {"rows": {}}
        original_write = traffic._write_json_atomic
        with patch.object(traffic, "SPLIT_CONNECTION_STORE", True):
            traffic._write_store(store)
            update = self.store(upload=99, connections=1)
            update["connectionsCollectedAt"] = (
                datetime.fromisoformat(store["connectionsCollectedAt"]) + timedelta(milliseconds=1)
            ).isoformat()
            update["runtimeCounters"] = store["runtimeCounters"]

            def fail_ledger(path, value):
                if path == self.path:
                    raise OSError("ledger write failed")
                return original_write(path, value)

            with patch.object(traffic, "_write_json_atomic", side_effect=fail_ledger):
                with self.assertRaises(OSError):
                    traffic._write_store(update)

        observation = traffic.get_proxy_connection_count_snapshot()
        self.assertEqual(observation["connections"], 2)
        self.assertEqual(observation["collectedAt"], store["connectionsCollectedAt"])
        self.assertEqual(traffic._read_store()["users"]["alice"]["upload"], 7)

    def test_in_memory_accounting_clock_does_not_apply_after_external_ledger_replacement(self):
        original = self.store()
        self.write_external(original)
        observed_at = (datetime.now(timezone.utc) + timedelta(milliseconds=1)).isoformat()
        version = traffic._file_version(self.path)
        with patch.object(traffic, "_native_observation", (version, observed_at)):
            self.assertEqual(traffic.get_traffic_totals(refresh=False)["collectedAt"], observed_at)
            self.assertEqual(traffic.get_user_traffic("alice", policy={})["collectedAt"], observed_at)
            updated = self.store(upload=9)
            self.write_external(updated)
            self.assertEqual(traffic.get_traffic_totals(refresh=False)["collectedAt"], updated["collectedAt"])
            self.assertEqual(traffic.get_user_traffic("alice", policy={})["collectedAt"], updated["collectedAt"])

    def test_native_only_write_does_not_migrate_an_inline_snapshot(self):
        store = self.store()
        store["runtimeCounters"] = {"rows": {}}
        self.write_external(store)

        with patch.object(traffic, "SPLIT_CONNECTION_STORE", True):
            native_only = traffic._read_store(include_connections=False)
            native_only["users"]["alice"]["upload"] = 15
            traffic._write_store(native_only, persist_connections=False)

        ledger = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertNotIn("connectionStorage", ledger)
        self.assertEqual(ledger["connections"], store["connections"])
        self.assertFalse(traffic._connection_store_path().exists())
        self.assertEqual(traffic.get_proxy_connection_count_snapshot()["connections"], 2)

    def test_non_due_native_sample_skips_connection_api_and_keeps_old_timestamp(self):
        store = self.store(connections=2)
        old = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        store["connectionsCollectedAt"] = old
        store["runtimeCounters"] = {"rows": {}}
        with patch.object(traffic, "SPLIT_CONNECTION_STORE", True):
            traffic._write_store(store)
            with patch("singbox.runtime_client.enabled", return_value=True), \
                 patch("singbox.runtime_client.RuntimeClient.counters", return_value={}), \
                 patch.object(traffic, "_apply_native_counters"), \
                 patch.object(traffic, "get_user_monitoring_snapshot",
                              return_value=SimpleNamespace(auth_map={})), \
                 patch.object(traffic.singbox_api, "get_connections",
                              side_effect=AssertionError("connection API must be skipped")), \
                 patch.object(traffic, "_last_connection_sample_monotonic", time.monotonic()):
                sampled = traffic._sample_traffic()

        self.assertEqual(sampled, ({}, set(), False))
        with patch.object(traffic, "_read_store", side_effect=AssertionError("unexpected reread")):
            observation = traffic.get_proxy_connection_count_snapshot()
        self.assertEqual(observation["connections"], 2)
        self.assertEqual(observation["collectedAt"], old)
        written = traffic._read_store()
        self.assertEqual(written["connectionsCollectedAt"], old)
        self.assertEqual(len(written["connections"]), 2)

    def test_due_connection_sample_updates_the_in_memory_snapshot(self):
        store = self.store(connections=2)
        old = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
        store["connectionsCollectedAt"] = old
        store["runtimeCounters"] = {"rows": {}}
        snapshot = {"connections": [{
            "id": "new-connection",
            "chains": ["node-manager-out:alice"],
            "upload": 4,
            "download": 6,
            "metadata": {"sourceIP": "198.51.100.10"},
        }], "uploadTotal": 10, "downloadTotal": 20}
        with patch.object(traffic, "SPLIT_CONNECTION_STORE", True), \
             patch.object(traffic, "CONNECTION_SAMPLE_INTERVAL_SECONDS", 5), \
             patch("singbox.runtime_client.enabled", return_value=True), \
             patch("singbox.runtime_client.RuntimeClient.counters", return_value={}), \
             patch.object(traffic, "_apply_native_counters"), \
             patch.object(traffic, "_archive_inactive_usage"), \
             patch.object(traffic, "get_user_monitoring_snapshot",
                          return_value=SimpleNamespace(policies={}, auth_map={})), \
             patch.object(traffic.singbox_api, "get_connections", return_value=snapshot), \
             patch.object(traffic, "_last_connection_sample_monotonic",
                          time.monotonic() - 6):
            traffic._write_store(store)
            sampled = traffic._sample_traffic()

        self.assertTrue(sampled[2])
        with patch.object(traffic, "_read_store", side_effect=AssertionError("unexpected reread")):
            warm = traffic.get_proxy_connection_count_snapshot()
        traffic._reset_read_summary_cache()
        cold = traffic.get_proxy_connection_count_snapshot()
        self.assertEqual(warm["connections"], 1)
        self.assertEqual(cold["connections"], warm["connections"])
        self.assertEqual(cold["collectedAt"], warm["collectedAt"])
        written = traffic._read_store()
        self.assertEqual(list(written["connections"]), ["new-connection"])
        self.assertNotEqual(written["connectionsCollectedAt"], old)

    def test_native_retirement_persists_only_the_ledger(self):
        store = {"users": {}, "connections": {}}
        snapshot = {"instanceId": "instance", "users": []}

        def finalize(_store, value, _client, persist):
            persist(_store)
            return value

        with patch("monitor.runtime_counters.finalize_retirements",
                   side_effect=finalize), \
             patch("monitor.runtime_counters.apply_counters"), \
             patch("runtime_publication.read_aliases", return_value={}), \
             patch("runtime_history.owners", return_value={}), \
             patch("runtime_history.usage", return_value={}), \
             patch.object(traffic, "_write_store") as write:
            traffic._apply_native_counters(store, snapshot, {})

        write.assert_called_once_with(store, persist_connections=False)

    def test_atomic_replacement_with_same_size_and_timestamp_invalidates_summary(self):
        first = self.store(upload=7)
        self.write_external(first)
        self.assertEqual(traffic.get_traffic_totals(refresh=False)["total"], 20)
        original_stat = self.path.stat()
        second = copy.deepcopy(first)
        second["users"]["alice"]["upload"] = 9
        replacement = self.path.with_name("external.json")
        replacement.write_text(json.dumps(second), encoding="utf-8")
        os.utime(replacement, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
        self.assertEqual(replacement.stat().st_size, original_stat.st_size)
        os.replace(replacement, self.path)
        original_load = traffic.json.load
        with patch.object(traffic.json, "load", wraps=original_load) as load:
            counts = traffic.get_proxy_connection_count_snapshot()
            totals = traffic.get_traffic_totals(refresh=False)
        self.assertEqual(counts["connections"], 2)
        self.assertEqual(totals["total"], 22)
        self.assertEqual(load.call_count, 1)

    def test_concurrent_cold_readers_share_one_decode(self):
        self.write_external(self.store(connections=17))
        barrier = threading.Barrier(8)
        original_load = traffic.json.load

        def slow_load(handle):
            time.sleep(0.02)
            return original_load(handle)

        def read(_):
            barrier.wait(timeout=5)
            return traffic.get_proxy_connection_count_snapshot()

        with patch.object(traffic.json, "load", side_effect=slow_load) as load:
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(read, range(8)))
        self.assertEqual(load.call_count, 1)
        self.assertTrue(all(row["available"] and row["connections"] == 17 for row in results))

    def test_replacement_during_decode_cannot_poison_the_new_file_version(self):
        first = self.store(upload=7)
        self.write_external(first)
        second = copy.deepcopy(first)
        second["users"]["alice"]["upload"] = 99
        original_read = traffic._read_store
        replaced = False

        def replace_after_decode(*, include_connections):
            nonlocal replaced
            # On Windows a plain file handle cannot be atomically replaced
            # while open. Inject after the decoded reader closes its handle,
            # before the summary cache's post-read version check.
            result = original_read(include_connections=include_connections)
            if not replaced:
                replaced = True
                self.write_external(second)
            return result

        with patch.object(traffic, "_read_store", side_effect=replace_after_decode):
            traffic.get_traffic_totals(refresh=False)
            result = traffic.get_traffic_totals(refresh=False)
        self.assertEqual(result["total"], 112)

    def test_corrupt_replacement_never_reuses_prior_available_summary(self):
        traffic._write_store(self.store())
        self.assertTrue(traffic.get_traffic_totals(refresh=False)["available"])
        replacement = self.path.with_name("external.json")
        replacement.write_text("{broken", encoding="utf-8")
        os.replace(replacement, self.path)
        counts = traffic.get_proxy_connection_count_snapshot()
        totals = traffic.get_traffic_totals(refresh=False)
        self.assertFalse(counts["available"])
        self.assertIsNone(counts["connections"])
        self.assertFalse(totals["available"])
        self.assertIsNone(totals["measuredTotal"])
        self.assertTrue(totals["alertRequired"])
        self.assertEqual(self.path.read_text(encoding="utf-8"), "{broken")

    def test_missing_file_after_a_warm_read_is_unavailable(self):
        traffic._write_store(self.store())
        self.assertTrue(traffic.get_proxy_connection_count_snapshot()["available"])
        self.path.unlink()
        result = traffic.get_proxy_connection_count_snapshot()
        self.assertFalse(result["available"])
        self.assertIsNone(result["connections"])

    def test_collection_failure_is_checked_even_while_file_version_is_cached(self):
        traffic._write_store(self.store())
        self.assertTrue(traffic.get_proxy_connection_count_snapshot()["available"])
        traffic.collection_health[str(self.path)] = {"reason": "api_unavailable"}
        self.assertFalse(traffic.get_proxy_connection_count_snapshot()["available"])
        totals = traffic.get_traffic_totals(refresh=False)
        self.assertFalse(totals["available"])
        self.assertIsNone(totals["measuredTotal"])

    def test_stale_snapshot_never_reports_measured_connections_or_totals(self):
        store = self.store()
        store["collectedAt"] = (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat()
        traffic._write_store(store)
        self.assertFalse(traffic.get_proxy_connection_count_snapshot()["available"])
        totals = traffic.get_traffic_totals(refresh=False)
        self.assertFalse(totals["available"])
        self.assertIsNone(totals["measuredTotal"])
        self.assertEqual(totals["lastKnownTotal"], 20)

    def test_mutating_totals_or_original_store_cannot_change_cached_counters(self):
        store = self.store()
        traffic._write_store(store)
        store["nodeCumulativeCounters"]["upload"] = 1000
        first = traffic.get_traffic_totals(refresh=False)
        self.assertEqual(first["nodeCumulativeCounters"]["upload"], 31)
        first["nodeCumulativeCounters"]["download"] = 2000
        second = traffic.get_traffic_totals(refresh=False)
        self.assertEqual(second["nodeCumulativeCounters"], {"upload": 31, "download": 47})

    def test_existing_full_store_readers_remain_fresh_mutable_and_isolated(self):
        traffic._write_store(self.store(upload=7))
        traffic.get_traffic_totals(refresh=False)
        newer = self.store(upload=99)
        self.write_external(newer)
        mutable = traffic._read_store()
        snapshot = traffic.get_traffic_store_snapshot()
        self.assertEqual(mutable["users"]["alice"]["upload"], 99)
        self.assertEqual(snapshot["users"]["alice"]["upload"], 99)
        mutable["users"]["alice"]["upload"] = 1
        snapshot["users"]["alice"]["upload"] = 2
        self.assertEqual(traffic._read_store()["users"]["alice"]["upload"], 99)

    def test_failed_accounting_write_does_not_publish_uncommitted_totals(self):
        traffic._write_store(self.store(upload=7))
        with patch.object(traffic.os, "replace", side_effect=OSError("disk unavailable")):
            with self.assertRaises(OSError):
                traffic._write_store(self.store(upload=99))
        self.assertEqual(traffic.get_traffic_totals(refresh=False)["total"], 20)
        self.assertEqual(traffic._read_store()["users"]["alice"]["upload"], 7)

    def test_archived_usage_is_requeried_even_when_hot_summary_is_cached(self):
        store = self.store()
        store["runtimeCounters"] = {"rows": {}, "counterVersion": 1}
        traffic._write_store(store)
        with patch("runtime_history.archived_totals", side_effect=[(10, 20), (30, 40)]) as archived:
            first = traffic.get_traffic_totals(refresh=False)
            second = traffic.get_traffic_totals(refresh=False)
        self.assertEqual(first["total"], 50)
        self.assertEqual(second["total"], 90)
        self.assertEqual(archived.call_count, 2)
        self.assertTrue(all(set(call.args[0]) == {"alice"} for call in archived.call_args_list))

    def test_reset_uses_fresh_baseline_and_does_not_recount_pre_reset_traffic(self):
        initial = self.store(upload=100, download=0, connections=1)
        initial["connections"]["0"]["upload"] = 100
        traffic._write_store(initial)
        traffic.get_traffic_totals(refresh=False)
        newer = copy.deepcopy(initial)
        newer["users"]["alice"]["upload"] = 240
        newer["connections"]["0"]["upload"] = 260
        self.write_external(newer)
        with patch("singbox.runtime_client.enabled", return_value=False), \
             patch.object(traffic, "sync_user_enforcements"), \
             patch.object(traffic, "get_user_policies", return_value={}), \
             patch.object(traffic, "get_user_auth_map", return_value={}):
            traffic.reset_user_traffic("alice")
            reset = traffic._read_store()
            self.assertEqual(reset["users"]["alice"]["upload"], 0)
            self.assertEqual(reset["connections"]["0"]["upload"], 260)
            sample = {"connections": [{"id": "0", "chains": ["node-manager-out:alice"],
                                       "upload": 270, "download": 0}]}
            with patch.object(traffic.singbox_api, "get_connections", return_value=sample):
                self.assertTrue(traffic.collect_traffic())
        self.assertEqual(traffic._read_store()["users"]["alice"]["upload"], 10)


if __name__ == "__main__":
    unittest.main()
