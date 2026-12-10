"""Fault injection for the single-process publication protocol, without systemd."""
import copy
import hashlib
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from test_next_stage import manager, main, traffic, base_singbox_config
import revision as rev
import revision_transaction as tx
import runtime_publication as publication
from singbox.runtime_client import RuntimeClient, RuntimeUnavailable, RuntimeRejected


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


class FakeRuntime:
    def __init__(self, data):
        self.data = copy.deepcopy(data)
        self.revision = 0
        self.instance = "fixture-process"
        self.mode = "normal"
        self.offline = False
        self.pending = None
        self.puts = 0
        self.fences = 0
        self.native = []
    def status(self):
        if self.offline:
            raise RuntimeUnavailable("fixture runtime unavailable")
        return {"instanceId": self.instance, "revision": self.revision, "contentHash": fingerprint(self.data)}
    def apply(self, body):
        if body["expectedInstanceId"] != self.instance:
            raise RuntimeRejected(409)
        if fingerprint(body["config"]) != fingerprint(self.data):
            if body["expectedRevision"] != self.revision:
                raise RuntimeRejected(409)
            self.data = copy.deepcopy(body["config"])
            self.revision += 1
        return {**self.status(), "closedSessions": 0, "cleanupPending": False}
    def request(self, method, path, body=None):
        if path == "preview":
            return {"runtime": self.status(), "contentHash": fingerprint(body["config"]),
                    "supported": self.mode != "unsupported"}
        if path == "status":
            return self.status()
        if path == "counters":
            self.status()
            return {"instanceId": self.instance, "users": copy.deepcopy(self.native)}
        if path == "fence":
            self.fences += 1
            if body["expectedInstanceId"] != self.instance or body["expectedRevision"] != self.revision:
                raise RuntimeRejected(409)
            self.revision += 1
            return self.status()
        if path in {"users", "configuration"}:
            self.puts += 1
            if self.mode == "reject":
                raise RuntimeRejected(422)
            if self.mode == "timeout_before":
                self.pending = copy.deepcopy(body)
                raise RuntimeUnavailable("fixture timeout")
            if self.mode == "disconnect_before":
                self.pending = copy.deepcopy(body)
                self.offline = True
                raise RuntimeUnavailable("fixture timeout")
            receipt = self.apply(body)
            if self.mode in {"timeout_after", "disconnect_after"}:
                self.offline = self.mode == "disconnect_after"
                raise RuntimeUnavailable("fixture lost receipt")
            return receipt
        raise AssertionError(path)


class RuntimePublicationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.config_path = self.root / "singbox.json"
        self.registry_path = self.root / "users.json"
        self.config = base_singbox_config()
        self.config["inbounds"][2]["require_auth"] = True
        self.config["outbounds"] = [{"type": "direct", "tag": "direct"}]
        self.config["route"]["final"] = "direct"
        self.config_path.write_text(json.dumps(self.config), encoding="utf-8")
        self.registry_path.write_text(json.dumps({"version": 2, "users": {}}), encoding="utf-8")
        self.fake = FakeRuntime(self.config)
        patches = [patch.dict(os.environ, {"NODE_MANAGER_SINGBOX_RUNTIME_SOCKET": str(self.root / "runtime.sock"),
                    "NODE_MANAGER_RUNTIME_STATE_DIR": str(self.root / "runtime")}),
                   patch.object(manager, "CONFIG_PATH", self.config_path),
                   patch.object(manager, "REGISTRY_PATH", self.registry_path),
                   patch.object(rev, "CONFIG_PATH", self.config_path),
                   patch.object(rev, "check_config", return_value=(True, "")),
                   patch.object(RuntimeClient, "_request", side_effect=self.fake.request),
                   patch.object(manager, "_run", side_effect=AssertionError("runtime mode invoked a subprocess")),
                   patch.object(traffic, "TRAFFIC_PATH", self.root / "traffic.json")]
        for name, filename in {"REVISIONS_DIR": "revisions", "STATE_PATH": "revisions/state.json",
            "CURRENT_PATH": "revisions/current.json", "LAST_GOOD_PATH": "revisions/last-good.json",
            "CURRENT_BUNDLE_PATH": "revisions/current.bundle.json", "LAST_GOOD_BUNDLE_PATH": "revisions/last-good.bundle.json",
            "JOURNAL_PATH": "revisions/transaction.json", "REJECTED_DIR": "revisions/rejected"}.items():
            patches.append(patch.object(rev, name, self.root / filename))
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        self.env_legacy = os.environ.pop("NODE_MANAGER_VLESS_PUBLICATION_SPEC", None)
        if self.env_legacy is not None:
            self.addCleanup(os.environ.__setitem__, "NODE_MANAGER_VLESS_PUBLICATION_SPEC", self.env_legacy)
        publication.initialize_locked()
    def create(self, user="customer"):
        return manager.create_user(user, ["socks", "vmess"], socks_username=user, socks_password="fixture-password")
    def files(self):
        return self.config_path.read_bytes(), self.registry_path.read_bytes()
    def test_create_delete_credentials_and_outbound_changes_use_one_runtime(self):
        self.create()
        self.assertIn("customer", manager.read_registry()["users"])
        self.assertEqual(manager.read_config(), self.fake.data)
        manager.mutate_config(lambda data, registry: data["inbounds"][2]["users"][0].update(password="rotated"))
        manager.delete_user("customer")
        self.assertEqual(self.fake.instance, "fixture-process")
        self.assertEqual(self.fake.data["inbounds"][2]["users"], [])
        self.assertTrue(self.fake.data["inbounds"][2]["require_auth"])
        self.assertEqual(self.fake.puts, 3)
        self.assertFalse(publication.paths()[0].exists())
    def test_confirmed_rejection_restores_files_and_never_reloads(self):
        before = self.files()
        self.fake.mode = "reject"
        with self.assertRaisesRegex(manager.SingboxConfigError, "rejected"):
            self.create()
        self.assertEqual(self.files(), before)
        self.assertEqual(self.fake.fences, 1)
        self.assertFalse(publication.paths()[0].exists())
    def test_journal_fsync_failure_after_replace_blocks_writes_until_recovery(self):
        before = self.files()
        original = publication.atomic
        def fail_after_journal_replace(path, *args, **kwargs):
            original(path, *args, **kwargs)
            if Path(path) == publication.paths()[0]:
                raise OSError("injected directory fsync failure")
        with patch.object(publication, "atomic", side_effect=fail_after_journal_replace):
            with self.assertRaises(publication.RuntimeRecoveryRequired):
                self.create()
        self.assertEqual(self.files(), before)
        self.assertEqual(self.fake.puts, 0)
        self.assertTrue(publication.paths()[0].exists())
        with self.assertRaises(publication.RuntimeRecoveryRequired):
            self.create("other")
        self.assertEqual(publication.recover_locked(), "unchanged")
        self.assertFalse(publication.paths()[0].exists())
    def test_runtime_capability_is_only_advertised_when_configured(self):
        self.assertIn("singbox.runtime.users.v1", main.get_agent_info("fixture")["capabilities"])
        with patch.dict(os.environ, {"NODE_MANAGER_SINGBOX_RUNTIME_SOCKET": ""}):
            self.assertNotIn("singbox.runtime.users.v1", main.get_agent_info("fixture")["capabilities"])
    def test_successful_recovery_does_not_query_runtime_again(self):
        original_receipt = publication._receipt
        original_recover = publication.recover_locked
        failed = False
        def fail_first_receipt(*args, **kwargs):
            nonlocal failed
            if not failed:
                failed = True
                raise OSError("injected receipt write failure")
            return original_receipt(*args, **kwargs)
        def go_offline_after_recovery(**kwargs):
            result = original_recover(**kwargs)
            self.fake.offline = True
            return result
        with patch.object(publication, "_receipt", side_effect=fail_first_receipt), \
                patch.object(publication, "recover_locked", side_effect=go_offline_after_recovery):
            result = self.create()
        self.assertTrue(result["success"])
        self.assertEqual(manager.read_config(), self.fake.data)
        self.assertFalse(publication.paths()[0].exists())
    def test_journal_removal_sync_failure_keeps_committed_result(self):
        original_sync = publication.sync_dir
        journal = publication.paths()[0]
        def fail_after_unlink(path):
            if Path(path) == journal.parent and not journal.exists():
                raise OSError("injected journal deletion sync failure")
            return original_sync(path)
        with patch.object(publication, "sync_dir", side_effect=fail_after_unlink):
            result = self.create()
        self.assertTrue(result["success"])
        self.assertEqual(manager.read_config(), self.fake.data)
        self.assertFalse(journal.exists())
    def test_timeout_after_apply_is_verified_without_reapplying_or_rollback(self):
        self.fake.mode = "timeout_after"
        self.create()
        self.assertEqual(self.fake.puts, 1)
        self.assertEqual(self.files()[0], self.config_path.read_bytes())
        self.assertIn("customer", manager.read_registry()["users"])
        self.assertEqual(manager.read_config(), self.fake.data)
    def test_timeout_before_apply_fences_delayed_request_before_restoring_files(self):
        before = self.files()
        self.fake.mode = "timeout_before"
        with self.assertRaises(manager.SingboxConfigError):
            self.create()
        self.assertEqual(self.files(), before)
        self.assertEqual(self.fake.fences, 1)
        with self.assertRaises(RuntimeRejected):
            self.fake.apply(self.fake.pending)
        self.assertEqual(self.fake.data, self.config)
    def test_unknown_commit_blocks_mutations_and_rolls_forward_after_reconnect(self):
        self.fake.mode = "disconnect_after"
        with self.assertRaises(publication.RuntimeRecoveryRequired):
            self.create()
        self.assertTrue(publication.paths()[0].exists())
        with self.assertRaisesRegex(manager.SingboxConfigError, "recovery required"):
            self.create("second")
        self.fake.offline = False
        self.fake.mode = "normal"
        self.assertEqual(publication.recover_locked(), "applied")
        self.assertEqual(manager.read_config(), self.fake.data)
        self.assertIn("customer", manager.read_registry()["users"])
        self.assertEqual(self.fake.puts, 1)
    def test_unknown_not_applied_can_abort_and_late_put_cannot_resurrect_user(self):
        before = self.files()
        self.fake.mode = "disconnect_before"
        with self.assertRaises(publication.RuntimeRecoveryRequired):
            self.create()
        self.fake.offline = False
        self.assertEqual(publication.recover_locked(), "unchanged")
        self.assertEqual(self.files(), before)
        with self.assertRaises(RuntimeRejected):
            self.fake.apply(self.fake.pending)
    def test_crash_after_runtime_commit_recovers_all_files_without_another_put(self):
        original = publication._receipt
        with patch.object(publication, "_receipt", side_effect=SystemExit("fixture crash")):
            with self.assertRaises(SystemExit):
                self.create()
        self.assertTrue(publication.paths()[0].exists())
        self.assertEqual(publication.recover_locked(), "applied")
        self.assertEqual(self.fake.puts, 1)
        self.assertEqual(manager.read_config(), self.fake.data)
    def test_disk_failure_before_apply_restores_complete_bundle(self):
        before = self.files()
        original = publication.atomic
        def fail(path, data, *args, **kwargs):
            if Path(path) == self.registry_path and json.loads(data).get("users"):
                raise OSError("fixture disk failure")
            return original(path, data, *args, **kwargs)
        with patch.object(publication, "atomic", side_effect=fail):
            with self.assertRaisesRegex(manager.SingboxConfigError, "previous files restored"):
                self.create()
        self.assertEqual(self.files(), before)
        self.assertEqual(self.fake.puts, 0)
    def test_conflicting_external_runtime_retains_journal_and_does_not_overwrite(self):
        self.fake.mode = "disconnect_before"
        with self.assertRaises(publication.RuntimeRecoveryRequired):
            self.create()
        self.fake.offline = False
        self.fake.data["log"] = {"level": "warn"}
        with self.assertRaises(publication.RuntimeRecoveryRequired):
            publication.recover_locked()
        self.assertTrue(publication.paths()[0].exists())
        self.assertEqual(self.fake.data["log"], {"level": "warn"})
    def test_runtime_drift_and_unsupported_topology_fail_before_writes(self):
        before = self.files()
        self.fake.data["log"] = {"level": "warn"}
        with self.assertRaisesRegex(manager.SingboxConfigError, "drift"):
            self.create()
        self.assertEqual(self.files(), before)
        self.fake.data = copy.deepcopy(self.config)
        self.fake.mode = "unsupported"
        with self.assertRaisesRegex(manager.SingboxConfigError, "unsupported"):
            self.create()
        self.assertEqual(self.files(), before)
        self.assertFalse(publication.paths()[0].exists())
    def test_legacy_publisher_and_runtime_socket_cannot_mix(self):
        before = self.files()
        with patch.dict(os.environ, {"NODE_MANAGER_VLESS_PUBLICATION_SPEC": "fixture.json"}):
            with self.assertRaisesRegex(manager.SingboxConfigError, "cannot be enabled together"):
                self.create()
        self.assertEqual(self.files(), before)
    def test_related_traffic_is_staged_and_recovered_with_credentials(self):
        extra = self.root / "traffic.json"
        self.fake.mode = "disconnect_after"
        with publication.related_transaction():
            publication.stage_related(extra, {"fixture": "target"})
            with self.assertRaises(publication.RuntimeRecoveryRequired):
                self.create()
        self.assertEqual(json.loads(extra.read_text()), {"fixture": "target"})
        self.fake.offline = False
        publication.recover_locked()
        self.assertEqual(json.loads(extra.read_text()), {"fixture": "target"})
        self.assertIn("customer", manager.read_registry()["users"])
    def test_pending_transaction_cannot_be_bypassed_by_disabling_runtime_mode(self):
        self.fake.mode = "disconnect_after"
        with self.assertRaises(publication.RuntimeRecoveryRequired):
            self.create()
        with patch.dict(os.environ, {"NODE_MANAGER_SINGBOX_RUNTIME_SOCKET": ""}):
            with self.assertRaises(publication.RuntimeRecoveryRequired):
                self.create("other")
            with self.assertRaises(publication.RuntimeRecoveryRequired):
                publication.recover_locked()
    def test_revision_bundle_replay_rollback_and_running_hash_verification(self):
        desired = copy.deepcopy(self.config)
        desired["inbounds"][2]["users"] = [{"username": "customer", "password": "one"}]
        registry = {"version": 2, "users": {"customer": {"socksUsername": "customer"}}}
        def publish(revision):
            return rev.apply_desired_revision(desired, registry, rev._sign({"config": desired, "registry": registry}), revision, True)
        result = publish("one")
        self.assertEqual(result["verificationScope"], "files-and-runtime")
        desired["inbounds"][2]["users"][0]["password"] = "two"
        publish("two")
        self.assertTrue(publish("two")["replayed"])
        rev.rollback_to_last_known_good()
        self.assertEqual(self.fake.data["inbounds"][2]["users"][0]["password"], "one")
        with patch.object(rev, "is_singbox_running", return_value=True):
            self.assertTrue(rev.get_revision_state()["runtimeVerified"])
    def test_cumulative_counters_replace_connection_sampling_not_add_to_it(self):
        self.create()
        self.fake.native = [{"inbound": "socks", "user": "customer", "upload": 30, "download": 40}]
        snapshot = {"connections": [{"id": "connection", "chains": ["node-manager-out:customer"],
            "upload": 300, "download": 400, "metadata": {"sourceIP": "198.51.100.2"}}]}
        with patch.object(traffic.singbox_api, "get_connections", return_value=snapshot):
            self.assertTrue(traffic.collect_traffic())
            self.assertTrue(traffic.collect_traffic())
        usage = traffic._read_store()["users"]["customer"]
        self.assertEqual((usage["upload"], usage["download"]), (30, 40))
        manager.delete_user("customer")
        self.fake.native[0].update(upload=35, download=45)
        with patch.object(traffic.singbox_api, "get_connections", return_value={"connections": []}):
            self.assertTrue(traffic.collect_traffic())
        self.assertEqual(traffic._read_store()["users"]["customer"]["upload"], 35)
    @patch.object(traffic, "SPLIT_CONNECTION_STORE", True)
    def test_counter_capture_survives_missing_clash_snapshot(self):
        self.create()
        self.fake.native = [{"inbound": "socks", "user": "customer", "upload": 7, "download": 9}]
        with patch.object(traffic.singbox_api, "get_connections", return_value=None) as get_connections, \
             patch.object(traffic, "_last_connection_sample_monotonic", None), \
             patch.object(traffic, "CONNECTION_SAMPLE_INTERVAL_SECONDS", 60):
            self.assertFalse(traffic.collect_traffic())
            self.assertEqual(traffic._read_store()["users"]["customer"]["upload"], 7)
            self.fake.native[0]["upload"] = 10
            self.assertTrue(traffic.collect_traffic())
            self.assertEqual(traffic._read_store()["users"]["customer"]["upload"], 10)
        get_connections.assert_called_once_with()
        self.assertIsNone(traffic.get_proxy_connection_count_snapshot()["connections"])

    @patch.object(traffic, "SPLIT_CONNECTION_STORE", True)
    def test_agent_restart_and_usage_reset_preserve_native_counter_deltas(self):
        self.create()
        traffic.stop_traffic_collector()
        self.addCleanup(traffic.stop_traffic_collector)
        self.fake.native = [{"inbound": "socks", "user": "customer", "upload": 100, "download": 50}]
        snapshot = {"connections": [{"id": "open", "chains": ["node-manager-out:customer"],
                                     "upload": 1000, "download": 500}]}
        with patch.object(traffic.singbox_api, "get_connections", return_value=snapshot):
            with patch.object(traffic, "_claim_connection_sample", return_value=True):
                self.assertTrue(traffic.collect_traffic())
                self.assertTrue(traffic.collect_traffic())
            ledger_bytes = traffic.TRAFFIC_PATH.read_bytes()
            ledger = json.loads(ledger_bytes)
            self.assertEqual(ledger["connections"], {})
            self.assertEqual(ledger["runtimeCounters"]["instanceId"], self.fake.instance)
            online = traffic.get_proxy_connection_count_snapshot()
            self.assertEqual(online["connections"], 1)
            expiration_snapshot = traffic.get_expiration_connections()
            self.assertIsNotNone(expiration_snapshot)

            with patch.object(traffic, "_claim_connection_sample", return_value=False), \
                 patch.object(traffic, "_write_json_atomic") as write:
                self.assertTrue(traffic.collect_traffic())
            write.assert_not_called()
            self.assertEqual(traffic.TRAFFIC_PATH.read_bytes(), ledger_bytes)
            self.assertIs(traffic.get_expiration_connections(), expiration_snapshot)
            usage = traffic.get_user_traffic("customer")
            self.assertGreater(usage["collectedAt"], ledger["collectedAt"])
            self.assertEqual(usage["total"], 150)
            self.assertEqual(traffic.get_proxy_connection_count_snapshot()["collectedAt"], online["collectedAt"])
            self.assertEqual(usage["connectionsCollectedAt"], online["collectedAt"])
            projected = traffic.get_user_traffic_store_snapshot(["customer"])
            self.assertEqual(projected["collectedAt"], usage["collectedAt"])
            self.assertEqual(projected["connectionsCollectedAt"], online["collectedAt"])
            traffic._reset_read_summary_cache()
            self.assertEqual(traffic.get_traffic_totals(refresh=False)["collectedAt"],
                             usage["collectedAt"])

            self.fake.native[0].update(upload=120, download=70)
            with patch.object(traffic, "_claim_connection_sample", return_value=False), \
                 patch.object(traffic, "_write_json_atomic", side_effect=OSError("ledger write failed")) as write:
                self.assertFalse(traffic.collect_traffic())
            write.assert_called_once()
            self.assertEqual(traffic.TRAFFIC_PATH.read_bytes(), ledger_bytes)
            traffic.stop_traffic_collector()
            self.assertEqual(traffic.get_traffic_totals(refresh=False)["collectedAt"], ledger["collectedAt"])
            self.assertIsNone(traffic.get_proxy_connection_count_snapshot()["connections"])
            self.assertTrue(traffic.collect_traffic())
            self.assertEqual(traffic.get_user_traffic("customer")["total"], 190)
            self.assertEqual(traffic.get_proxy_connection_count_snapshot()["connections"], 1)

            traffic.reset_user_traffic("customer")
            self.assertEqual(traffic.get_proxy_connection_count_snapshot()["connections"], 1)
            traffic.stop_traffic_collector()
            self.fake.native[0].update(upload=125, download=79)
            self.assertTrue(traffic.collect_traffic())
            usage = traffic.get_user_traffic("customer")
            self.assertEqual((usage["upload"], usage["download"]), (5, 9))

    @patch.object(traffic, "SPLIT_CONNECTION_STORE", True)
    def test_quota_policy_change_persists_without_new_traffic(self):
        self.create()
        self.fake.native = [{"inbound": "socks", "user": "customer", "upload": 100, "download": 50}]
        snapshot = {"connections": [{"id": "open", "chains": ["node-manager-out:customer"]}]}
        with patch.object(traffic, "_claim_connection_sample", return_value=True), \
             patch.object(traffic.singbox_api, "get_connections", return_value=snapshot):
            traffic._sample_traffic()
            manager.update_user_policy("customer", {"trafficLimitBytes": 120})
            desired, closed, _ = traffic._sample_traffic()
        self.assertTrue(desired["customer"]["trafficBlocked"])
        self.assertEqual(closed, {"open"})
        usage = json.loads(traffic.TRAFFIC_PATH.read_bytes())["users"]["customer"]
        self.assertEqual((usage["upload"], usage["download"]), (100, 50))
        self.assertEqual(usage["status"], "traffic_limited")

    @patch.object(traffic, "SPLIT_CONNECTION_STORE", True)
    def test_sqlite_ledger_preserves_quota_and_counts_only_new_bytes_after_restart(self):
        self._prototype_preserves_quota_and_counts_only_new_bytes(traffic.SQLiteTrafficLedger)

    @patch.object(traffic, "SPLIT_CONNECTION_STORE", True)
    def test_append_ledger_preserves_quota_and_counts_only_new_bytes_after_restart(self):
        self._prototype_preserves_quota_and_counts_only_new_bytes(traffic.AppendTrafficLedger)

    def _prototype_preserves_quota_and_counts_only_new_bytes(self, ledger_type):
        self.create()
        manager.update_user_policy("customer", {"trafficLimitBytes": 120})
        path = self.root / "prototype-traffic"
        ledger = ledger_type(path)
        self.addCleanup(ledger.close)
        self.addCleanup(traffic.stop_traffic_collector)
        self.fake.native = [{"inbound": "socks", "user": "customer", "upload": 100, "download": 10}]
        snapshot = {"connections": [{"id": "open", "chains": ["node-manager-out:customer"]}]}
        with patch.object(traffic.singbox_api, "get_connections", return_value=snapshot), \
             patch.object(traffic, "sync_user_enforcements"):
            with patch.object(traffic, "_prototype_ledger", ledger), \
                 patch.object(traffic, "_claim_connection_sample", return_value=True):
                self.assertTrue(traffic.collect_traffic())
                self.assertEqual(traffic.get_traffic_totals(refresh=False)["total"], 110)
            traffic.stop_traffic_collector()
            reopened = ledger_type(path)
            self.addCleanup(reopened.close)
            self.fake.native[0]["upload"] = 120
            with patch.object(traffic, "_prototype_ledger", reopened), \
                 patch.object(traffic, "_claim_connection_sample", return_value=True), \
                 patch.object(traffic.singbox_api, "close_connection", return_value=True) as close:
                self.assertTrue(traffic.collect_traffic())
                self.assertEqual(traffic.get_user_traffic("customer")["total"], 130)
                close.assert_called_once_with("open")
                self.assertEqual(reopened.read()["users"]["customer"]["status"], "traffic_limited")
                traffic.reset_user_traffic("customer")
                self.fake.native[0]["upload"] = 124
                self.assertTrue(traffic.collect_traffic())
                self.assertEqual(traffic.get_traffic_totals(refresh=False)["total"], 4)
        self.assertFalse(traffic.TRAFFIC_PATH.exists())

    @patch.object(traffic, "SPLIT_CONNECTION_STORE", True)
    def test_sqlite_ledger_still_supplies_expiration_snapshot_for_close_retries(self):
        self._prototype_supplies_expiration_snapshot(traffic.SQLiteTrafficLedger)

    @patch.object(traffic, "SPLIT_CONNECTION_STORE", True)
    def test_append_ledger_still_supplies_expiration_snapshot_for_close_retries(self):
        self._prototype_supplies_expiration_snapshot(traffic.AppendTrafficLedger)

    def _prototype_supplies_expiration_snapshot(self, ledger_type):
        self.create()
        now = datetime.now(timezone.utc)
        manager.update_user_expiration("customer", now + timedelta(minutes=1))
        ledger = ledger_type(self.root / "prototype-traffic")
        self.addCleanup(ledger.close)
        self.addCleanup(traffic.stop_traffic_collector)
        snapshot = {"connections": [{"id": "expired", "chains": ["node-manager-out:customer"]}]}
        with patch.object(traffic, "_prototype_ledger", ledger), \
             patch.object(traffic, "_claim_connection_sample", return_value=True), \
             patch.object(traffic.singbox_api, "get_connections", return_value=snapshot) as fetch, \
             patch.object(traffic.singbox_api, "close_connection", side_effect=[False, True]) as close, \
             patch.object(traffic, "sync_user_enforcements"):
            self.assertTrue(traffic.collect_traffic())
            self.assertEqual(manager.process_user_expirations(now + timedelta(minutes=2)), 1)
            self.assertEqual(manager.process_user_expirations(now + timedelta(minutes=2)), 0)
        fetch.assert_called_once_with()
        self.assertEqual([call.args for call in close.call_args_list], [("expired",), ("expired",)])
        self.assertTrue(manager.read_registry()["users"]["customer"][manager.EXPIRATION_BLOCKED_KEY])

    @patch.object(traffic, "SPLIT_CONNECTION_STORE", True)
    def test_agent_restart_retains_previously_admitted_connection_under_limit(self):
        self.create()
        manager.update_user_policy("customer", {"maxConnections": 1})
        traffic.stop_traffic_collector()
        self.addCleanup(traffic.stop_traffic_collector)
        admitted = {"id": "admitted", "chains": ["node-manager-out:customer"],
                    "start": "2026-01-01T00:00:02Z"}
        earlier = {**admitted, "id": "earlier", "start": "2026-01-01T00:00:01Z"}
        with patch.object(traffic.singbox_api, "get_connections",
                          side_effect=[{"connections": [admitted]}, {"connections": [earlier, admitted]}]), \
             patch.object(traffic.singbox_api, "close_connection", return_value=True) as close:
            self.assertTrue(traffic.collect_traffic())
            ledger = json.loads(traffic.TRAFFIC_PATH.read_text(encoding="utf-8"))
            self.assertEqual(ledger["connections"], {})
            self.assertEqual(ledger["users"]["customer"]["admittedConnectionIds"], ["admitted"])
            traffic.stop_traffic_collector()
            self.assertTrue(traffic.collect_traffic())
        close.assert_called_once_with("earlier")
