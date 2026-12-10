from __future__ import annotations

import json
import copy
import hashlib
import logging
import os
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, NamedTuple
import runtime_metrics

from singbox.manager import (
    USER_OUTBOUND_PREFIX,
    get_user_auth_map,
    get_user_policies,
    get_user_monitoring_snapshot,
    singbox_api,
    sync_user_enforcements,
)
from config import config
from monitor.shared_quota import peer_used_bytes, clear_for_reset, native_accounting_proven
from monitor.source_identity import normalize_ip, source_ip_diagnostics
from monitor.telemetry import connection_summary, sample_state
from monitor.enforcement_wait import PendingEnforcement
from monitor.expiration_observation import ExpirationConnections
from monitor.traffic_ledger import SQLiteTrafficLedger
from monitor.traffic_journal import AppendTrafficLedger


logger = logging.getLogger(__name__)
TRAFFIC_PATH = Path(
    os.environ.get("NODE_MANAGER_TRAFFIC_STORE", "/var/lib/node-manager/traffic.json")
)
SAMPLE_INTERVAL_SECONDS = config.monitoring.traffic_sample_interval_seconds
CONNECTION_SAMPLE_INTERVAL_SECONDS = getattr(
    config.monitoring, "connection_sample_interval_seconds", SAMPLE_INTERVAL_SECONDS
)
SPLIT_CONNECTION_STORE = getattr(
    config.monitoring, "split_connection_store", False
)
DEVICE_ACTIVE_WINDOW_SECONDS = config.monitoring.device_active_window_seconds
traffic_lock = threading.Lock()
collection_lock = threading.Lock()
stop_event = threading.Event()
collector_thread: threading.Thread | None = None
collection_health: dict[str, dict[str, Any]] = {}
connection_details: dict[str, dict[str, dict[str, Any]]] = {}
_enforcement_wait = PendingEnforcement()
_last_connection_sample_monotonic: float | None = None
_last_collection_finished_at: float | None = None
_expiration_observation: tuple[Path, float, float, ExpirationConnections] | None = None
_native_observation: tuple[tuple, str] | None = None
# Injected by the local prototype harness. The service uses the JSON ledger.
_prototype_ledger: SQLiteTrafficLedger | AppendTrafficLedger | None = None
_DETACHED_CONNECTION_STORAGE = ("separate", "memory")


class _OnlineSnapshot(NamedTuple):
    path: Path
    key: str
    collected_at: str
    connections: dict[str, Any]
    count: int


_online_snapshot: _OnlineSnapshot | None = None

# Dashboard reads share one projection of the last durable file version.
# Mutable accounting transactions continue to use _read_store() under their
# existing locks; connection rows are held only by the online snapshot.
_read_summary_lock = threading.Lock()
_read_summary_key: tuple | None = None
_read_summary: dict[str, Any] | None = None


def replication_storage_supported() -> bool:
    """Return whether replication can stage the JSON ledger transaction."""
    return _prototype_ledger is None


def _connection_store_path() -> Path:
    override = os.environ.get("NODE_MANAGER_CONNECTION_STORE")
    if override:
        return Path(override)
    return Path(TRAFFIC_PATH).with_name(f"{Path(TRAFFIC_PATH).stem}.connections.json")


def _file_version(path: Path) -> tuple:
    try:
        stat = path.stat()
    except FileNotFoundError:
        return (str(path.resolve()), None)
    return (str(path.resolve()), stat.st_dev, stat.st_ino, stat.st_size,
            stat.st_mtime_ns, stat.st_ctime_ns)


def _ledger_version() -> tuple:
    if _prototype_ledger is not None:
        return _prototype_ledger.version()
    return _file_version(TRAFFIC_PATH)


def _store_version() -> tuple:
    snapshot = _online_snapshot
    key = snapshot.key if snapshot is not None and snapshot.path == TRAFFIC_PATH else None
    return _ledger_version(), key


def _matching_online_snapshot(store: dict[str, Any]) -> _OnlineSnapshot | None:
    snapshot = _online_snapshot
    if (store.get("connectionStorage") == "memory" and snapshot is not None
            and snapshot.path == TRAFFIC_PATH and snapshot.key == store.get("connectionSnapshotId")):
        return snapshot
    return None


def _matches_file_version(version: tuple, committed: os.stat_result) -> bool:
    return version[1:5] == (
        committed.st_dev, committed.st_ino, committed.st_size, committed.st_mtime_ns,
    )


def _summarize_store(store: dict[str, Any]) -> dict[str, Any]:
    users = store.get("users")
    connections = store.get("connections", {})
    if not isinstance(users, dict) or not isinstance(connections, dict):
        raise OSError("traffic_store_invalid")
    # Publications from writers must obey the same counter validation as a
    # cold disk read; a cache must not make malformed counters look valid.
    for section in (users, connections):
        for item in section.values():
            if not isinstance(item, dict) or any(
                    type(item[field]) is not int or not 0 <= item[field] <= 2**63 - 1
                    for field in ("upload", "download") if field in item):
                raise OSError("traffic_store_invalid_counters")
    snapshot = _matching_online_snapshot(store)
    detached = store.get("connectionStorage") in _DETACHED_CONNECTION_STORAGE
    connection_count = snapshot.count if snapshot else 0 if detached else sum(
        1 for item in connections.values() if item.get("online", True)
    )
    connection_time = (snapshot.collected_at if snapshot else None) if detached else (
        store.get("connectionsCollectedAt", store.get("collectedAt"))
    )
    return {
        "upload": sum(int(item.get("upload") or 0) for item in users.values()),
        "download": sum(int(item.get("download") or 0) for item in users.values()),
        "connections": connection_count,
        "collectedAt": store.get("collectedAt"),
        "connectionsCollectedAt": connection_time,
        "runtime": bool(store.get("runtimeCounters")),
        # Only IDs are needed to exclude hot users from archived totals.
        "userIds": tuple(users) if store.get("runtimeCounters") else (),
        # Dashboard/user-list readers reuse this projection while the file
        # version is unchanged. Callers that do not need user rows omit it
        # before copying so heartbeats never duplicate the full user map.
        "users": copy.deepcopy(users),
        "nodeCumulativeCounters": copy.deepcopy(store.get("nodeCumulativeCounters")),
    }


def _reset_read_summary_cache() -> None:
    global _read_summary_key, _read_summary
    with _read_summary_lock:
        _read_summary_key = None
        _read_summary = None


def _accounting_collected_at(ledger_version: tuple, persisted_at: str | None) -> str | None:
    observation = _native_observation
    if observation is not None and observation[0] == ledger_version:
        return observation[1]
    return persisted_at


def _copy_read_summary(
    summary: dict[str, Any],
    ledger_version: tuple,
    include_users: bool,
    user_ids: list[str] | None = None,
) -> dict[str, Any]:
    result = {key: copy.deepcopy(value) for key, value in summary.items()
              if key != "users"}
    result["collectedAt"] = _accounting_collected_at(ledger_version, result["collectedAt"])
    if include_users:
        users = summary.get("users", {})
        if user_ids is not None:
            requested = set(user_ids)
            users = {user_id: row for user_id, row in users.items()
                     if user_id in requested}
        result["users"] = copy.deepcopy(users)
    return result


def _get_read_summary(
    include_users: bool = False,
    user_ids: list[str] | None = None,
) -> dict[str, Any]:
    global _read_summary_key, _read_summary
    # Never acquire traffic_lock here. A reader may run while a collector owns
    # it; atomic replacement and the before/after version check provide a
    # coherent file snapshot without blocking behind a complete collection.
    with _read_summary_lock:
        for _ in range(3):
            version = _store_version()
            if version == _read_summary_key and _read_summary is not None:
                return _copy_read_summary(_read_summary, version[0], include_users, user_ids)
            try:
                store = _read_store(include_connections=False)
                summary = _summarize_store(store)
            except Exception:
                _read_summary_key = None
                _read_summary = None
                raise
            if version == _store_version():
                _read_summary_key, _read_summary = version, summary
                return _copy_read_summary(summary, version[0], include_users, user_ids)
        # Do not associate an old sample with a newer on-disk version.
        _read_summary_key = None
        _read_summary = None
        raise OSError("traffic_store_changed_during_read")


def _publish_read_summary(
    store: dict[str, Any],
    committed: os.stat_result | tuple,
) -> None:
    global _read_summary_key, _read_summary
    # Cache maintenance must never make an accounting write fail or wait for a
    # dashboard cache miss. A skipped publication is rebuilt by the next reader.
    if not _read_summary_lock.acquire(blocking=False):
        return
    try:
        version = _store_version()
        matches = (_matches_file_version(version[0], committed)
                   if isinstance(committed, os.stat_result) else version[0] == committed)
        if not matches:
            return
        summary = _summarize_store(store)
        _read_summary_key, _read_summary = version, summary
    except (OSError, ValueError, TypeError, KeyError):
        _read_summary_key = None
        _read_summary = None
    finally:
        _read_summary_lock.release()


def _observation_metadata(
    collected_at: str | None,
    stale_after: float | None = None,
) -> dict[str, Any]:
    health = collection_health.get(str(TRAFFIC_PATH), {})
    reason = health.get("reason")
    # Pending policy execution does not erase a successful connection sample.
    # Other failures still make the observation unusable for current decisions.
    observation_reason = health.get("observationReason", reason)
    if "observationReason" not in health and reason and reason.startswith("enforcement_"):
        observation_reason = None
    stale_after = (SAMPLE_INTERVAL_SECONDS * 3
                   if stale_after is None else stale_after)
    freshness = sample_state(collected_at, not observation_reason,
                             stale_after, observation_reason)
    age = freshness["stalenessSeconds"]
    return {**freshness,
            "observationAvailable": age is not None and age >= 0,
            "staleAfterSeconds": stale_after,
            "enforcementAvailable": bool(collected_at) and not reason,
            "enforcementReason": reason}


def get_proxy_connection_count_snapshot() -> dict[str, Any]:
    """Read sampled connection counts without fetching/decoding all sessions."""
    try:
        summary = _get_read_summary()
    except (OSError, ValueError, TypeError, KeyError):
        return {"connections": None, "collectedAt": None, "available": False,
                **_observation_metadata(None)}
    collected_at = summary.get("connectionsCollectedAt")
    observation = _observation_metadata(
        collected_at, CONNECTION_SAMPLE_INTERVAL_SECONDS * 3
    )
    return {"connections": summary["connections"] if collected_at else None,
            "collectedAt": collected_at,
            "available": observation["telemetryAvailable"] and observation["enforcementAvailable"],
            **observation}


def get_user_traffic_store_snapshot(
    user_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Project cached user counters without reading connection details.

    The returned object intentionally keeps the traffic-store shape so it can
    be passed to ``get_user_traffic(store=...)``. Only requested user rows are
    copied; a cold first read still validates the complete traffic file.
    """
    summary = _get_read_summary(include_users=True, user_ids=user_ids)
    users = summary.pop("users", {})
    return {
        "version": 1,
        "users": users,
        "connections": {},
        "collectedAt": summary.get("collectedAt"),
        "connectionsCollectedAt": summary.get("connectionsCollectedAt"),
        "runtimeCounters": {"cached": True} if summary.get("runtime") else None,
        "nodeCumulativeCounters": summary.get("nodeCumulativeCounters"),
    }


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _empty_store() -> dict[str, Any]:
    return {"version": 1, "users": {}, "connections": {}, "collectedAt": None}


def _load_json_dict(path: Path, reason: str) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError, UnicodeError) as exc:
        raise OSError(reason) from exc
    if not isinstance(data, dict):
        raise OSError(reason)
    return data


def _validate_store_sections(data: dict[str, Any], reason: str) -> None:
    if not isinstance(data.get("users"), dict):
        raise OSError(reason)
    if not isinstance(data.get("connections", {}), dict):
        raise OSError(reason)
    for section in (data["users"], data.get("connections", {})):
        for item in section.values():
            if not isinstance(item, dict) or any(
                    type(item[field]) is not int or not 0 <= item[field] <= 2**63 - 1
                    for field in ("upload", "download") if field in item):
                raise OSError(f"{reason}_counters")


def _read_legacy_connection_store(expected_at: str | None) -> dict[str, Any] | None:
    if not isinstance(expected_at, str) or not expected_at:
        return None
    try:
        snapshot = _load_json_dict(_connection_store_path(), "traffic_connections_unreadable")
        if snapshot.get("collectedAt") != expected_at or not isinstance(snapshot.get("connections"), dict):
            return None
        _validate_store_sections({"users": {}, "connections": snapshot["connections"]},
                                 "traffic_connections_invalid")
    except OSError:
        return None
    return snapshot["connections"]


def _read_store(include_connections: bool = True) -> dict[str, Any]:
    if _prototype_ledger is not None:
        data = _prototype_ledger.read()
        if data is None:
            return _empty_store()
    else:
        if not TRAFFIC_PATH.exists():
            return _empty_store()
        data = _load_json_dict(TRAFFIC_PATH, "traffic_store_unreadable")
    _validate_store_sections(data, "traffic_store_invalid")
    data.setdefault("connections", {})
    data.setdefault("collectedAt", None)
    if data.get("connectionStorage") in _DETACHED_CONNECTION_STORAGE:
        snapshot = _matching_online_snapshot(data)
        data["connections"] = copy.deepcopy(snapshot.connections) if include_connections and snapshot else {}
        if data.get("connectionStorage") == "separate":
            data["_previousConnectionSample"] = data.get("connectionsCollectedAt")
        data["connectionsCollectedAt"] = snapshot.collected_at if snapshot else None
    return data


def _write_json_atomic(path: Path, data: dict[str, Any]) -> os.stat_result:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    fd, temp_name = tempfile.mkstemp(prefix=f"{path.stem}.", suffix=".json", dir=path.parent)
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_path, 0o600)
        committed = temp_path.stat()
        os.replace(temp_path, path)
        if os.name != "nt":
            from runtime_publication import sync_dir
            sync_dir(path.parent)
        return committed
    finally:
        temp_path.unlink(missing_ok=True)


def traffic_ledger_payload(data: dict[str, Any]) -> dict[str, Any]:
    """Project a mutable store to the durable ledger, including for the runtime journal."""
    ledger = {key: value for key, value in data.items() if key != "_previousConnectionSample"}
    storage = data.get("connectionStorage")
    if storage in _DETACHED_CONNECTION_STORAGE:
        ledger["connections"] = {}
        ledger["connectionsCollectedAt"] = (
            data.get("_previousConnectionSample", data.get("connectionsCollectedAt"))
            if storage == "separate" else None
        )
    return ledger


@runtime_metrics.timed("traffic_persistence")
def _write_store(
    data: dict[str, Any],
    *,
    persist_connections: bool = True,
) -> None:
    global _online_snapshot, _native_observation
    memory_sample = persist_connections and SPLIT_CONNECTION_STORE and bool(data.get("runtimeCounters"))
    ledger = traffic_ledger_payload(data)
    next_snapshot = None
    if memory_sample:
        ledger.update(connectionStorage="memory", connections={}, connectionsCollectedAt=None)
        ledger.pop("connectionCount", None)
        ledger.pop("connectionSnapshotId", None)
        collected_at = data.get("connectionsCollectedAt", data.get("collectedAt"))
        if collected_at is not None:
            connections = data.get("connections", {})
            _validate_store_sections({"users": {}, "connections": connections}, "traffic_connections_invalid")
            key = uuid.uuid4().hex
            next_snapshot = _OnlineSnapshot(
                TRAFFIC_PATH, key, collected_at, copy.deepcopy(connections),
                sum(1 for item in connections.values() if item.get("online", True)),
            )
            ledger["connectionSnapshotId"] = key
    elif persist_connections and ledger.get("connectionStorage") in _DETACHED_CONNECTION_STORAGE:
        # Turning off split storage takes effect with the next complete sample.
        ledger.pop("connectionStorage")
        ledger.pop("connectionCount", None)
        ledger.pop("connectionSnapshotId", None)
        ledger["connections"] = data["connections"]
        ledger["connectionsCollectedAt"] = data["connectionsCollectedAt"]
    if _prototype_ledger is not None:
        committed = _prototype_ledger.write(ledger)
    else:
        committed = _write_json_atomic(TRAFFIC_PATH, ledger)
    _native_observation = None
    if memory_sample:
        _online_snapshot = next_snapshot
    elif (ledger.get("connectionStorage") != "memory"
            and _online_snapshot is not None and _online_snapshot.path == TRAFFIC_PATH):
        _online_snapshot = None
    _publish_read_summary(ledger, committed)


def _connection_user_id(
    connection: dict[str, Any], auth_map: dict[str, str] | None = None
) -> str | None:
    for chain in connection.get("chains") or []:
        if isinstance(chain, str) and chain.startswith(USER_OUTBOUND_PREFIX):
            return chain[len(USER_OUTBOUND_PREFIX):]

    metadata = connection.get("metadata")
    candidates: list[Any] = []
    if isinstance(metadata, dict):
        candidates.extend(
            metadata.get(field)
            for field in ("inboundUser", "inbound_user", "authUser", "auth_user", "user")
        )
    candidates.extend(
        connection.get(field)
        for field in ("inboundUser", "inbound_user", "authUser", "auth_user", "user")
    )
    for value in candidates:
        if value is None:
            continue
        auth_name = str(value)
        if auth_map and auth_name in auth_map:
            return auth_map[auth_name]
        if auth_name.startswith("node-manager:"):
            return auth_name[len("node-manager:"):]
    return None


def _connection_ip(connection: dict[str, Any], *fields: str) -> str | None:
    metadata = connection.get("metadata")
    candidates = []
    if isinstance(metadata, dict):
        candidates.extend(metadata.get(field) for field in fields)
    candidates.extend(connection.get(field) for field in fields)
    for value in candidates:
        if not value:
            continue
        normalized = normalize_ip(value)
        if normalized is not None:
            return normalized
    return None


def _connection_source_ip(connection: dict[str, Any]) -> str | None:
    return _connection_ip(connection, "sourceIP", "source_ip")


def _normalized_source_cidrs(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return sorted(
        {
            normalized
            for source_ip in value
            if (normalized := normalize_ip(source_ip)) is not None
        }
    )


def _enforce_policies(
    store: dict[str, Any],
    connections_by_user: dict[str, list[dict[str, Any]]],
    policies: dict[str, dict[str, int | None]],
    sampled_at: float,
    *,
    remember_admissions: bool = False,
) -> tuple[dict[str, dict[str, Any]], set[str]]:
    enforcements: dict[str, dict[str, Any]] = {}
    connections_to_close: set[str] = set()
    active_cutoff = sampled_at - DEVICE_ACTIVE_WINDOW_SECONDS
    for user_id in set(store["users"]) | set(policies) | set(connections_by_user):
        connections = connections_by_user.get(user_id, [])
        user = store["users"].setdefault(user_id, {})
        previous_admissions = user.pop("admittedConnectionIds", ())
        policy = policies.get(user_id, {})
        traffic_limit = policy.get("trafficLimitBytes")
        max_source_ips = policy.get("maxSourceIps")
        max_connections = policy.get("maxConnections")
        user["trafficLimitBytes"] = traffic_limit
        user["maxSourceIps"] = max_source_ips
        user["maxConnections"] = max_connections
        if not native_accounting_proven(user):
            # Preserve the existing routing decision until historical provenance
            # is reconciled; don't add/subtract mixed counters or clear a block.
            user["quotaDecision"] = "legacy_mixed_traffic_review_required"
            continue
        user["status"] = "active"

        last_seen = user.get("sourceIpLastSeen")
        if not isinstance(last_seen, dict):
            last_seen = {}
        normalized_last_seen: dict[str, float] = {}
        for source_ip, seen_at in last_seen.items():
            try:
                seen_value = float(seen_at)
            except (TypeError, ValueError):
                continue
            normalized_ip = normalize_ip(source_ip)
            if normalized_ip and seen_value >= active_cutoff:
                normalized_last_seen[normalized_ip] = max(
                    seen_value, normalized_last_seen.get(normalized_ip, 0)
                )
        for connection in connections:
            source_ip = connection.get("sourceIp")
            if source_ip is not None:
                normalized_last_seen[str(source_ip)] = sampled_at
        user["sourceIpLastSeen"] = normalized_last_seen
        confidence = source_ip_diagnostics(
            [{"sourceIp": source} for source in normalized_last_seen]
            + [{"sourceIp": None} for connection in connections if connection.get("sourceIp") is None]
        )["sourceConfidence"]
        reliable_source_policy = confidence in {"observed", "idle"}
        user["sourceLimitDecision"] = (
            "not_configured" if not max_source_ips else "observed_address_only"
            if reliable_source_policy else "suspended_unreliable_source_review_required"
        )

        if traffic_limit and int(user.get("upload") or 0) + int(user.get("download") or 0) + peer_used_bytes(user, traffic_limit) >= traffic_limit:
            user["status"] = "traffic_limited"
            user["activeSourceIps"] = []
            user["blockedSourceIps"] = []
            connections_to_close.update(str(connection["id"]) for connection in connections)
            enforcements[user_id] = {"trafficBlocked": True, "blockedSourceIps": []}
            continue

        active_ips = set(normalized_last_seen)
        previous_allowed_ips = [
            normalize_ip(source_ip) for source_ip in user.get("activeSourceIps", [])
            if normalize_ip(source_ip) in active_ips
        ]
        previous_blocked_ips = {
            normalize_ip(source_ip)
            for source_ip in user.get("blockedSourceIps", [])
            if normalize_ip(source_ip)
        }
        if max_source_ips and reliable_source_policy:
            allowed = list(dict.fromkeys(previous_allowed_ips))[:max_source_ips]
            # Once a slot is available, release old rejected addresses so one
            # of them can become the next active source. While all slots stay
            # occupied, keep rejecting them even after their failed connection
            # falls out of the activity window.
            retained_blocked_ips = (
                previous_blocked_ips if len(allowed) >= max_source_ips else set()
            )
            allowed.extend(
                source_ip
                for source_ip in sorted(
                    active_ips - retained_blocked_ips,
                    key=lambda item: (-normalized_last_seen[item], item),
                )
                if source_ip not in allowed and len(allowed) < max_source_ips
            )
            allowed_set = set(allowed)
            blocked_ips = retained_blocked_ips | (active_ips - allowed_set)
        else:
            allowed_set = set(active_ips)
            blocked_ips = set()

        blocked_source_ips = sorted(blocked_ips)
        for connection in connections:
            source_ip = connection.get("sourceIp")
            if source_ip is not None and source_ip in blocked_ips:
                connections_to_close.add(str(connection["id"]))
        user["activeSourceIps"] = sorted(allowed_set)
        user["blockedSourceIps"] = blocked_source_ips
        user["status"] = "device_limited" if blocked_source_ips else "active"
        user["enforcedBlockedSourceIps"] = blocked_source_ips
        enforcements[user_id] = {
            "trafficBlocked": False,
            "blockedSourceIps": blocked_source_ips,
        }
        if max_connections:
            candidates = [item for item in connections if str(item["id"]) not in connections_to_close]
            admitted = set(previous_admissions)
            # Retain admitted sessions before new arrivals to avoid evicting long-lived connections.
            candidates.sort(key=lambda item: (
                not (item["id"] in admitted
                     or store["connections"].get(item["id"], {}).get("online", False)),
                str(item.get("startedAt") or ""), str(item["id"]),
            ))
            limit = int(max_connections)
            if remember_admissions and candidates:
                user["admittedConnectionIds"] = [item["id"] for item in candidates[:limit]]
            excess = candidates[limit:]
            connections_to_close.update(str(item["id"]) for item in excess)
            if excess and user["status"] == "active":
                user["status"] = "connection_limited"
    return enforcements, connections_to_close


def _apply_native_counters(store, snapshot, auth_map, active_ids=()) -> bool:
    import runtime_history as history
    import runtime_publication
    from singbox.runtime_client import RuntimeClient
    from .runtime_counters import apply_counters, finalize_retirements
    had_pending_retirements = bool((store.get("runtimeCounters") or {}).get("retirementPending"))
    snapshot = finalize_retirements(
        store, snapshot, RuntimeClient(),
        lambda data: _write_store(data, persist_connections=False),
    )
    aliases = runtime_publication.read_aliases()
    aliases.update(history.owners(row["user"] for row in snapshot["users"] if row["user"] not in auth_map))
    user_ids = {auth_map.get(row["user"]) or aliases.get(row["user"]) for row in snapshot["users"]}
    user_ids.update(auth_map.values())
    user_ids.update(active_ids)
    restored_usage = history.usage(user_ids - set(store["users"]) - {None})
    store["users"].update(restored_usage)
    counters_changed = apply_counters(store, snapshot, auth_map, aliases)
    return counters_changed or bool(restored_usage) or had_pending_retirements


def _archive_inactive_usage(store, active_ids):
    import runtime_history as history
    retained = {row.get("userId") for row in store.get("runtimeCounters", {}).get("rows", {}).values()}
    retained.update(row.get("userId") for row in store.get("connections", {}).values())
    cold = {uid: row for uid, row in store["users"].items() if uid not in active_ids and uid not in retained}
    history.archive_usage(cold)
    for uid in cold:
        del store["users"][uid]


def _claim_connection_sample(runtime_mode: bool) -> bool:
    global _last_connection_sample_monotonic
    if not runtime_mode or not SPLIT_CONNECTION_STORE:
        return True
    observed = time.monotonic()
    if (_last_connection_sample_monotonic is None
            or observed - _last_connection_sample_monotonic
            >= CONNECTION_SAMPLE_INTERVAL_SECONDS):
        _last_connection_sample_monotonic = observed
        return True
    return False


def get_expiration_connections() -> ExpirationConnections | None:
    observed = _expiration_observation
    if observed is None:
        return None
    path, sampled_at, max_age, index = observed
    if path != TRAFFIC_PATH or not 0 <= time.monotonic() - sampled_at <= max_age:
        return None
    return index


@runtime_metrics.timed("collector_sample")
def _sample_traffic() -> tuple[dict[str, dict[str, Any]], set[str], bool] | None:
    global _expiration_observation, _native_observation
    from singbox.runtime_client import enabled as runtime_enabled, RuntimeClient
    runtime_mode = runtime_enabled()
    if _prototype_ledger is not None and not (runtime_mode and SPLIT_CONNECTION_STORE):
        raise ValueError("prototype_traffic_requires_native_counters_and_in_memory_connections")
    connection_due = _claim_connection_sample(runtime_mode)
    snapshot = None
    if connection_due:
        sampled_at = time.monotonic()
        with runtime_metrics.measure("collector_connections"):
            snapshot = singbox_api.get_connections()
        if isinstance(snapshot, dict) and isinstance(snapshot.get("connections"), list):
            interval = (max(SAMPLE_INTERVAL_SECONDS, CONNECTION_SAMPLE_INTERVAL_SECONDS)
                        if runtime_mode and SPLIT_CONNECTION_STORE else SAMPLE_INTERVAL_SECONDS)
            _expiration_observation = (
                TRAFFIC_PATH, sampled_at, interval * 3,
                ExpirationConnections.from_rows(snapshot["connections"], USER_OUTBOUND_PREFIX),
            )
        else:
            _expiration_observation = None
    with runtime_metrics.measure("collector_native"):
        native_snapshot = RuntimeClient().counters() if runtime_mode else None
    if not connection_due:
        with traffic_lock:
            ledger_version = _ledger_version()
            store = _read_store(include_connections=False)
            with runtime_metrics.measure("collector_projection"):
                auth_map = get_user_monitoring_snapshot().auth_map
            changed = _apply_native_counters(store, native_snapshot, auth_map)
            collected_at = _now()
            if (changed is False and store.get("connectionStorage") == "memory"
                    and store.get("collectedAt") and ledger_version[1] is not None):
                if ledger_version != _ledger_version():
                    raise OSError("traffic_store_changed_during_collection")
                # The validated counters match this durable version. Keep the
                # accounting clock fresh independently of the connection clock.
                _native_observation = (ledger_version, collected_at)
            else:
                store.setdefault("connectionsCollectedAt", store.get("collectedAt"))
                store["collectedAt"] = collected_at
                _write_store(store, persist_connections=False)
        return {}, set(), False
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get("connections"), list):
        if native_snapshot is not None:
            with runtime_metrics.measure("collector_projection"):
                auth_map = get_user_monitoring_snapshot().auth_map
            with traffic_lock:
                store = _read_store()
                # Native counters can advance when connection telemetry fails;
                # that must not give the retained connection list a new time.
                store.setdefault("connectionsCollectedAt", store.get("collectedAt"))
                _apply_native_counters(store, native_snapshot, auth_map)
                _archive_inactive_usage(store, set(auth_map.values()))
                store["collectedAt"] = _now()
                _write_store(store, persist_connections=False)
        collection_health[str(TRAFFIC_PATH)] = {"reason": "api_unavailable",
                                                "observationReason": "api_unavailable"}
        connection_details.pop(str(TRAFFIC_PATH), None)
        logger.warning("traffic telemetry unavailable; retaining prior enforcement, review required")
        return None

    with runtime_metrics.measure("collector_projection"):
        monitoring = get_user_monitoring_snapshot()
    policies, auth_map = monitoring.policies, monitoring.auth_map
    sampled_at = time.time()
    with traffic_lock:
        store = _read_store(include_connections=False)
        previous_snapshot = _matching_online_snapshot(store)
        if previous_snapshot is not None:
            store["connections"] = previous_snapshot.connections
        elif store.get("connectionStorage") == "separate":
            # Use the old sidecar only during cutover, to retain earlier admissions.
            store["connections"] = _read_legacy_connection_store(store.get("_previousConnectionSample")) or {}
        if runtime_mode:
            _apply_native_counters(store, native_snapshot, auth_map, policies)
        elif store.get("runtimeCounters"):
            raise ValueError("runtime_counter_mode_requires_explicit_migration")
        previous_connections = store.get("connections", {})
        active_connections: dict[str, Any] = {}
        transient_details: dict[str, dict[str, Any]] = {}
        seen_connection_ids: set[str] = set()
        connections_by_user: dict[str, list[dict[str, Any]]] = {}
        collected_at = _now()
        for connection in snapshot["connections"]:
            if not isinstance(connection, dict):
                continue
            user_id = _connection_user_id(connection, auth_map)
            connection_id = connection.get("id")
            if not user_id or not connection_id:
                continue
            if not isinstance(connection_id, str) or connection_id in seen_connection_ids:
                raise ValueError("invalid_or_duplicate_connection_id")
            seen_connection_ids.add(connection_id)
            upload = connection.get("upload", 0)
            download = connection.get("download", 0)
            if any(type(value) is not int or not 0 <= value <= 2**63 - 1
                   for value in (upload, download)):
                raise ValueError("invalid_connection_counter")
            previous = previous_connections.get(connection_id, {})
            previous_upload = int(previous.get("upload") or 0)
            previous_download = int(previous.get("download") or 0)
            if previous and (previous.get("userId") != user_id or upload < previous_upload
                             or download < previous_download):
                raise ValueError("connection_identity_or_counter_reset")
            source_ip = _connection_source_ip(connection)
            metadata = connection.get("metadata")
            if not isinstance(metadata, dict):
                metadata = {}
            user = store["users"].setdefault(
                user_id, {"upload": 0, "download": 0, "updatedAt": collected_at}
            )
            if not runtime_mode:
                user["upload"] = int(user.get("upload") or 0) + max(0, upload - previous_upload)
                user["download"] = int(user.get("download") or 0) + max(0, download - previous_download)
            user["updatedAt"] = collected_at
            transient_details[connection_id] = {
                "destinationIp": _connection_ip(connection, "destinationIP", "destination_ip"),
                "destinationPort": metadata.get("destinationPort"),
                "host": metadata.get("host"),
            }
            active_connections[connection_id] = {
                "userId": user_id,
                "upload": upload,
                "download": download,
                "sourceIp": source_ip,
                "sourcePort": metadata.get("sourcePort"),
                "network": metadata.get("network"),
                "protocol": metadata.get("type"),
                "startedAt": connection.get("start"),
                # Stock VLESS/Clash telemetry has no verified per-device identity.
                "deviceId": None,
            }
            connections_by_user.setdefault(user_id, []).append(
                {"id": connection_id, "sourceIp": source_ip, "startedAt": connection.get("start")}
            )
        enforcements, connections_to_close = _enforce_policies(
            store, connections_by_user, policies, sampled_at,
            remember_admissions=runtime_mode and SPLIT_CONNECTION_STORE,
        )
        # Keep closed-session counters as baselines, but never report them as online.
        for connection_id, connection in active_connections.items():
            connection["online"] = connection_id not in connections_to_close
        store["connections"] = active_connections
        store["collectedAt"] = collected_at
        store["connectionsCollectedAt"] = collected_at
        store["nodeCumulativeCounters"] = singbox_api.cumulative_counters(snapshot)
        if runtime_mode:
            _archive_inactive_usage(store, set(auth_map.values()) | set(policies))
        _write_store(store)
        connection_details[str(TRAFFIC_PATH)] = transient_details

    return enforcements, connections_to_close, True


@runtime_metrics.timed("collector_enforcement")
def _synchronize_sample_enforcements(enforcements: dict[str, dict[str, Any]]) -> None:
    from singbox.runtime_client import enabled as runtime_enabled
    desired = {user_id: {"trafficBlocked": bool(value.get("trafficBlocked")),
                         "blockedSourceIps": []}
               for user_id, value in enforcements.items()}
    if not runtime_enabled():
        sync_user_enforcements(desired)
        return
    import runtime_write_queue
    token = runtime_write_queue.wait_timeout.set(0)
    try:
        sync_user_enforcements(desired)
    finally:
        runtime_write_queue.wait_timeout.reset(token)


def _collect_traffic() -> bool:
    # Native configuration writes can wait behind other user updates. Finish
    # the sampling frame first so raw core/native snapshots, the old baseline
    # and the complete mutable store are released before waiting on the writer.
    # Keep the existing collection transaction lock and enforcement ordering.
    sampled = _sample_traffic()
    if sampled is None:
        return False
    enforcements, connections_to_close, connection_sampled = sampled
    if not connection_sampled:
        # Native counters were persisted successfully. Keep the previous
        # connection observation and enforcement health untouched until the
        # next dedicated connection sample.
        return True

    enforcement_available = True
    try:
        # Source-IP limits are runtime decisions enforced by closing the
        # offending Clash connections. Persisting those volatile CIDRs into
        # sing-box would rewrite the full config and reload the process as
        # clients move between source addresses.
        enforcement_available = _enforcement_wait.run(str(TRAFFIC_PATH),
            lambda: _synchronize_sample_enforcements(enforcements))
    except Exception:
        enforcement_available = False
        logger.exception("could not synchronize sing-box user enforcement rules")
    for connection_id in connections_to_close:
        if not singbox_api.close_connection(connection_id):
            enforcement_available = False
    collection_health[str(TRAFFIC_PATH)] = {
        "reason": None if enforcement_available else (_enforcement_wait.reason or "enforcement_unavailable"),
        "observationReason": None}
    if not enforcement_available:
        connection_details.pop(str(TRAFFIC_PATH), None)
    return enforcement_available


def _collect_traffic_locked() -> bool:
    global _last_collection_finished_at
    try:
        return _collect_traffic()
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        collection_health[str(TRAFFIC_PATH)] = {"reason": "collection_or_persistence_failed"}
        connection_details.pop(str(TRAFFIC_PATH), None)
        logger.exception("traffic collection failed; no new enforcement applied")
        return False
    finally:
        _last_collection_finished_at = time.monotonic()


def collect_traffic() -> bool:
    # API requests and the background collector share one connection baseline.
    # Serialize complete samples so an older snapshot cannot overwrite a newer
    # baseline and cause traffic to be counted twice on the next pass.
    with collection_lock:
        return _collect_traffic_locked()


def request_traffic_refresh() -> Literal["collected", "unavailable", "coalesced", "rate_limited"]:
    if not collection_lock.acquire(blocking=False):
        return "coalesced"
    try:
        if (_last_collection_finished_at is not None
                and time.monotonic() - _last_collection_finished_at < SAMPLE_INTERVAL_SECONDS):
            return "rate_limited"
        return "collected" if _collect_traffic_locked() else "unavailable"
    finally:
        collection_lock.release()


def get_traffic_store_snapshot(*, include_connections: bool = True) -> dict[str, Any]:
    """Read one consistent traffic snapshot for a multi-user API response."""
    with traffic_lock:
        return _read_store(include_connections=include_connections)


def get_user_traffic(
    user_id: str,
    refresh: bool = False,
    available: bool | None = None,
    policy: dict[str, int | None] | None = None,
    store: dict[str, Any] | None = None,
    include_online: bool = True,
) -> dict[str, Any]:
    if refresh:
        available = collect_traffic()
    collection_reason = None
    if store is None:
        with traffic_lock:
            try:
                ledger_version = _ledger_version() if _native_observation else None
                store = _read_store(include_connections=include_online)
                if ledger_version is not None and ledger_version == _ledger_version():
                    store["collectedAt"] = _accounting_collected_at(ledger_version, store["collectedAt"])
            except OSError:
                store = _empty_store()
                available = False
                collection_reason = "traffic_store_unreadable"
    if collection_reason is None:
        collection_reason = collection_health.get(str(TRAFFIC_PATH), {}).get("reason")
    if available is None:
        available = store.get("collectedAt") is not None and not collection_reason
    freshness = sample_state(store.get("collectedAt"), bool(available),
                             SAMPLE_INTERVAL_SECONDS * 3, collection_reason)
    connections_collected_at = store.get(
        "connectionsCollectedAt", store.get("collectedAt")
    )
    connection_freshness = _observation_metadata(
        connections_collected_at,
        CONNECTION_SAMPLE_INTERVAL_SECONDS * 3,
    )
    user = store["users"].get(user_id)
    if user is None:
        from singbox.runtime_client import enabled
        if enabled() or store.get("runtimeCounters"):
            import runtime_history
            user = runtime_history.read_usage(user_id)
        user = user or {}
    policy = get_user_policies().get(user_id, {}) if policy is None else policy
    upload = int(user.get("upload") or 0)
    download = int(user.get("download") or 0)
    # The registry is authoritative even if telemetry fails or a limit was removed.
    traffic_limit = policy.get("trafficLimitBytes", user.get("trafficLimitBytes"))
    max_source_ips = policy.get("maxSourceIps", user.get("maxSourceIps"))
    max_connections = policy.get("maxConnections", user.get("maxConnections"))
    status = user.get("status", "active")
    accounting_proven = native_accounting_proven(user)
    if accounting_proven and traffic_limit and upload + download + peer_used_bytes(user, traffic_limit) >= int(traffic_limit):
        status = "traffic_limited"
    elif accounting_proven and status == "traffic_limited":
        status = "active"
    online_connections = None
    if (freshness["telemetryAvailable"]
            and connection_freshness["telemetryAvailable"] and include_online):
        details = connection_details.get(str(TRAFFIC_PATH), {})
        credential_id = hashlib.sha256(user_id.encode("utf-8")).hexdigest()[:24]
        online_connections = []
        for connection_id, item in store.get("connections", {}).items():
            if item.get("userId") != user_id or not item.get("online", True):
                continue
            online_connections.append({
                "id": connection_id,
                **{field: item.get(field) for field in (
                    "sourceIp", "sourcePort", "network", "protocol",
                    "startedAt", "upload", "download",
                )},
                **{field: details.get(connection_id, {}).get(field)
                   for field in ("destinationIp", "destinationPort", "host")},
                "deviceId": None,
                "credentialId": credential_id,
            })
    return {
        "userId": user_id,
        "upload": upload,
        "download": download,
        "total": upload + download,
        "peerObservedBytes": peer_used_bytes(user, traffic_limit),
        "quotaUsedBytes": upload + download + peer_used_bytes(user, traffic_limit) if accounting_proven else None,
        "nativeAccountingProven": accounting_proven,
        "available": freshness["telemetryAvailable"],
        "source": "singbox-runtime-cumulative" if store.get("runtimeCounters") else "clash-api-sampled",
        "collectedAt": store.get("collectedAt"),
        "trafficLimitBytes": traffic_limit,
        "maxSourceIps": max_source_ips,
        "maxConnections": max_connections,
        "connectionLimitSupported": True,
        "activeSourceIps": user.get("activeSourceIps", []),
        "onlineConnections": online_connections,
        "sourceIpActiveWindowSeconds": DEVICE_ACTIVE_WINDOW_SECONDS,
        "blockedSourceIps": (user.get("blockedSourceIps", [])
                             if freshness["telemetryAvailable"]
                             and connection_freshness["telemetryAvailable"] else []),
        "connectionsCollectedAt": connections_collected_at,
        "connectionSampleAgeSeconds": connection_freshness["stalenessSeconds"],
        "connectionStaleAfterSeconds": connection_freshness["staleAfterSeconds"],
        "connectionStale": connection_freshness["stale"],
        "connectionAvailable": connection_freshness["telemetryAvailable"],
        **source_ip_diagnostics(online_connections),
        **connection_summary(online_connections),
        **freshness,
        "measurementQuality": ("runtime_cumulative_since_baseline" if store.get("runtimeCounters") else "sampled_lower_bound") if accounting_proven else "legacy_mixed_review_required",
        "measuredTotal": upload + download if freshness["telemetryAvailable"] and accounting_proven else None,
        "lastKnownTotal": upload + download if store.get("collectedAt") else None,
        "quotaDecision": "legacy_mixed_traffic_review_required" if not accounting_proven else ("runtime_cumulative_enforcement" if store.get("runtimeCounters") else "legacy_sampled_enforcement") if freshness["telemetryAvailable"]
                         else "retain_prior_enforcement_review_required",
        "sourceLimitDecision": user.get("sourceLimitDecision", "not_evaluated"),
        "alertRequired": (not accounting_proven or not freshness["telemetryAvailable"] or
                          not connection_freshness["telemetryAvailable"] or
                          user.get("sourceLimitDecision") == "suspended_unreliable_source_review_required"),
        "policyStatus": "source_limited" if status == "device_limited" else status,
        "status": status,
    }


def get_traffic_totals(refresh: bool = True) -> dict[str, Any]:
    available = collect_traffic() if refresh else None
    try:
        summary = _get_read_summary()
    except OSError:
        summary = _summarize_store(_empty_store())
        available = False
        collection_health[str(TRAFFIC_PATH)] = {"reason": "traffic_store_unreadable"}
    if available is None:
        available = (summary.get("collectedAt") is not None
                     and not collection_health.get(str(TRAFFIC_PATH), {}).get("reason"))
    freshness = sample_state(summary.get("collectedAt"), bool(available),
                             SAMPLE_INTERVAL_SECONDS * 3,
                             collection_health.get(str(TRAFFIC_PATH), {}).get("reason"))
    upload, download = summary["upload"], summary["download"]
    if summary["runtime"]:
        import runtime_history
        cold_upload, cold_download = runtime_history.archived_totals(summary["userIds"])
        upload += cold_upload
        download += cold_download
    return {
        "upload": upload,
        "download": download,
        "total": upload + download,
        "available": freshness["telemetryAvailable"],
        "source": "singbox-runtime-cumulative" if summary["runtime"] else "clash-api-sampled",
        "collectedAt": summary.get("collectedAt"),
        **{key: value for key, value in _observation_metadata(summary.get("collectedAt")).items()
           if key in ("observationAvailable", "staleAfterSeconds", "enforcementAvailable", "enforcementReason")},
        **freshness,
        "measurementQuality": "runtime_cumulative_since_baseline" if summary["runtime"] else "sampled_lower_bound",
        "measuredTotal": upload + download if freshness["telemetryAvailable"] else None,
        "lastKnownTotal": upload + download if summary.get("collectedAt") else None,
        "nodeCumulativeCounters": summary.get("nodeCumulativeCounters")
                                  if freshness["telemetryAvailable"] else None,
        "alertRequired": not freshness["telemetryAvailable"],
    }


def delete_user_traffic(user_id: str) -> None:
    with collection_lock:
        with traffic_lock:
            store = _read_store()
            from singbox.runtime_client import enabled
            if (enabled() or store.get("runtimeCounters")) and user_id in store["users"]:
                import runtime_history
                runtime_history.archive_usage({user_id: store["users"][user_id]})
            store["users"].pop(user_id, None)
            store["connections"] = {
                connection_id: item
                for connection_id, item in store.get("connections", {}).items()
                if item.get("userId") != user_id
            }
            _write_store(store, persist_connections=store.get("connectionStorage") != "separate")


def reset_user_traffic(user_id: str, renewal_key: str | None = None) -> dict[str, Any]:
    """Reset usage while retaining native and legacy sampling baselines."""
    with collection_lock:
        with traffic_lock:
            store = _read_store(include_connections=False)
            from singbox.runtime_client import enabled
            if (enabled() or store.get("runtimeCounters")) and user_id not in store["users"]:
                import runtime_history
                store["users"].update(runtime_history.usage([user_id]))
            user = store["users"].setdefault(user_id, {})
            if renewal_key is not None and user.get("lastRenewalResetKey") == renewal_key:
                return {"success": True, "userId": user_id, "trafficReset": False}
            clear_for_reset(user)
            if renewal_key is None:
                user["lastManualTrafficResetAt"] = int(datetime.now(timezone.utc).timestamp() * 1000000)
            user.update(
                {
                    "upload": 0,
                    "download": 0,
                    "activeSourceIps": [],
                    "blockedSourceIps": [],
                    "sourceIpLastSeen": {},
                    "status": "active",
                    "updatedAt": _now(),
                }
            )
            if renewal_key is not None:
                user["lastRenewalResetKey"] = renewal_key
            _write_store(store, persist_connections=False)

    sync_user_enforcements(
        {user_id: {"trafficBlocked": False, "blockedSourceIps": []}}
    )
    return {"success": True, "userId": user_id, "trafficReset": True}


def _collector_loop() -> None:
    while not stop_event.is_set():
        try:
            collect_traffic()
        except Exception:
            logger.exception("traffic collection failed")
        if stop_event.wait(SAMPLE_INTERVAL_SECONDS):
            break


def start_traffic_collector() -> None:
    global collector_thread
    if collector_thread and collector_thread.is_alive():
        return
    stop_event.clear()
    collector_thread = threading.Thread(
        target=_collector_loop, name="node-manager-traffic", daemon=True
    )
    collector_thread.start()


def stop_traffic_collector() -> None:
    global _last_connection_sample_monotonic, _expiration_observation, _online_snapshot
    global _native_observation
    stop_event.set()
    if collector_thread and collector_thread.is_alive():
        collector_thread.join(timeout=SAMPLE_INTERVAL_SECONDS + 1)
    connection_details.clear()
    _last_connection_sample_monotonic = None
    _expiration_observation = None
    _online_snapshot = None
    _native_observation = None
    _reset_read_summary_cache()
