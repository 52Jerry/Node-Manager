"""Background health checker for upstream SOCKS outbounds.

Periodically TCP-probes the upstream endpoints used by SOCKS outbounds.
Dead outbounds are logged as warnings for manual review — no auto-deletion.
"""
from __future__ import annotations

import concurrent.futures
from collections import OrderedDict
import logging
import socket
import threading
from typing import Any

from config import config
from singbox.manager import (
    USER_OUTBOUND_PREFIX,
    read_config,
)

logger = logging.getLogger(__name__)

stop_event = threading.Event()
collector_thread: threading.Thread | None = None

_failure_counts: dict[tuple[str, str, int], int] = {}
_lock = threading.Lock()
_lifecycle_lock = threading.Lock()

# Keep one unresolved record per tag, bounded even during a prolonged outage.
# The most recently confirmed failures remain available for manual review.
MAX_DEAD_OUTBOUNDS = 1000
_dead_outbounds: OrderedDict[str, dict[str, Any]] = OrderedDict()


def _extract_outbounds() -> list[dict[str, Any]] | None:
    """Return all socks outbounds with their tag, server, and port."""
    try:
        data = read_config()
    except Exception:
        logger.exception("could not read sing-box config")
        # A read failure does not prove that configured outbounds were deleted.
        return None

    if not isinstance(data, dict) or not isinstance(data.get("outbounds", []), list):
        logger.warning("invalid sing-box outbound configuration")
        return None

    result = []
    for ob in data.get("outbounds", []):
        if not isinstance(ob, dict):
            logger.warning("invalid sing-box outbound configuration")
            return None
        if ob.get("type") != "socks":
            continue
        tag = ob.get("tag", "")
        if not isinstance(tag, str) or not tag.startswith(USER_OUTBOUND_PREFIX):
            continue
        server = ob.get("server", "")
        port = ob.get("server_port", 0)
        if not isinstance(server, str) or not server or type(port) is not int or not 1 <= port <= 65535:
            logger.warning("invalid managed SOCKS endpoint")
            return None
        result.append({"tag": tag, "server": server, "port": port})
    return result


def _check_tcp(host: str, port: int, timeout: float = 5.0) -> bool:
    """Return True if a TCP connection to host:port succeeds."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _user_id_from_tag(tag: str) -> str:
    """Extract user ID from outbound tag like 'node-manager-out:AbC123'."""
    if tag.startswith(USER_OUTBOUND_PREFIX):
        return tag[len(USER_OUTBOUND_PREFIX):]
    return tag


def _prune_removed_outbounds(active: dict[str, tuple[str, int]]) -> None:
    """Drop evidence for removed or rebound outbounds."""
    with _lock:
        for key in list(_failure_counts):
            tag, server, port = key
            if active.get(tag) != (server, port):
                _failure_counts.pop(key, None)
        for tag, entry in list(_dead_outbounds.items()):
            if active.get(tag) != (entry["server"], entry["port"]):
                _dead_outbounds.pop(tag, None)


def _record_probe_result(ob: dict[str, Any], ok: bool, fail_threshold: int) -> dict[str, Any] | None:
    """Update bounded review state; callers perform network I/O outside the lock."""
    tag = ob["tag"]
    endpoint = (ob["server"], ob["port"])
    key = (tag, *endpoint)
    with _lock:
        if ok:
            _failure_counts.pop(key, None)
            _dead_outbounds.pop(tag, None)
            return None

        failures = _failure_counts.get(key, 0) + 1
        _failure_counts[key] = failures
        if failures < fail_threshold:
            return None

        dead_info = {
            "userId": _user_id_from_tag(tag),
            "tag": tag,
            "server": ob["server"],
            "port": ob["port"],
            "failCount": failures,
        }
        newly_dead = tag not in _dead_outbounds
        _dead_outbounds[tag] = dead_info
        _dead_outbounds.move_to_end(tag)
        while len(_dead_outbounds) > MAX_DEAD_OUTBOUNDS:
            _dead_outbounds.popitem(last=False)
        # Preserve the original consecutive-failure threshold cycle, while
        # retaining only one unresolved record instead of appending duplicates.
        _failure_counts.pop(key, None)
        return dict(dead_info) if newly_dead else None


def _health_check_loop(interval: int, fail_threshold: int, tcp_timeout: float, batch_size: int) -> None:
    """Main loop: every ``interval`` seconds, probe all outbounds."""
    logger.info("health checker started: interval=%ds, fail_threshold=%d, tcp_timeout=%.1fs",
                interval, fail_threshold, tcp_timeout)

    # Reuse worker threads across batches and rounds rather than repeatedly
    # creating thousands of short-lived workers on a large node. Submission
    # remains bounded to one batch; the context cleans up on normal/error exit.
    with concurrent.futures.ThreadPoolExecutor(
        max_workers=min(batch_size, 50), thread_name_prefix="health-probe"
    ) as pool:
        while not stop_event.is_set():
            outbounds = _extract_outbounds()
            if outbounds is None:
                if stop_event.wait(interval):
                    break
                continue

            _prune_removed_outbounds({ob["tag"]: (ob["server"], ob["port"]) for ob in outbounds})
            if not outbounds:
                logger.debug("no socks outbounds to check")
                if stop_event.wait(interval):
                    break
                continue

            logger.debug("checking %d upstream outbounds", len(outbounds))

            newly_dead: list[dict[str, Any]] = []
            checked = 0
            alive = 0
            failed = 0
            by_endpoint: dict[tuple[str, int], list[dict[str, Any]]] = {}
            for ob in outbounds:
                by_endpoint.setdefault((ob["server"], ob["port"]), []).append(ob)
            endpoints = list(by_endpoint)

            for start in range(0, len(endpoints), batch_size):
                if stop_event.is_set():
                    break

                batch = endpoints[start:start + batch_size]
                future_map = {
                    pool.submit(_check_tcp, server, port, tcp_timeout): (server, port)
                    for server, port in batch
                }
                for future in concurrent.futures.as_completed(future_map):
                    try:
                        ok = future.result()
                    except Exception as error:
                        logger.warning("upstream TCP probe could not complete: %s", type(error).__name__)
                        continue
                    members = by_endpoint[future_map[future]]
                    if ok:
                        alive += len(members)
                    else:
                        failed += len(members)
                    for ob in members:
                        dead_info = _record_probe_result(ob, ok, fail_threshold)
                        if dead_info is not None:
                            newly_dead.append(dead_info)
                    checked += len(members)

            with _lock:
                total_dead = len(_dead_outbounds)

            # Log warnings for newly dead outbounds
            if newly_dead:
                logger.warning("DEAD OUTBOUNDS DETECTED: %d new, %d unresolved; full list available via node-manager API", len(newly_dead), total_dead)
                for d in newly_dead[:10]:
                    logger.warning(
                        "  [DEAD] user=%s server=%s:%d tag=%s fail_count=%d",
                        d["userId"], d["server"], d["port"], d["tag"], d["failCount"],
                    )
                if len(newly_dead) > 10:
                    logger.warning("%d additional dead outbounds retained for API review", len(newly_dead) - 10)

            logger.debug("health check complete: checked=%d, alive=%d, failed=%d, newly_dead=%d, total_dead=%d",
                        checked, alive, failed, len(newly_dead), total_dead)

            if stop_event.wait(interval):
                break

    logger.info("health checker stopped")


def get_dead_outbounds() -> list[dict[str, Any]]:
    """Return bounded unresolved failures for heartbeat reporting."""
    with _lock:
        return [dict(item) for item in _dead_outbounds.values()]


def clear_dead_outbounds() -> None:
    """Clear the dead outbound list after manual cleanup."""
    with _lock:
        _dead_outbounds.clear()


def start_health_checker() -> None:
    """Start the background health checker thread."""
    global collector_thread

    interval = config.monitoring.health_check_interval_seconds
    if interval <= 0:
        logger.info("health checker disabled (interval=0)")
        return

    fail_threshold = config.monitoring.health_check_fail_threshold
    tcp_timeout = config.monitoring.health_check_tcp_timeout_seconds
    batch_size = config.monitoring.health_check_batch_size

    with _lifecycle_lock:
        if collector_thread is not None and collector_thread.is_alive():
            return
        stop_event.clear()
        collector_thread = threading.Thread(
            target=_health_check_loop,
            args=(interval, fail_threshold, tcp_timeout, batch_size),
            daemon=True,
            name="health-checker",
        )
        collector_thread.start()


def stop_health_checker() -> None:
    """Signal stop; in-flight probes/DNS may outlive the bounded join below."""
    with _lifecycle_lock:
        stop_event.set()
        thread = collector_thread
    if thread is not None:
        thread.join(timeout=10)
