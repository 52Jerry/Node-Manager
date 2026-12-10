"""Replay the Node Manager traffic benchmark against JSON and a local prototype."""

import argparse
import ctypes
import importlib.util
import json
import math
import os
import statistics
import sys
import tempfile
import time
from contextlib import ExitStack, closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


def process_write_counter():
    if os.name == "nt":
        from ctypes import wintypes

        class IOCounters(ctypes.Structure):
            _fields_ = [(name, ctypes.c_ulonglong) for name in (
                "reads", "writes", "other", "read_bytes", "write_bytes", "other_bytes",
            )]

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        handle = kernel.GetCurrentProcess()
        get_io = kernel.GetProcessIoCounters
        get_io.argtypes = [wintypes.HANDLE, ctypes.POINTER(IOCounters)]
        get_io.restype = wintypes.BOOL
        counters = IOCounters()

        def written():
            if not get_io(handle, ctypes.byref(counters)):
                raise ctypes.WinError(ctypes.get_last_error())
            return counters.write_bytes

        return written, "Windows WriteTransferCount"

    def written():
        return int(next(line.split()[1] for line in Path("/proc/self/io").read_text().splitlines()
                        if line.startswith("wchar:")))

    return written, "Linux process wchar"


def summarize(rows):
    elapsed = sorted(row[0] for row in rows)
    return {
        "rounds": len(rows),
        "p50_ms": round(statistics.median(elapsed), 2),
        "p95_ms": round(elapsed[math.ceil(len(elapsed) * 0.95) - 1], 2),
        "bytes": sum(row[1] for row in rows),
        "commits_per_round": sorted({row[2] for row in rows}),
    }


def workload(users, connections):
    ids = [f"customer-{uid:06d}" for uid in range(users)]
    protocols = ("socks", "vless", "vmess")
    auth_map = {}
    policies = {}
    credentials = []
    sessions = []
    for i, uid in enumerate(ids):
        policies[uid] = {"trafficLimitBytes": 20_000_000_000, "maxSourceIps": None,
                         "maxConnections": 8 if i % 5 == 0 else None}
        for j in range(2):
            protocol = protocols[(i + j) % 3]
            auth_map[f"{uid}:{protocol}"] = uid
            credentials.append({"id": f"{i*2+j:032x}", "inbound": protocol, "user": f"{uid}:{protocol}",
                                "upload": 100_000 + i, "download": 400_000 + i, "retirable": False})
    for i in range(connections):
        uid = i % users
        sessions.append({
            "id": f"connection-{i:08x}", "chains": [f"node-manager-out:{ids[uid]}"],
            "upload": 5000 + i, "download": 19000 + i, "start": "2026-12-06T00:00:00Z",
            "metadata": {"sourceIP": f"203.0.113.{1+uid%254}", "sourcePort": 10000+i%55000,
                         "destinationIP": "198.51.100.3", "destinationPort": 443,
                         "network": "tcp", "type": protocols[uid % 3], "host": "bench.invalid"},
        })
    return ids, SimpleNamespace(auth_map=auth_map, policies=policies), credentials, sessions


def run_case(label, users, connections, blocks, active, temp, modules, backend, runtime_client, written):
    ids, monitoring, credentials, sessions = workload(users, connections)
    results = {key: {"full": [], "native": []} for key in modules}
    wire = {}
    for key, module in modules.items():
        module.stop_traffic_collector()
        module.TRAFFIC_PATH = temp / label / key / "traffic.json"
        module.SPLIT_CONNECTION_STORE = True
    with ExitStack() as stack:
        candidate = modules[backend]
        ledger_type, suffix = {
            "wal": (candidate.SQLiteTrafficLedger, ".sqlite3"),
            "append": (candidate.AppendTrafficLedger, ".journal"),
        }[backend]
        ledger = stack.enter_context(closing(ledger_type(candidate.TRAFFIC_PATH.with_suffix(suffix))))
        stack.enter_context(patch.object(candidate, "_prototype_ledger", ledger))
        stack.enter_context(patch.object(runtime_client, "enabled", return_value=True))
        stack.enter_context(patch.object(runtime_client.RuntimeClient, "counters",
                                         new=lambda self: json.loads(wire["native"])))
        stack.enter_context(patch.object(candidate.singbox_api, "get_connections",
                                         new=lambda: json.loads(wire["connections"])))
        for module in modules.values():
            stack.enter_context(patch.object(module, "get_user_monitoring_snapshot",
                                             return_value=monitoring))
        for tick in range(-3, blocks * 3):
            due = tick % 3 == 0
            if active:
                cohort = tick % 10
                for i in range(cohort, users, 10):
                    credentials[i * 2]["upload"] += 300
                    credentials[i * 2]["download"] += 1400
                for i, session in enumerate(sessions):
                    if (i % users) % 10 == cohort:
                        session["upload"] += 100
                        session["download"] += 350
            wire["native"] = json.dumps({"instanceId": "bench-core", "counterVersion": 2,
                                         "users": credentials}, separators=(",", ":"))
            if due:
                wire["connections"] = json.dumps({"connections": sessions,
                    "uploadTotal": sum(row["upload"] for row in sessions),
                    "downloadTotal": sum(row["download"] for row in sessions)},
                    separators=(",", ":"))
            for key in (("json", backend) if tick % 2 == 0 else (backend, "json")):
                module = modules[key]
                with patch.object(module, "_claim_connection_sample", return_value=due):
                    version = module._ledger_version()
                    before = written()
                    start = time.perf_counter()
                    sample = module._sample_traffic()
                    elapsed = (time.perf_counter() - start) * 1000
                    written_bytes = written() - before
                    committed = int(version != module._ledger_version())
                assert sample is not None and sample[2] == due and not sample[1]
                assert committed == int(due or active)
                if tick >= 0:
                    results[key]["full" if due else "native"].append((elapsed, written_bytes, committed))
            if tick == -1:
                ledger.checkpoint()
            if tick >= 0 and (tick + 1) % 15 == 0 and tick + 1 < blocks * 3:
                print(f"{label}: {tick + 1}/{blocks * 3} rounds per backend", flush=True)
        before = written()
        start = time.perf_counter()
        ledger.checkpoint()
        checkpoint_ms = (time.perf_counter() - start) * 1000
        checkpoint_bytes = written() - before
        for module in modules.values():
            store = module._read_store(include_connections=False)
            assert len(store["runtimeCounters"]["rows"]) == 2 * users
            assert len(store["users"]) == users
            assert store["users"][ids[0]]["upload"] == credentials[0]["upload"] + credentials[1]["upload"]
        print(json.dumps({
            "case": label, "users": users, "connections": connections,
            "backends": {key: {kind: summarize(rows) for kind, rows in rounds.items()}
                         for key, rounds in results.items()},
            f"{backend}_final_checkpoint_bytes": checkpoint_bytes,
            f"{backend}_final_checkpoint_ms": round(checkpoint_ms, 2),
        }), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=("wal", "append"), default="wal")
    parser.add_argument("--blocks", type=int, default=20, help="one full and two counter rounds per block")
    parser.add_argument("--temp-dir", type=Path, default=Path.cwd(), help="parent of the temporary databases")
    args = parser.parse_args()
    if args.blocks < 1:
        parser.error("--blocks must be positive")
    repo = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(repo / "node-manager"))
    written, io_method = process_write_counter()
    with tempfile.TemporaryDirectory(prefix="node-manager-traffic-bench-", dir=args.temp_dir) as name:
        temp = Path(name)
        os.environ["NODE_MANAGER_CONFIG"] = str(temp / "absent.yaml")
        os.environ["NODE_MANAGER_RUNTIME_STATE_DIR"] = str(temp / "runtime")
        os.environ.pop("NODE_MANAGER_CONNECTION_STORE", None)
        from monitor import traffic
        from singbox import runtime_client

        spec = importlib.util.spec_from_file_location("monitor._json_traffic_benchmark", traffic.__file__)
        json_traffic = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = json_traffic
        spec.loader.exec_module(json_traffic)
        modules = {"json": json_traffic, args.backend: traffic}
        print(json.dumps({"write_counter": io_method, "temporary_volume": temp.drive,
                          "cadence": "1 full + 2 native per block", "backend": args.backend}), flush=True)
        run_case("active", 5000, 20000, args.blocks, True, temp, modules, args.backend, runtime_client, written)
        run_case("stress", 10000, 50000, args.blocks, True, temp, modules, args.backend, runtime_client, written)
        run_case("idle", 5000, 20000, min(args.blocks, 5), False, temp, modules, args.backend, runtime_client, written)


if __name__ == "__main__":
    main()
