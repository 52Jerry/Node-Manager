"""Readiness evidence for ordinary VLESS, VMess and SOCKS ownership checks."""
from __future__ import annotations

from singbox import manager


def core_runtime_status() -> dict:
    """Return redacted sing-box readiness without reading WireGuard state."""
    result = {
        "success": False,
        "routingReady": False,
        "runtimeReason": None,
        "recoveryReason": None,
    }
    try:
        with manager._config_lock():
            manager.read_config()
            manager.read_registry()
        from singbox.runtime_client import enabled as runtime_enabled

        if runtime_enabled():
            import runtime_publication

            with manager._config_lock():
                runtime = runtime_publication.verify_current()
            result.update(
                success=True,
                routingReady=True,
                runtimeMode=True,
                revision=runtime.get("revision"),
                contentHash=runtime.get("contentHash"),
            )
            return result

        if not manager.is_singbox_running():
            result["runtimeReason"] = "CORE_NOT_RUNNING"
            return result
        result.update(success=True, routingReady=True, runtimeMode=False)
    except manager.SingboxConfigError:
        result["runtimeReason"] = "CORE_CONFIGURATION_INVALID"
    except (OSError, RuntimeError, ValueError):
        result["runtimeReason"] = "CORE_STATUS_UNAVAILABLE"
    return result
