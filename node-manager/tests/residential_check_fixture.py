"""Shared offline fixture for ordinary-protocol ownership proofs."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
with tempfile.TemporaryDirectory() as import_temp, \
        patch.dict(os.environ, {"NODE_MANAGER_CONFIG": str(Path(import_temp) / "absent.yaml")}), \
        patch.object(requests, "get", side_effect=requests.RequestException("offline import")), \
        patch.object(socket.socket, "connect", side_effect=OSError("offline import")):
    import main
    import residential_owner_adoption as adoption
    import residential_renewal_reopen as reopen


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class ResidentialCheckFixture(unittest.TestCase):
    def setUp(self):
        self.expiry = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(days=2)
        self.uuid = "12345678-1234-4234-8234-123456789abc"
        self.password = "fixture-residential-password-DO-NOT-RETURN"
        self.username = "fixture-residential-username-DO-NOT-RETURN"
        self.identity = ["192.0.2.42", 1080, self.username, self.password]
        self.target = "res-" + "a" * 32
        self.previous = "res-retired-fixture"
        self.target_tag = adoption.manager.USER_OUTBOUND_PREFIX + self.target
        self.auth_name = adoption.manager._auth_name(self.target)
        self.registry = {"users": {self.target: {
            "expiresAt": self.expiry.isoformat(),
            "accessEnabled": True,
            "resourceId": 43,
            "userIpResourceId": 43,
            "subscriptionId": 41,
            "accessProfileId": 42,
        }}}
        self.data = {
            "inbounds": [
                {"type": "vless", "tag": adoption.config.singbox.vless_tag,
                 "users": [{"name": self.auth_name, "uuid": self.uuid}]},
                {"type": "vmess", "tag": adoption.config.singbox.vmess_tag,
                 "users": [{"name": self.auth_name, "uuid": self.uuid}]},
                {"type": "trojan", "tag": adoption.config.singbox.trojan_tag,
                 "users": [{"name": self.auth_name, "password": self.uuid}]},
                {"type": "socks", "tag": adoption.config.singbox.socks_tag,
                 "users": [{"username": self.target, "password": self.uuid}]},
            ],
            "outbounds": [{"type": "socks", "tag": self.target_tag,
                           "server": self.identity[0], "server_port": self.identity[1],
                           "username": self.username, "password": self.password}],
            "route": {"rules": [{"auth_user": [self.auth_name, self.target], "outbound": self.target_tag}]},
        }
        self.runtime = {"success": True, "routingReady": True,
                        "runtimeReason": None, "recoveryReason": None}

    def assert_redacted(self, value):
        rendered = json.dumps(value, sort_keys=True)
        for sensitive in (self.uuid, self.username, self.password):
            self.assertNotIn(sensitive, rendered)
        self.assertNotIn("uuidSha256", rendered)
        self.assertNotIn("proxySha256", rendered)

    def patch_reads(self, module, extra=()):
        config = getattr(module, "config", adoption.config)
        self.enterContext(patch.object(config.security, "token", "offline-test-token"))
        self.enterContext(patch.object(config.security, "allowed_cidrs", ""))
        self.enterContext(patch.object(module.manager, "_config_lock", side_effect=__import__("contextlib").nullcontext))
        self.read_config = self.enterContext(patch.object(
            module.manager, "read_config", side_effect=lambda: copy.deepcopy(self.data)))
        self.read_registry = self.enterContext(patch.object(
            module.manager, "read_registry", side_effect=lambda: copy.deepcopy(self.registry)))
        self.read_runtime = self.enterContext(patch.object(
            module, "core_runtime_status", side_effect=lambda: copy.deepcopy(self.runtime)))
        return self.read_config, self.read_registry, self.read_runtime
