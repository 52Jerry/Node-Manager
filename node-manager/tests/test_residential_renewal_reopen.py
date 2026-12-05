"""Offline ABSENT/EXISTING_EXACT checks for renewal reopen."""
import copy
import json
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient

from residential_check_fixture import (
    ResidentialCheckFixture, adoption, digest, main, reopen,
)


class RenewalReopenTests(ResidentialCheckFixture):
    def setUp(self):
        super().setUp()
        self.previous = reopen.PREVIOUS
        self.target = reopen.TARGET
        self.target_tag = adoption.manager.USER_OUTBOUND_PREFIX + self.target
        self.auth_name = adoption.manager._auth_name(self.target)
        self.registry["users"] = {self.target: {
            "expiresAt": self.expiry.isoformat(), "accessEnabled": True,
            "resourceId": 2363, "userIpResourceId": 2363,
            "subscriptionId": 2359, "accessProfileId": 2359,
        }}
        for inbound in self.data["inbounds"]:
            for auth in inbound["users"]:
                if auth.get("name") == adoption.manager._auth_name("res-" + "a" * 32):
                    auth["name"] = self.auth_name
                if auth.get("username") == "res-" + "a" * 32:
                    auth["username"] = self.target
        self.data["outbounds"][0]["tag"] = self.target_tag
        self.data["route"]["rules"] = [{"auth_user": [self.auth_name, self.target], "outbound": self.target_tag}]
        self.request = reopen.ReopenCheck(
            subscriptionId=2359, resourceId=2363, accessProfileId=2359,
            previousNodeUserId=self.previous, targetUserId=self.target,
            uuidSha256=digest(self.uuid),
            proxySha256=digest(json.dumps(self.identity, ensure_ascii=False, separators=(",", ":"))),
            expiresAt=self.expiry)

    def evaluate(self):
        before = copy.deepcopy((self.data, self.registry, self.runtime))
        result = reopen.evaluate(self.request, self.data, self.registry, self.runtime)
        self.assertEqual((self.data, self.registry, self.runtime), before)
        self.assertEqual(set(result["checks"]), set(reopen.CHECK_NAMES))
        self.assert_redacted(result)
        return result

    def make_absent(self):
        self.registry["users"] = {}
        for inbound in self.data["inbounds"]:
            inbound["users"] = []
        self.data["outbounds"] = []
        self.data["route"]["rules"] = []

    def assert_rejected(self, check):
        result = self.evaluate()
        self.assertFalse(result["ready"], result)
        self.assertFalse(result["checks"][check], result)

    def test_existing_exact_proof_is_ready_without_wireguard_state(self):
        result = self.evaluate()
        self.assertEqual(result["phase"], "EXISTING_EXACT")
        self.assertTrue(result["ready"], result)
        self.assertTrue(result["checks"]["wireguardStateCompatible"])

    def test_absent_scope_is_ready(self):
        self.make_absent()
        result = self.evaluate()
        self.assertEqual(result["phase"], "ABSENT")
        self.assertTrue(result["ready"], result)

    def test_wrong_scope_never_passes(self):
        self.request = self.request.model_copy(update={"resourceId": 999})
        self.assert_rejected("scopeExact")

    def test_old_owner_or_shared_auth_prevents_reopen(self):
        self.make_absent()
        self.registry["users"][self.previous] = {"expiresAt": self.expiry.isoformat()}
        self.assert_rejected("previousOwnerAbsent")
        self.registry["users"].pop(self.previous)
        self.data["inbounds"][0]["users"].append({"name": "foreign", "uuid": self.uuid})
        self.assert_rejected("uuidMatches")

    def test_existing_password_or_missing_protocol_is_rejected(self):
        self.data["outbounds"][0]["password"] = "different"
        self.assert_rejected("proxyMatches")
        self.data["outbounds"][0]["password"] = self.password
        self.data["inbounds"] = [i for i in self.data["inbounds"] if i["type"] != "socks"]
        self.assert_rejected("canonicalStateConsistent")

    def test_runtime_not_ready_is_rejected(self):
        self.runtime["success"] = False
        self.assert_rejected("runtimeReady")


class RenewalReopenEndpointTests(RenewalReopenTests):
    def setUp(self):
        super().setUp()
        app = FastAPI()
        app.add_exception_handler(RequestValidationError, main.validation_error_handler)
        app.include_router(reopen.router)
        self.client = TestClient(app)
        self.addCleanup(self.client.close)
        self.patch_reads(reopen)

    def post(self, path="/api/users/renewal-reopen/check", headers=None):
        return self.client.post(
            path,
            headers=headers if headers is not None else {"Authorization": "Bearer offline-test-token"},
            json=self.request.model_dump(mode="json"))

    def test_neutral_and_legacy_urls_are_redacted_and_read_only(self):
        for path in ("/api/users/renewal-reopen/check", "/api/wireguard/renewal-reopen/check"):
            with self.subTest(path=path):
                response = self.post(path)
                self.assertEqual(response.status_code, 200, response.text)
                self.assertTrue(response.json()["ready"], response.json())
                self.assertEqual(response.headers.get("cache-control"), "no-store")
                self.assert_redacted(response.json())

    def test_authentication_is_required_without_snapshot_reads(self):
        for headers in ({}, {"Authorization": "Bearer wrong-token"}):
            self.assertIn(self.post(headers=headers).status_code, (401, 403))
        self.read_config.assert_not_called()
        self.read_registry.assert_not_called()
        self.read_runtime.assert_not_called()
