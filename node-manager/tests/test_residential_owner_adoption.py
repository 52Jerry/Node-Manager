"""Offline proof and endpoint checks for adopting an existing residential owner."""
import copy
import json
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient

from residential_check_fixture import (
    ResidentialCheckFixture, adoption, digest, main,
)


class OwnerAdoptionTests(ResidentialCheckFixture):
    def setUp(self):
        super().setUp()
        self.request = adoption.AdoptionCheck(
            subscriptionId=41, resourceId=43, accessProfileId=42,
            nodeUserId=self.target, previousNodeUserId=self.previous,
            uuidSha256=digest(self.uuid),
            proxySha256=digest(json.dumps(self.identity, ensure_ascii=False, separators=(",", ":"))),
            expiresAt=self.expiry)

    def evaluate(self):
        before = copy.deepcopy((self.data, self.registry, self.runtime))
        result = adoption.evaluate(self.request, self.data, self.registry, self.runtime)
        self.assertEqual((self.data, self.registry, self.runtime), before)
        return result

    def assert_rejected(self, check):
        result = self.evaluate()
        self.assertFalse(result["checks"][check], result)
        self.assertFalse(result["ready"], result)
        self.assert_redacted(result)

    def test_valid_owner_is_ready_redacted_and_read_only(self):
        result = self.evaluate()
        self.assertTrue(result["ready"], result)
        self.assert_redacted(result)

    def test_previous_owner_present_or_orphaned_is_rejected(self):
        self.registry["users"][self.previous] = {"expiresAt": self.expiry.isoformat()}
        self.assert_rejected("previousOwnerAbsentOrTarget")

    def test_canonical_owner_present_is_rejected(self):
        self.registry["users"]["primary-42"] = {"expiresAt": self.expiry.isoformat()}
        self.assert_rejected("canonicalTargetAbsent")

    def test_proxy_must_be_complete_unique_and_exact(self):
        for field in ("username", "password", "server"):
            with self.subTest(field=field):
                original = self.data["outbounds"][0][field]
                self.data["outbounds"][0][field] = ""
                self.assert_rejected("proxyComplete")
                self.data["outbounds"][0][field] = original
        self.data["outbounds"].append({**self.data["outbounds"][0], "tag": "foreign"})
        self.assert_rejected("proxyUnique")
        self.data["outbounds"].pop()
        self.data["outbounds"][0]["password"] = "different"
        self.assert_rejected("proxyMatches")

    def test_uuid_must_match_all_owned_uuid_protocols(self):
        self.data["inbounds"][1]["users"][0]["uuid"] = "different"
        self.assert_rejected("uuidMatches")

    def test_authentication_and_route_must_be_owned(self):
        self.data["inbounds"][0]["users"].append({"name": "foreign", "uuid": self.uuid})
        self.assert_rejected("authenticationUnique")
        self.data["inbounds"][0]["users"].pop()
        self.data["route"]["rules"] = []
        self.assert_rejected("routesOwned")

    def test_scope_expiry_and_access_are_enforced(self):
        self.registry["users"][self.target]["resourceId"] = 999
        self.assert_rejected("scopeMatches")
        self.registry["users"][self.target]["resourceId"] = 43
        self.registry["users"][self.target]["accessBlocked"] = True
        self.assert_rejected("targetEligible")
        self.registry["users"][self.target]["accessBlocked"] = False
        self.request = self.request.model_copy(
            update={"expiresAt": self.expiry + __import__("datetime").timedelta(days=1)})
        self.assert_rejected("entitlementCurrent")

    def test_runtime_not_ready_is_rejected(self):
        self.runtime["routingReady"] = False
        self.assert_rejected("runtimeReady")


class OwnerAdoptionEndpointTests(OwnerAdoptionTests):
    def setUp(self):
        super().setUp()
        app = FastAPI()
        app.add_exception_handler(RequestValidationError, main.validation_error_handler)
        app.include_router(adoption.router)
        self.client = TestClient(app)
        self.addCleanup(self.client.close)
        self.patch_reads(adoption)

    def post(self, path="/api/users/owner-adoption/check", headers=None):
        return self.client.post(
            path,
            headers=headers if headers is not None else {"Authorization": "Bearer offline-test-token"},
            json=self.request.model_dump(mode="json"))

    def test_neutral_and_legacy_urls_are_redacted_and_read_only(self):
        for path in ("/api/users/owner-adoption/check", "/api/wireguard/owner-adoption/check"):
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

    def test_snapshot_change_fails_closed(self):
        changed = copy.deepcopy(self.registry)
        changed["users"][self.previous] = {"expiresAt": self.expiry.isoformat()}
        self.read_registry.side_effect = [copy.deepcopy(self.registry), changed]
        response = self.post()
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()["ready"])
        self.assertFalse(response.json()["checks"]["snapshotUnchanged"])
