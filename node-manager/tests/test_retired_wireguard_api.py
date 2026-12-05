"""The customer peer API is gone; ownership compatibility aliases remain."""
from fastapi.testclient import TestClient

from residential_check_fixture import main


def test_customer_peer_routes_are_not_mounted():
    client = TestClient(main.app)
    try:
        calls = (
            ("POST", "/api/wireguard/peer/apply"),
            ("POST", "/api/wireguard/peers/apply"),
            ("POST", "/api/wireguard/peer/revoke"),
            ("GET", "/api/wireguard/status"),
            ("GET", "/api/wireguard/peer-status"),
            ("GET", "/api/wireguard/access-snapshot"),
        )
        for method, path in calls:
            with_client = client.request(method, path, json={})
            assert with_client.status_code in (401, 403, 404, 405), (path, with_client.status_code)
    finally:
        client.close()


def test_legacy_ownership_urls_remain_authenticated_aliases():
    client = TestClient(main.app)
    try:
        for path in (
            "/api/wireguard/owner-adoption/check",
            "/api/wireguard/renewal-reopen/check",
        ):
            response = client.post(path, json={})
            assert response.status_code in (401, 403), (path, response.status_code)
    finally:
        client.close()
