"""Byte limits are enforced before parsing or mutating renewal and revision state."""
import asyncio
from datetime import datetime, timedelta, timezone
import json
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
import pytest

import main
import runtime_request_limits
from runtime_request_limits import RuntimeRequestLimits


RENEWAL_PATH = "/api/users/renew"
REVISION_PATH = "/api/agent/revision/apply"


@pytest.mark.parametrize(
    ("path", "limit", "handler", "result"),
    [
        (RENEWAL_PATH, 512 * 1024, "renew_users", {"items": []}),
        (REVISION_PATH, 16 * 1024 * 1024, "apply_desired_revision", {"success": True}),
    ],
)
def test_http_request_body_limit_accepts_boundary_and_rejects_one_extra_byte(
    path, limit, handler, result, monkeypatch
):
    monkeypatch.setattr(main.config.security, "token", "test-token")
    monkeypatch.setattr(main.config.security, "allowed_cidrs", "")
    headers = {"Authorization": "Bearer test-token", "Content-Type": "application/json"}
    if path == RENEWAL_PATH:
        user_ids = [f"user-{index:059d}" for index in range(1000)]
        # A JSON encoder may escape ASCII too. Exercise the full contract at maximum batch size.
        escaped_ids = ",".join(
            '"' + "".join(f"\\u{ord(char):04x}" for char in user_id) + '"'
            for user_id in user_ids
        )
        expires = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
        payload = f'{{"userIds":[{escaped_ids}],"expiresAt":"{expires}"}}'.encode()
        assert len(payload) > 64 * 1024
    else:
        payload = json.dumps({
            "revisionId": "test-revision", "config": {"inbounds": []},
            "registry": {"users": {}}, "allowUserDeletion": True,
        }).encode()
        headers["X-Revision-Signature"] = "test-signature"
    body = payload.ljust(limit, b" ")

    client = TestClient(main.app)
    with patch.object(main, handler, return_value=result) as mutate:
        accepted = client.post(path, content=body, headers=headers)
        assert accepted.status_code == 200, accepted.text
        assert accepted.json() == result
        if path == RENEWAL_PATH:
            assert mutate.call_args.args[0] == user_ids
        else:
            mutate.assert_called_once_with(
                {"inbounds": []}, {"users": {}}, "test-signature", "test-revision",
                allow_user_deletion=True,
            )
        mutate.reset_mock()
        rejected = client.post(path, content=body + b" ", headers=headers)
        assert rejected.status_code == 413, rejected.text
        assert rejected.json() == {"code": "REQUEST_BODY_TOO_LARGE"}
        mutate.assert_not_called()


@pytest.mark.parametrize(("path", "limit"), [(RENEWAL_PATH, 512 << 10), (REVISION_PATH, 16 << 20)])
def test_limit_counts_streamed_bytes_without_content_length(path, limit):
    downstream = AsyncMock()
    guard = RuntimeRequestLimits(downstream)
    scope = {"type": "http", "method": "POST", "path": path, "headers": []}
    receive = AsyncMock(side_effect=[
        {"type": "http.request", "body": b"x" * limit, "more_body": True},
        {"type": "http.request", "body": b"y", "more_body": False},
    ])
    send = AsyncMock()

    asyncio.run(guard(scope, receive, send))

    assert send.call_args_list[0].args[0]["status"] == 413
    assert receive.await_count == 2
    assert guard.active == guard.large_active == 0
    downstream.assert_not_awaited()


def test_revision_and_replication_share_large_body_slot_but_renewal_can_proceed():
    async def exercise():
        downstream = AsyncMock()
        guard = RuntimeRequestLimits(downstream)
        started = asyncio.Event()
        release = asyncio.Event()

        async def blocked_receive():
            started.set()
            await release.wait()
            return {"type": "http.disconnect"}

        scope = {"type": "http", "method": "POST"}
        request = asyncio.create_task(guard({**scope, "path": REVISION_PATH}, blocked_receive, AsyncMock()))
        try:
            await asyncio.wait_for(started.wait(), 1)
            receive = AsyncMock(return_value={"type": "http.request", "body": b"{}"})
            send = AsyncMock()
            await guard({**scope, "path": "/api/users/replication"}, receive, send)
            assert send.call_args_list[0].args[0]["status"] == 429
            receive.assert_not_awaited()
            await guard({**scope, "path": RENEWAL_PATH}, receive, AsyncMock())
            assert downstream.await_count == 1
        finally:
            release.set()
            await request
        assert guard.active == guard.large_active == 0

    asyncio.run(exercise())


def test_revision_body_gets_one_deadline_across_chunks():
    downstream = AsyncMock()
    guard = RuntimeRequestLimits(downstream)
    scope = {"type": "http", "method": "POST", "path": REVISION_PATH}
    receive = AsyncMock(return_value={"type": "http.request", "body": b" ", "more_body": True})
    send = AsyncMock()

    with patch.object(runtime_request_limits, "monotonic", side_effect=[0, 0, 12, 15]), \
         patch.object(runtime_request_limits.asyncio, "wait_for", wraps=asyncio.wait_for) as wait:
        asyncio.run(guard(scope, receive, send))

    assert [call.args[1] for call in wait.call_args_list] == [15.0, 3.0]
    assert send.call_args_list[0].args[0]["status"] == 408
    assert guard.active == guard.large_active == 0
    downstream.assert_not_awaited()
