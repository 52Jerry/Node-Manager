import asyncio
from unittest.mock import AsyncMock, patch

import runtime_request_limits
from runtime_request_limits import RuntimeRequestLimits


def test_buffered_request_uses_one_deadline_for_the_entire_body():
    downstream = AsyncMock()
    middleware = RuntimeRequestLimits(downstream)
    scope = {"type": "http", "path": "/api/user/create", "method": "POST"}
    receive = AsyncMock(return_value={"type": "http.request", "body": b"{}", "more_body": True})
    send = AsyncMock()

    with patch.object(runtime_request_limits, "monotonic", side_effect=[0, 0, 12, 15]), \
         patch.object(runtime_request_limits.asyncio, "wait_for", wraps=asyncio.wait_for) as wait:
        asyncio.run(middleware(scope, receive, send))

    assert [call.args[1] for call in wait.call_args_list] == [15.0, 3.0]
    assert send.call_args_list[0].args[0]["status"] == 408
    assert middleware.active == 0
    downstream.assert_not_awaited()


def test_buffered_request_preserves_complete_body_and_size():
    from runtime_write_queue import submission_size

    async def downstream(_scope, receive, _send):
        message = await receive()
        assert message == {"type": "http.request", "body": b"{}", "more_body": False}
        assert submission_size.get() == 2

    scope = {"type": "http", "path": "/api/singbox/tasks", "method": "POST"}
    receive = AsyncMock(side_effect=[
        {"type": "http.request", "body": b"{", "more_body": True},
        {"type": "http.request", "body": b"}", "more_body": False},
    ])
    asyncio.run(RuntimeRequestLimits(downstream)(scope, receive, AsyncMock()))
