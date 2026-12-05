"""Bound request buffering before FastAPI/Pydantic decode on mutation routes."""
from __future__ import annotations

import asyncio
from time import monotonic

from fastapi.responses import JSONResponse


BODY_READ_TIMEOUT_SECONDS = 15.0
RENEWAL_BODY_LIMIT = 512 << 10
REPLICATION_BODY_LIMIT = 8 << 20
REVISION_BODY_LIMIT = 16 << 20


def _request_body_limit(path: str) -> int | None:
    if path == "/api/users/renew":
        # Up to 1,000 64-character IDs, including JSON Unicode escapes.
        return RENEWAL_BODY_LIMIT
    if path == "/api/agent/revision/apply":
        # A signed revision carries both a complete config and user registry.
        return REVISION_BODY_LIMIT
    if path.startswith("/api/users/replication"):
        return REPLICATION_BODY_LIMIT
    if path.startswith("/api/singbox/tasks"):
        return 1 << 20
    if path.startswith(("/api/user/", "/api/agent/operation-receipt")):
        return 64 << 10
    return None


class RuntimeRequestLimits:
    def __init__(self, app):
        self.app = app
        self.active = 0
        self.large_active = 0

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("method") not in {"POST", "PUT", "PATCH", "DELETE"}:
            return await self.app(scope, receive, send)
        limit = _request_body_limit(scope.get("path", ""))
        if limit is None:
            return await self.app(scope, receive, send)

        # ASGI execution increments this before the first await, on one loop.
        # Keep the full revision and replication snapshots within one shared slot.
        large = limit >= REPLICATION_BODY_LIMIT
        if self.active >= 32 or (large and self.large_active):
            return await JSONResponse({"code": "REQUEST_ADMISSION_FULL"}, status_code=429,
                                      headers={"Retry-After": "1"})(scope, receive, send)
        self.active += 1
        if large:
            self.large_active += 1
        try:
            body = bytearray()
            deadline = monotonic() + BODY_READ_TIMEOUT_SECONDS
            while True:
                try:
                    remaining = deadline - monotonic()
                    if remaining <= 0:
                        raise asyncio.TimeoutError
                    message = await asyncio.wait_for(receive(), remaining)
                except asyncio.TimeoutError:
                    return await JSONResponse({"code": "REQUEST_BODY_TIMEOUT"}, status_code=408)(scope, receive, send)
                if message["type"] == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                if len(body) + len(chunk) > limit:
                    return await JSONResponse({"code": "REQUEST_BODY_TOO_LARGE"}, status_code=413)(scope, receive, send)
                body.extend(chunk)
                if not message.get("more_body", False):
                    break
            del message, chunk
            body = bytes(body)
            delivered = False

            async def buffered():
                nonlocal delivered
                if not delivered:
                    delivered = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return await receive()

            from runtime_write_queue import submission_size
            token = submission_size.set(max(1, len(body)))
            try:
                await self.app(scope, buffered, send)
            finally:
                submission_size.reset(token)
        finally:
            self.active -= 1
            if large:
                self.large_active -= 1
