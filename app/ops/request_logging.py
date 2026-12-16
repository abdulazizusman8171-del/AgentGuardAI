"""Request IDs and structured (JSON) access logs.

Every response carries ``X-Request-ID``: an incoming one is kept when it looks
safe (8-64 chars of [A-Za-z0-9._-]), otherwise a new one is generated. One JSON
log line is written per request with method, path, status, duration and the
request ID only. Query strings, bodies, cookies and headers are never logged,
because they can hold addresses, emails or keys.
"""

import json
import logging
import re
import time
import uuid

access_logger = logging.getLogger("agentguard.access")
_SAFE_ID = re.compile(r"[A-Za-z0-9._-]{8,64}")


class RequestContextMiddleware:

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        incoming = None
        for name, value in scope.get("headers", []):
            if name == b"x-request-id":
                incoming = value.decode("latin-1")
                break
        request_id = incoming if incoming and _SAFE_ID.fullmatch(incoming) else uuid.uuid4().hex
        scope.setdefault("state", {})["request_id"] = request_id
        started = time.perf_counter()
        status_holder = {"status": 500}

        async def send_with_id(message):
            if message["type"] == "http.response.start":
                status_holder["status"] = message["status"]
                headers = list(message.get("headers", []))
                headers.append((b"x-request-id", request_id.encode()))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, send_with_id)
        finally:
            route = scope.get("route")
            path = getattr(route, "path", None) or scope.get("path", "")
            access_logger.info(json.dumps({
                "event": "http.request",
                "request_id": request_id,
                "method": scope.get("method"),
                "route": path,
                "status": status_holder["status"],
                "duration_ms": round((time.perf_counter() - started) * 1000, 1),
            }))
