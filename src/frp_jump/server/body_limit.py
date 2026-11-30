"""Refuse request bodies over a size cap before they are buffered.

FastAPI reads a route's whole body into memory (and Starlette joins its
chunks) before any validation or authentication runs, and uvicorn has no
body-size setting of its own. Without this, one anonymous request with a
multi-gigabyte body, declared up front or sent chunked, could push the
server into the OOM killer. A reverse proxy's limit (nginx's default
client_max_body_size is 1 MiB) covers only deployments that have one.
"""

from __future__ import annotations

import json

from starlette.types import ASGIApp, Message, Receive, Scope, Send


class BodySizeLimitMiddleware:
    """Pure ASGI, so it sees ``receive`` itself: a declared Content-Length
    over the cap is refused before the first byte is read, and a chunked
    body is counted as it streams and cut off at the cap.

    On a cut-off the 413 goes out at once and the app is told the client
    disconnected, which ends its body read; whatever it then tries to send
    is dropped. Raising instead would not reach the client as a 413:
    FastAPI turns any error while reading a body into its own 400."""

    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = dict(scope["headers"]).get(b"content-length")
        if declared is not None and declared.isdigit() and int(declared) > self.max_bytes:
            await self._refuse(send)
            return

        received = 0
        started = False
        refused = False

        async def counting_receive() -> Message:
            nonlocal received, refused
            if refused:
                return {"type": "http.disconnect"}
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes and not started:
                    refused = True
                    await self._refuse(send)
                    return {"type": "http.disconnect"}
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal started
            if refused:
                return
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        await self.app(scope, counting_receive, tracking_send)

    async def _refuse(self, send: Send) -> None:
        body = json.dumps({"detail": f"request body over {self.max_bytes} bytes"}).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                    (b"connection", b"close"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})
