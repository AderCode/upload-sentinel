"""HTTP validation service — lets non-Python apps (Java, Go, Node, ...) use Upload Sentinel.

    POST /v1/validate   multipart/form-data, field ``file``  ->  JSON result
    GET  /healthz                                             ->  {"status": "ok"}

``/v1/validate`` answers 200 whether or not the file passed; look at ``passed`` in
the body. 4xx/5xx mean the *request* was bad (no file, too large, bad API key).
Nothing is stored: the bytes are validated in a private temp dir and discarded.
"""

from __future__ import annotations

import contextlib
import hmac
from typing import TYPE_CHECKING, Any, Optional

from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool

from upload_sentinel.core import UploadSentinel
from upload_sentinel.policy import Policy
from upload_sentinel.validators.file_size import parse_size

if TYPE_CHECKING:
    from pathlib import Path

DEFAULT_MAX_UPLOAD = 10 * 1024 * 1024
# Multipart framing (boundaries, headers) on top of the file itself.
_MULTIPART_OVERHEAD = 64 * 1024


class _BodyTooLargeError(Exception):
    pass


class BodyLimitMiddleware:
    """Reject oversized request bodies before they are buffered to memory/disk.

    Checks Content-Length up front and also counts streamed bytes, so chunked
    uploads without a Content-Length can't bypass the limit.
    """

    def __init__(self, app: Any, max_body: int) -> None:
        self.app = app
        self.max_body = max_body

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        declared = dict(scope["headers"]).get(b"content-length")
        if declared is not None:
            try:
                too_big = int(declared) > self.max_body
            except ValueError:
                too_big = True
            if too_big:
                await self._reject(send)
                return

        received = 0
        started = False
        exceeded = False

        async def counting_receive() -> Any:
            nonlocal received, exceeded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_body:
                    exceeded = True
                    raise _BodyTooLargeError
            return message

        async def tracking_send(message: Any) -> None:
            # Starlette's multipart parser turns a failed read into a 400; once the
            # limit has been hit, replace whatever the app sends with a single 413.
            nonlocal started
            if exceeded:
                if not started:
                    started = True
                    await self._reject(send)
                return
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        with contextlib.suppress(_BodyTooLargeError):
            await self.app(scope, counting_receive, tracking_send)
        if exceeded and not started:
            await self._reject(send)

    @staticmethod
    async def _reject(send: Any) -> None:
        body = b'{"detail":"Request body too large"}'
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


def create_app(
    policy_path: str | Path,
    api_key: str | None = None,
    max_upload_bytes: int | None = None,
) -> FastAPI:
    """Build the ASGI app.

    The upload size cap is the policy's ``file_size.max`` (default 10MB), so the
    server never buffers more than the policy would allow anyway.
    """
    policy = Policy.load(policy_path)
    sentinel = UploadSentinel.from_policy(policy_path)
    if max_upload_bytes is None:
        max_upload_bytes = (
            parse_size(policy.max_file_size)
            if policy.max_file_size is not None
            else DEFAULT_MAX_UPLOAD
        )

    app = FastAPI(
        title="Upload Sentinel",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.add_middleware(BodyLimitMiddleware, max_body=max_upload_bytes + _MULTIPART_OVERHEAD)

    def require_key(
        # FastAPI evaluates these at runtime, so use Optional[] (``X | None`` breaks on 3.9).
        authorization: Optional[str] = Header(default=None),  # noqa: UP045
        x_api_key: Optional[str] = Header(default=None),  # noqa: UP045
    ) -> None:
        if api_key is None:
            return
        supplied = x_api_key
        if supplied is None and authorization and authorization.lower().startswith("bearer "):
            supplied = authorization[7:].strip()
        if supplied is None or not hmac.compare_digest(supplied.encode(), api_key.encode()):
            raise HTTPException(status_code=401, detail="Invalid or missing API key")

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/validate", dependencies=[Depends(require_key)])
    async def validate(file: UploadFile = File(...)) -> dict[str, Any]:  # noqa: B008
        data = await file.read()
        if len(data) > max_upload_bytes:
            raise HTTPException(status_code=413, detail="File too large")
        result = await run_in_threadpool(
            sentinel.validate_bytes,
            data,
            file.filename or "upload",
            file.content_type,
        )
        return result.to_dict()

    return app
