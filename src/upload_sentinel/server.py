"""HTTP validation service — lets non-Python apps (Java, Go, Node, ...) use Upload Sentinel.

    POST /v1/validate   multipart/form-data, field ``file``  ->  JSON result
    GET  /healthz                                             ->  {"status": "ok"}

``/v1/validate`` answers 200 whether or not the file passed; look at ``passed`` in
the body. 4xx/5xx mean the *request* was bad (no file, too large, bad API key).
With an API key, a request without it is refused before its body is read; ``/healthz`` stays
open. The upload is parsed by Starlette's multipart parser, which may spool a large part to a
temporary file while the request is read; the validation itself works on bytes in memory.
"""

from __future__ import annotations

import contextlib
import hmac
import os
import re
from typing import TYPE_CHECKING, Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile

from upload_sentinel.core import UploadSentinel
from upload_sentinel.policy import Policy
from upload_sentinel.textutil import ascii_lower
from upload_sentinel.validators.file_size import parse_size

if TYPE_CHECKING:
    from pathlib import Path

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


def _key_matches(headers: dict[bytes, bytes], api_key: str) -> bool:
    """Whether a request carries the API key, as ``X-API-Key`` or ``Authorization: Bearer``."""
    supplied = headers.get(b"x-api-key")
    if supplied is None:
        auth = headers.get(b"authorization", b"")
        if auth[:7].lower() == b"bearer ":
            supplied = auth[7:].strip()
    return supplied is not None and hmac.compare_digest(supplied, api_key.encode())


class ApiKeyMiddleware:
    """Refuse a request without the API key before any of its body is read, so an
    unauthenticated client cannot make the service receive and spool an upload. Only
    ``/healthz`` is open."""

    def __init__(self, app: Any, api_key: str) -> None:
        self.app = app
        self.api_key = api_key

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http" or scope.get("path") == "/healthz":
            await self.app(scope, receive, send)
            return
        headers: dict[bytes, bytes] = {}
        for name, value in scope["headers"]:
            headers.setdefault(name.lower(), value)  # the first of repeated headers counts
        if _key_matches(headers, self.api_key):
            await self.app(scope, receive, send)
            return
        body = b'{"detail":"Invalid or missing API key"}'
        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                    (b"www-authenticate", b"Bearer"),
                    (b"connection", b"close"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


# One parameter of a part's Content-Disposition: everything up to a ';' outside quotes (in
# quotes a backslash escapes the next character), as the multipart parser splits them.
_PARAM = re.compile(r"""(?:[^;"]++|"(?:[^"\\]++|\\.)*+"?)*+;?""", re.DOTALL)


def _filename_params(disposition: str) -> list[tuple[str, str]]:
    """(key, value) of every parameter whose key, ASCII-lowercased, is ``filename`` or starts
    with ``filename*``. A quoted value loses its quotes but keeps its escapes."""
    found: list[tuple[str, str]] = []
    pos = 0
    while pos < len(disposition):
        m = _PARAM.match(disposition, pos)
        end = max(m.end() if m else pos, pos + 1)  # always moves on (the pattern always does)
        key, eq, value = disposition[pos:end].removesuffix(";").partition("=")
        pos = end
        key = ascii_lower(key.strip())
        if eq and (key == "filename" or key.startswith("filename*")):
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] == '"':
                value = value[1:-1]
            found.append((key, value))
    return found


def _sent_filename(file: UploadFile) -> str | None:
    """The part's filename as the client sent it (escapes kept, no path cut off), else the
    parsed one, read as UTF-8; None if the part names more than one filename, or one in the
    extended ``filename*`` form, since parsers disagree on which of them counts, or if the
    name's bytes are not UTF-8."""
    params = _filename_params(file.headers.get("content-disposition", ""))
    if len(params) > 1 or any(key != "filename" for key, _ in params):
        return None
    if not params:
        return file.filename or ""
    # A header's bytes reach here read one byte per character. Browsers and HTTP clients send
    # the name as UTF-8, so that is how it is read; a name that is not UTF-8 has no one reading.
    try:
        return params[0][1].encode("latin-1").decode("utf-8")
    except UnicodeError:
        return None


SERVE_POLICY_ENV = "UPLOAD_SENTINEL_SERVE_POLICY"
SERVE_KEY_ENV_ENV = "UPLOAD_SENTINEL_SERVE_KEY_ENV"
SERVE_CACHE_ENV = "UPLOAD_SENTINEL_SERVE_CACHE_SIZE"


def app_from_environment() -> FastAPI:
    """The app for one worker process of ``upload-sentinel serve --workers N``.

    ``serve`` has already checked the policy and the key rules before starting the workers, and
    passes the policy's path and the name of the key's variable in the environment.
    """
    key_env = os.environ.get(SERVE_KEY_ENV_ENV, "UPLOAD_SENTINEL_API_KEY")
    return create_app(
        os.environ[SERVE_POLICY_ENV],
        api_key=os.environ.get(key_env) or None,
        cache_size=int(os.environ.get(SERVE_CACHE_ENV, "0")),
    )


def create_app(
    policy_path: str | Path,
    api_key: str | None = None,
    max_upload_bytes: int | None = None,
    cache_size: int = 0,
) -> FastAPI:
    """Build the ASGI app.

    The upload size cap is the policy's ``file_size.max`` (10 MB by default), so the
    server never buffers more than the policy would allow anyway.
    """
    policy = Policy.load(policy_path)
    sentinel = UploadSentinel.from_policy(policy, cache_size=cache_size)
    if max_upload_bytes is None:
        max_upload_bytes = parse_size(policy.max_file_size)

    app = FastAPI(
        title="Upload Sentinel",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.add_middleware(BodyLimitMiddleware, max_body=max_upload_bytes + _MULTIPART_OVERHEAD)
    if api_key is not None:
        app.add_middleware(ApiKeyMiddleware, api_key=api_key)  # outermost: runs first

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        # async: answered on the event loop, so busy validation threads cannot stall it
        return {"status": "ok"}

    @app.post("/v1/validate")
    async def validate(request: Request) -> dict[str, Any]:
        async with request.form() as form:  # closes the spooled parts when done
            files = form.getlist("file")
            if len(files) != 1 or not isinstance(files[0], UploadFile):
                raise HTTPException(status_code=422, detail="Send exactly one file, field 'file'")
            file = files[0]
            data = await file.read()
            name = _sent_filename(file)
            if name is None:
                raise HTTPException(status_code=422, detail="Send one filename, in UTF-8")
            content_type = file.content_type
        if len(data) > max_upload_bytes:
            raise HTTPException(status_code=413, detail="File too large")
        result = await run_in_threadpool(
            sentinel.validate_bytes,
            data,
            name,  # an empty name is reported
            content_type,
        )
        return result.to_dict()

    return app
