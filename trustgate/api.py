"""Gateway and backend apps independently validate cryptography and fixed policy."""

import asyncio
import os
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .audit import Audit
from .keys import Keys
from .models import MAX_TOKEN, GateError, identifier, route
from .policy import Policy
from .tokens import delegate, verify, verify_binding
from .upstream import Upstream


class RequestLimits:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        try:
            headers = scope.get("headers", [])
            if len(headers) > 32 or sum(len(k) + len(v) for k, v in headers) > 8192:
                raise GateError("headers_too_large", 431)
            if sum(k.lower() == b"authorization" for k, _ in headers) > 1:
                raise GateError("invalid_token", 401)
            if any(
                k.lower() == b"content-encoding" and v.lower() != b"identity" for k, v in headers
            ):
                raise GateError("encoded_request", 415)
            if (
                len(scope.get("raw_path", b"")) > 160
                or b"%" in scope.get("raw_path", b"")
                or scope.get("query_string", b"")
            ):
                raise GateError("invalid_route", 400)
            async with asyncio.timeout(2):
                while True:
                    event = await receive()
                    if event.get("type") == "http.disconnect":
                        return
                    if (
                        event.get("type") != "http.request"
                        or type(event.get("body", b"")) is not bytes
                        or type(event.get("more_body", False)) is not bool
                    ):
                        raise GateError("invalid_request", 400)
                    if event.get("body", b""):
                        raise GateError("body_not_allowed", 413)
                    if not event.get("more_body", False):
                        break
        except (GateError, TimeoutError) as error:
            code, status = (
                ("upload_timeout", 408)
                if isinstance(error, TimeoutError)
                else (error.code, error.status)
            )
            return await JSONResponse(
                {"error": code, "correlation_id": uuid.uuid4().hex}, status_code=status
            )(scope, receive, send)

        async def empty():
            return {"type": "http.request", "body": b"", "more_body": False}

        await self.app(scope, empty, send)


def bearer(request):
    value = request.headers.get("authorization")
    if value is None:
        raise GateError("missing_token", 401)
    if not value.startswith("Bearer ") or len(value) > MAX_TOKEN + 7:
        raise GateError("invalid_token", 401)
    token = value[7:]
    if not token or any(c.isspace() for c in token):
        raise GateError("invalid_token", 401)
    return token


def create_app(workspace, role, configuration, *, transport=None):
    keys = Keys(workspace, role)
    policy = Policy(workspace)
    audit = Audit()
    process_id = uuid.uuid4().hex
    upstream = Upstream(configuration, transport=transport) if role == "gateway" else None

    @asynccontextmanager
    async def lifespan(_app):
        if upstream is not None:
            await upstream.open()
        try:
            yield
        finally:
            if upstream is not None:
                await upstream.close()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(RequestLimits)
    app.state.keys = keys
    app.state.policy = policy
    app.state.audit = audit
    app.state.upstream = upstream

    @app.get("/health")
    async def health():
        policy_ready = True
        try:
            policy.ensure()
        except GateError:
            policy_ready = False
        return {
            "status": "ready" if policy_ready else "degraded",
            "policy_ready": policy_ready,
            "role": role,
            "pid": os.getpid(),
            "process_id": process_id,
            "key_fingerprints": keys.fingerprints(),
            "policy_sha256": policy.sha256,
            "audit": audit.snapshot(),
        }

    async def protected(request, service, resource):
        correlation_id = uuid.uuid4().hex
        claims = None
        safe_resource = resource if identifier(resource) else "invalid"
        try:
            if role != "gateway" and service != role:
                raise GateError("resource_denied", 403)
            expected = route(service, resource)
            if request.url.path != expected:
                raise GateError("invalid_route", 400)
            policy.ensure()
            token = bearer(request)
            if role == "gateway":
                claims = verify(token, keys.access_public)
            else:
                claims = verify(token, keys.delegation_public, service=role)
                correlation_id = claims["correlation_id"]
                verify_binding(claims, role, resource, request.url.path, request.method)
            record = policy.authorize(claims, service, resource)
            if role == "gateway":
                delegated = delegate(
                    keys.delegation_private, claims, service, resource, correlation_id
                )
                # Only this freshly constructed credential is forwarded; no caller headers survive.
                result = await upstream.request(
                    service, resource, delegated, claims, correlation_id
                )
            else:
                result = {
                    "service": role,
                    "resource": resource,
                    "tenant": claims["tenant"],
                    "subject": claims["sub"],
                    "correlation_id": correlation_id,
                    "content": record["text"],
                }
            audit.record(correlation_id, service, safe_resource, True, "allowed", claims)
            return JSONResponse(result, headers={"X-Correlation-ID": correlation_id})
        except GateError as error:
            audit.record(correlation_id, service, safe_resource, False, error.code, claims)
            return JSONResponse(
                {"error": error.code, "correlation_id": correlation_id},
                status_code=error.status,
                headers={"X-Correlation-ID": correlation_id},
            )

    @app.get("/v1/documents/{resource_id}")
    async def documents(resource_id: str, request: Request):
        return await protected(request, "documents", resource_id)

    @app.get("/v1/metrics/{resource_id}")
    async def metrics(resource_id: str, request: Request):
        return await protected(request, "metrics", resource_id)

    return app
