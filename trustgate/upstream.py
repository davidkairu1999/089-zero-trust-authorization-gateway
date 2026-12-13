"""Fixed backend forwarding with fresh headers, byte bounds and total deadlines."""

import asyncio

import httpx

from .models import BACKENDS, MAX_BODY, GateError, correlation, route, strict_json


class Upstream:
    def __init__(self, configuration, *, transport=None, deadline=1.0):
        if type(deadline) not in (int, float) or not 0.05 <= deadline <= 2:
            raise GateError("invalid_deadline", 422)
        self.configuration = configuration
        self.deadline = deadline
        self.transport = transport
        self.client = None

    async def open(self):
        self.client = httpx.AsyncClient(
            trust_env=False,
            follow_redirects=False,
            transport=self.transport,
            timeout=self.deadline,
            limits=httpx.Limits(max_connections=16, max_keepalive_connections=4),
            headers={"Accept-Encoding": "identity"},
        )

    async def close(self):
        if self.client is not None:
            await self.client.aclose()
            self.client = None

    async def request(self, service, resource, token, claims, correlation_id):
        if self.client is None:
            raise GateError("upstream_unavailable", 503)
        if service not in BACKENDS or not correlation(correlation_id):
            raise GateError("upstream_protocol", 502)
        path = route(service, resource)
        try:
            async with asyncio.timeout(self.deadline):
                async with self.client.stream(
                    "GET",
                    self.configuration.url(service) + path,
                    headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
                ) as response:
                    if response.headers.get("content-encoding", "identity").lower() != "identity":
                        raise GateError("upstream_protocol", 502)
                    raw = bytearray()
                    async for chunk in response.aiter_raw():
                        if len(raw) + len(chunk) > MAX_BODY:
                            raise GateError("upstream_protocol", 502)
                        raw.extend(chunk)
                    try:
                        value = strict_json(bytes(raw))
                    except GateError as error:
                        raise GateError("upstream_protocol", 502) from error
                    if response.status_code != 200:
                        if (
                            response.status_code in (401, 403, 503)
                            and set(value) == {"error", "correlation_id"}
                            and value["error"]
                            in (
                                "invalid_token",
                                "missing_token",
                                "policy_denied",
                                "binding_denied",
                                "policy_unavailable",
                            )
                            and correlation(value["correlation_id"])
                        ):
                            raise GateError("upstream_denied", 502)
                        raise GateError("upstream_protocol", 502)
                    if (
                        set(value)
                        != {"service", "resource", "tenant", "subject", "correlation_id", "content"}
                        or (
                            value["service"],
                            value["resource"],
                            value["tenant"],
                            value["subject"],
                            value["correlation_id"],
                        )
                        != (service, resource, claims["tenant"], claims["sub"], correlation_id)
                        or type(value["content"]) is not str
                        or len(value["content"].encode()) > 256
                        or response.headers.get("x-correlation-id") != correlation_id
                    ):
                        raise GateError("upstream_protocol", 502)
                    return value
        except (httpx.HTTPError, TimeoutError) as error:
            raise GateError("upstream_unavailable", 503) from error
