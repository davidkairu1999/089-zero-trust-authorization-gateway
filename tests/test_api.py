"""In-process ASGI protocol tests; genuine separate-process evidence is in the demo."""

import asyncio
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from trustgate.api import RequestLimits, create_app
from trustgate.models import Configuration
from trustgate.tokens import delegate, issue_access, segments

CONFIG = Configuration(19091, 19092, 19093)


class Routed(httpx.AsyncBaseTransport):
    def __init__(self, apps):
        self.apps = apps
        self.requests = []

    async def handle_async_request(self, request):
        self.requests.append(request)
        return await httpx.ASGITransport(app=self.apps[request.url.port]).handle_async_request(
            request
        )


def test_gateway_forwarding_and_independent_backend_checks(workspace, access_key):
    apps = {
        19092: create_app(workspace, "documents", CONFIG),
        19093: create_app(workspace, "metrics", CONFIG),
    }
    transport = Routed(apps)
    gateway = create_app(workspace, "gateway", CONFIG, transport=transport)
    token = issue_access(access_key, "alice", "harbor", ["documents:read", "metrics:read"])
    with TestClient(gateway) as client:
        for service, resource in [("documents", "doc-harbor"), ("metrics", "metric-harbor")]:
            response = client.get(
                f"/v1/{service}/{resource}",
                headers={
                    "Authorization": "Bearer " + token,
                    "X-Subject": "bob",
                    "X-Tenant": "meadow",
                    "X-Correlation-ID": "spoofed",
                    "Forwarded": "for=evil",
                },
            )
            assert response.status_code == 200
            assert response.json()["subject"] == "alice" and response.json()["tenant"] == "harbor"
            assert response.headers["x-correlation-id"] != "spoofed"
        for request in transport.requests:
            assert request.headers["authorization"] != "Bearer " + token
            assert all(
                name not in request.headers
                for name in ("x-subject", "x-tenant", "x-correlation-id", "forwarded")
            )
        before = len(transport.requests)
        assert (
            client.get(
                "/v1/documents/doc-meadow", headers={"Authorization": "Bearer " + token}
            ).status_code
            == 403
        )
        assert (
            client.get(
                "/v1/documents/unknown", headers={"Authorization": "Bearer " + token}
            ).status_code
            == 403
        )
        assert len(transport.requests) == before
        audit = client.get("/health").json()["audit"]
        assert audit["allowed"] == 2 and audit["denied"] == 2
        assert token not in str(audit) and "authorization" not in str(audit).lower()


@pytest.mark.parametrize(
    "variant", ["missing", "access", "spoofed", "wrong-audience", "wrong-resource", "expired"]
)
def test_direct_backend_denials(workspace, access_key, delegation_key, variant):
    access = issue_access(access_key, "alice", "harbor", ["documents:read"])
    claims = segments(access)[1]
    token = delegate(delegation_key, claims, "documents", "doc-harbor", "a" * 32)
    headers = {"Authorization": "Bearer " + token}
    if variant in ("missing", "spoofed"):
        headers = {}
    elif variant == "access":
        headers = {"Authorization": "Bearer " + access}
    elif variant == "wrong-audience":
        headers = {
            "Authorization": "Bearer "
            + delegate(delegation_key, claims, "metrics", "metric-harbor", "a" * 32)
        }
    elif variant == "wrong-resource":
        headers = {
            "Authorization": "Bearer "
            + delegate(delegation_key, claims, "documents", "doc-meadow", "a" * 32)
        }
    else:
        import jwt

        payload = segments(token)[1]
        now = int(time.time())
        payload.update(iat=now - 5, nbf=now - 5, exp=now - 1)
        headers = {
            "Authorization": "Bearer "
            + jwt.encode(
                payload, delegation_key, algorithm="EdDSA", headers={"kid": "delegation-v1"}
            )
        }
    if variant == "spoofed":
        headers.update({"X-Subject": "alice", "X-Tenant": "harbor"})
    with TestClient(create_app(workspace, "documents", CONFIG)) as client:
        response = client.get("/v1/documents/doc-harbor", headers=headers)
        assert response.status_code in (401, 403)
        assert set(response.json()) == {"error", "correlation_id"}
        assert "Fictional" not in response.text and token not in response.text


def test_policy_failure_denies_before_forwarding_and_backend_data(
    workspace, access_key, delegation_key
):
    backend = create_app(workspace, "documents", CONFIG)
    transport = Routed({19092: backend})
    gateway = create_app(workspace, "gateway", CONFIG, transport=transport)
    token = issue_access(access_key, "alice", "harbor", ["documents:read"])
    delegated = delegate(delegation_key, segments(token)[1], "documents", "doc-harbor", "a" * 32)
    path = workspace / "policy.json"
    original = path.read_bytes()
    with TestClient(gateway) as client, TestClient(backend) as direct:
        path.write_bytes(b"{}")
        assert (
            client.get(
                "/v1/documents/doc-harbor", headers={"Authorization": "Bearer " + token}
            ).status_code
            == 503
        )
        assert not transport.requests
        assert (
            direct.get(
                "/v1/documents/doc-harbor", headers={"Authorization": "Bearer " + delegated}
            ).status_code
            == 503
        )
        assert client.get("/health").json()["policy_ready"] is False
        path.write_bytes(original)
        assert (
            client.get(
                "/v1/documents/doc-harbor", headers={"Authorization": "Bearer " + token}
            ).status_code
            == 200
        )


def test_duplicate_authorization_and_route_body_bounds(workspace):
    with TestClient(create_app(workspace, "documents", CONFIG)) as client:
        response = client.get(
            "/v1/documents/doc-harbor",
            headers=[("Authorization", "Bearer a"), ("Authorization", "Bearer b")],
        )
        assert response.status_code == 401
        assert client.get("/v1/documents/doc-harbor?upstream=http://example.com").status_code == 400
        assert client.request("GET", "/health", content=b"x").status_code == 413
        assert client.get("/health", headers={"X-Large": "x" * 9000}).status_code == 431
        assert client.get("/health", headers={"Content-Encoding": "gzip"}).status_code == 415


def test_audit_redacts_unverified_claims(workspace, access_key):
    token = issue_access(access_key, "alice", "harbor", ["documents:read"])
    with TestClient(create_app(workspace, "documents", CONFIG)) as client:
        client.get("/v1/documents/doc-harbor", headers={"Authorization": "Bearer " + token})
        decision = client.get("/health").json()["audit"]["recent_decisions"][-1]
        assert decision["subject"] is None and decision["tenant"] is None


def test_invalid_asgi_receive_event():
    async def run():
        sent = []

        async def app(*_):
            raise AssertionError("must not dispatch")

        async def receive():
            return {"type": "other"}

        async def send(value):
            sent.append(value)

        await RequestLimits(app)({"type": "http", "headers": []}, receive, send)
        assert sent[0]["status"] == 400

    asyncio.run(run())
