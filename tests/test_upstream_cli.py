"""Bounded mocked peers and private CLI output, separate from live runtime."""

import asyncio
import json
import socket
import sys

import httpx
import pytest

from trustgate.__main__ import listener, main
from trustgate.models import Configuration, GateError, strict_json
from trustgate.upstream import Upstream

CONFIG = Configuration(19091, 19092, 19093)


class Stream(httpx.AsyncByteStream):
    def __init__(self, raw):
        self.raw = raw
        self.closed = False

    async def __aiter__(self):
        yield self.raw

    async def aclose(self):
        self.closed = True


@pytest.mark.parametrize(
    "variant",
    [
        "role",
        "resource",
        "tenant",
        "subject",
        "correlation",
        "extra",
        "encoding",
        "oversized",
        "redirect",
        "invalid-json",
        "denied",
        "header-correlation",
    ],
)
def test_malformed_peer_denies(variant):
    def respond(request):
        value = {
            "service": "documents",
            "resource": "doc-harbor",
            "tenant": "harbor",
            "subject": "alice",
            "correlation_id": "a" * 32,
            "content": "Fictional",
        }
        status = 200
        headers = {"x-correlation-id": "a" * 32}
        if variant == "role":
            value["service"] = "metrics"
        elif variant == "resource":
            value["resource"] = "doc-meadow"
        elif variant == "tenant":
            value["tenant"] = "meadow"
        elif variant == "subject":
            value["subject"] = "bob"
        elif variant == "correlation":
            value["correlation_id"] = "b" * 32
        elif variant == "extra":
            value["extra"] = 1
        elif variant == "encoding":
            headers["content-encoding"] = "gzip"
        elif variant == "redirect":
            status = 302
            headers["location"] = "http://example.com"
        elif variant == "denied":
            status = 403
            value = {"error": "policy_denied", "correlation_id": "a" * 32}
        elif variant == "header-correlation":
            headers["x-correlation-id"] = "b" * 32
        raw = (
            b"x" * 8193
            if variant == "oversized"
            else b'{"a":1,"a":2}'
            if variant == "invalid-json"
            else json.dumps(value).encode()
        )
        return httpx.Response(status, headers=headers, stream=Stream(raw))

    async def run():
        peer = Upstream(CONFIG, transport=httpx.MockTransport(respond))
        await peer.open()
        try:
            with pytest.raises(GateError) as error:
                await peer.request(
                    "documents",
                    "doc-harbor",
                    "synthetic-protocol-marker",
                    {"sub": "alice", "tenant": "harbor"},
                    "a" * 32,
                )
            assert error.value.status == 502
        finally:
            await peer.close()
        assert peer.client is None

    asyncio.run(run())


def test_total_deadline_and_cancellation_close_peer():
    class Slow(Stream):
        async def __aiter__(self):
            for _ in range(10):
                await asyncio.sleep(0.02)
                yield b" "

    async def run(cancel):
        stream = Slow(b"")
        peer = Upstream(
            CONFIG,
            transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=stream)),
            deadline=0.05,
        )
        await peer.open()
        try:
            task = asyncio.create_task(
                peer.request(
                    "documents",
                    "doc-harbor",
                    "marker",
                    {"sub": "alice", "tenant": "harbor"},
                    "a" * 32,
                )
            )
            if cancel:
                await asyncio.sleep(0.01)
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            else:
                with pytest.raises(GateError, match="upstream_unavailable"):
                    await task
            assert stream.closed
        finally:
            await peer.close()

    asyncio.run(run(False))
    asyncio.run(run(True))


@pytest.mark.parametrize(
    "raw", [b'{"value":1e999}', b'{"value":NaN}', b'{"value":"\\ud800"}', b"[]", b'{"x":1,"x":2}']
)
def test_strict_json_boundary(raw):
    with pytest.raises(GateError):
        strict_json(raw)


def test_offline_issue_prints_only_fingerprint(workspace, monkeypatch, capsys):
    output = workspace / "access.jwt"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "trustgate",
            "issue",
            "--workspace",
            str(workspace),
            "--subject",
            "alice",
            "--scope",
            "documents:read",
            "--output",
            str(output),
        ],
    )
    assert main() == 0
    result = capsys.readouterr().out
    raw = output.read_text()
    assert raw not in result and "token_fingerprint" in result
    assert output.stat().st_mode & 0o777 == 0o600
    assert main() == 1
    assert raw not in capsys.readouterr().out


def test_listener_and_port_bounds():
    with socket.socket() as endpoint:
        endpoint.bind(("127.0.0.1", 0))
        listener(endpoint.fileno())
        assert endpoint.fileno() >= 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as endpoint:
        endpoint.bind(("127.0.0.1", 0))
        with pytest.raises(GateError):
            listener(endpoint.fileno())
    with pytest.raises(GateError):
        listener(0)
    with pytest.raises(GateError):
        Configuration(True, 2, 3)
    with pytest.raises(GateError):
        Configuration(1, 1, 2)


def test_bounded_audit_has_no_unverified_subject():
    from trustgate.audit import Audit

    audit = Audit()
    for _ in range(100):
        audit.record("a" * 32, "documents", "doc-harbor", False, "invalid_token")
    snapshot = audit.snapshot()
    assert snapshot["retained_decisions"] == 64 and len(snapshot["recent_decisions"]) == 8
    assert snapshot["denied"] == 100
    assert all(value["subject"] is None for value in snapshot["recent_decisions"])
