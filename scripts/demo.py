"""Actual three-service authorization evidence, with no credential-bearing output."""

import asyncio
import json
import os
import platform
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import cryptography
import httpx
import jwt
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from trustgate.files import read_private, safe_path
from trustgate.keys import initialize, load_private
from trustgate.models import Configuration, correlation, fingerprint, strict_json
from trustgate.tokens import delegate, issue_access, segments

ROLES = ("documents", "metrics", "gateway")
MAX_LOG = 100000


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def output_path(path, root, *, directory=False):
    path = Path(path)
    if path.is_symlink() or path.resolve() != path or not path.is_relative_to(root):
        raise RuntimeError("redirected demonstration output")
    if path.exists():
        info = path.stat()
        if directory:
            if not stat.S_ISDIR(info.st_mode):
                raise RuntimeError("invalid demonstration directory")
        elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise RuntimeError("invalid demonstration output")
    return path


class Lab:
    def __init__(self, work):
        self.work = work
        self.workspace = work / "keys"
        self.children = []
        self.logs = []
        self.services = {}
        self.processes = []
        self.sockets = {}
        self.ports = {}
        self.clients = []
        self.private = []
        for role in ROLES:
            endpoint = socket.socket()
            try:
                endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                endpoint.bind(("127.0.0.1", 0))
                endpoint.listen(32)
                self.sockets[role] = endpoint
                self.ports[role] = endpoint.getsockname()[1]
            except BaseException:
                endpoint.close()
                for owned in self.sockets.values():
                    owned.close()
                raise
        self.configuration = Configuration(
            self.ports["gateway"], self.ports["documents"], self.ports["metrics"]
        )

    async def open(self):
        self.client = httpx.AsyncClient(
            trust_env=False,
            follow_redirects=False,
            timeout=0.8,
            headers={"Accept-Encoding": "identity"},
            limits=httpx.Limits(max_keepalive_connections=0),
        )
        self.clients.append(self.client)

    async def request(self, role, path, token=None, headers=None):
        supplied = dict(headers or {})
        if token is not None:
            supplied["Authorization"] = "Bearer " + token
        async with asyncio.timeout(2):
            async with self.client.stream(
                "GET", self.configuration.url(role) + path, headers=supplied
            ) as response:
                assert response.headers.get("content-encoding", "identity") == "identity"
                raw = bytearray()
                async for chunk in response.aiter_raw():
                    assert len(raw) + len(chunk) <= 8192
                    raw.extend(chunk)
                return response.status_code, strict_json(bytes(raw)), dict(response.headers)

    async def health(self, role):
        status, body, _ = await self.request(role, "/health")
        assert status == 200 and body["role"] == role
        return body

    async def start(self, role):
        generation = sum(p["role"] == role for p in self.processes) + 1
        endpoint = self.sockets.pop(role, None)
        if endpoint is None:
            endpoint = socket.socket()
            endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                endpoint.bind(("127.0.0.1", self.ports[role]))
                endpoint.listen(32)
            except BaseException:
                endpoint.close()
                raise
        log = output_path(self.work / f"{role}-{generation}.jsonl", self.work).open("w")
        self.logs.append(log)
        args = [
            sys.executable,
            "-I",
            "-m",
            "trustgate",
            "serve",
            "--role",
            role,
            "--workspace",
            str(self.workspace),
            "--fd",
            str(endpoint.fileno()),
        ]
        for service in ("gateway", "documents", "metrics"):
            args.extend([f"--{service}-port", str(self.ports[service])])
        try:
            child = subprocess.Popen(
                args, cwd=self.work, stdout=log, stderr=log, pass_fds=(endpoint.fileno(),)
            )
        finally:
            endpoint.close()
        self.children.append(child)
        self.services[role] = child
        evidence = {"role": role, "pid": child.pid, "port": self.ports[role]}
        self.processes.append(evidence)
        async with asyncio.timeout(12):
            while True:
                if child.poll() is not None:
                    raise RuntimeError("owned service exited before readiness")
                try:
                    health = await self.health(role)
                    assert health["pid"] == child.pid and health["status"] == "ready"
                    evidence["process_id"] = health["process_id"]
                    return health
                except httpx.HTTPError:
                    pass
                await asyncio.sleep(0.025)

    @staticmethod
    def stop(child):
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=3)
        assert child.poll() is not None

    def stop_service(self, role):
        child = self.services[role]
        self.stop(child)
        with socket.socket() as probe:
            probe.settimeout(0.2)
            assert probe.connect_ex(("127.0.0.1", self.ports[role])) != 0
        return {"pid": child.pid, "exit_code": child.returncode}

    def remember(self, token):
        self.private.append(token.encode())
        if len(token.split(".")) == 3 and token.split(".")[2]:
            self.private.append(token.split(".")[2].encode())
        return token

    async def close(self):
        errors = []
        for client in self.clients:
            try:
                await client.aclose()
            except Exception:
                errors.append("client_close")
        for child in reversed(self.children):
            try:
                self.stop(child)
            except Exception:
                errors.append("child_stop")
        for endpoint in self.sockets.values():
            try:
                endpoint.close()
            except OSError:
                errors.append("socket_close")
        for log in self.logs:
            try:
                log.close()
            except OSError:
                errors.append("log_close")
        listeners = True
        for port in self.ports.values():
            with socket.socket() as probe:
                probe.settimeout(0.2)
                listeners &= probe.connect_ex(("127.0.0.1", port)) != 0
        return {
            "owned_processes_exited": all(child.poll() is not None for child in self.children),
            "owned_listeners_closed": listeners,
            "owned_descriptors_closed": all(log.closed for log in self.logs)
            and all(s.fileno() == -1 for s in self.sockets.values()),
            "http_clients_closed": all(client.is_closed for client in self.clients),
            "all_cleanup_attempts_succeeded": not errors,
        }


async def observe(lab, result, case, role, path, token, status, error=None, headers=None):
    before = {
        service: (await lab.health(service))["audit"]["allowed"]
        for service in ("documents", "metrics")
        if lab.services[service].poll() is None
    }
    actual, body, response_headers = await lab.request(role, path, token, headers)
    receipt = {
        "id": case,
        "destination": role,
        "status": actual,
        "token_sha256": fingerprint(token.encode()) if token is not None else None,
        "correlation_id": body.get("correlation_id"),
    }
    result["observations"].append(receipt)
    assert actual == status and correlation(body.get("correlation_id"))
    assert response_headers.get("x-correlation-id") == body["correlation_id"]
    if actual == 200:
        receipt["result"] = {
            key: body[key] for key in ("service", "resource", "tenant", "subject", "content")
        }
        assert set(body) == {
            "service",
            "resource",
            "tenant",
            "subject",
            "content",
            "correlation_id",
        }
        assert body["content"].startswith("Fictional ")
    else:
        receipt["error"] = body.get("error")
        assert set(body) == {"error", "correlation_id"} and body["error"] == error
        assert all(
            word not in encoded(body)
            for word in (b"Fictional Harbor guide", b"Fictional Meadow guide")
        )
        for service, count in before.items():
            assert (await lab.health(service))["audit"]["allowed"] == count
        receipt["backend_allow_counts_unchanged"] = True
    return body


async def exercise(lab, result):
    checks = result["checks"]
    result["stage"] = "initialize_and_start"
    result["keys"] = initialize(lab.workspace)
    for issuer in ("access", "delegation"):
        lab.private.append(read_private(lab.workspace / f"{issuer}-private.pem"))
    access = load_private(lab.workspace, "access")
    delegation = load_private(lab.workspace, "delegation")
    await lab.open()
    result["initial_health"] = {}
    for role in ROLES:
        health = await lab.start(role)
        result["initial_health"][role] = {
            key: health[key]
            for key in ("role", "pid", "process_id", "policy_sha256", "key_fingerprints")
        }
    assert len({p["pid"] for p in lab.processes}) == 3
    checks["three_independent_services_and_disposable_keys"] = True
    good = lab.remember(issue_access(access, "alice", "harbor", ["documents:read", "metrics:read"]))
    bob = lab.remember(issue_access(access, "bob", "meadow", ["documents:read"]))
    result["stage"] = "successful_authorization"
    doc = await observe(
        lab, result, "valid-documents", "gateway", "/v1/documents/doc-harbor", good, 200
    )
    metric = await observe(
        lab, result, "valid-metrics", "gateway", "/v1/metrics/metric-harbor", good, 200
    )
    assert (
        doc["content"] == "Fictional Harbor guide"
        and metric["content"] == "Fictional Harbor count: 7"
    )
    await observe(
        lab, result, "valid-second-tenant", "gateway", "/v1/documents/doc-meadow", bob, 200
    )
    checks["valid_access_reaches_both_independent_backends"] = True

    result["stage"] = "gateway_denials"
    insufficient = lab.remember(issue_access(access, "alice", "harbor", ["metrics:read"]))
    unknown = lab.remember(issue_access(access, "mallory", "harbor", ["documents:read"]))
    wrong_tenant = lab.remember(issue_access(access, "alice", "meadow", ["documents:read"]))
    for case, token, path in [
        ("insufficient-scope", insufficient, "/v1/documents/doc-harbor"),
        ("cross-tenant", good, "/v1/documents/doc-meadow"),
        ("tenant-membership", wrong_tenant, "/v1/documents/doc-meadow"),
        ("unknown-subject", unknown, "/v1/documents/doc-harbor"),
        ("unknown-resource", good, "/v1/documents/doc-unknown"),
    ]:
        await observe(lab, result, case, "gateway", path, token, 403, "policy_denied")
    payload = segments(good)[1]
    invalid = []
    for name, changes in [
        ("wrong-issuer", {"iss": "wrong-issuer"}),
        ("wrong-audience", {"aud": "wrong-audience"}),
        (
            "expired",
            {
                "iat": int(time.time()) - 10,
                "nbf": int(time.time()) - 10,
                "exp": int(time.time()) - 1,
            },
        ),
    ]:
        token = jwt.encode(
            {**payload, **changes}, access, algorithm="EdDSA", headers={"kid": "access-v1"}
        )
        invalid.append((name, lab.remember(token)))
    invalid.append(
        (
            "bad-signature",
            lab.remember(
                jwt.encode(
                    payload,
                    Ed25519PrivateKey.generate(),
                    algorithm="EdDSA",
                    headers={"kid": "access-v1"},
                )
            ),
        )
    )
    invalid.append(
        (
            "wrong-algorithm",
            lab.remember(
                jwt.encode(
                    payload,
                    "disposable-synthetic-hmac-test-key",
                    algorithm="HS256",
                    headers={"kid": "access-v1"},
                )
            ),
        )
    )
    for case, token in invalid:
        await observe(
            lab, result, case, "gateway", "/v1/documents/doc-harbor", token, 401, "invalid_token"
        )
    checks["invalid_cryptography_claims_scope_and_membership_deny"] = True

    result["stage"] = "spoofed_headers_and_direct_backends"
    spoof = {
        "X-Subject": "bob",
        "X-Tenant": "meadow",
        "X-Correlation-ID": "caller-controlled",
        "X-Forwarded-User": "bob",
        "Forwarded": "for=untrusted",
    }
    body = await observe(
        lab,
        result,
        "spoofed-headers-valid-token",
        "gateway",
        "/v1/documents/doc-harbor",
        good,
        200,
        headers=spoof,
    )
    assert (
        body["subject"] == "alice"
        and body["tenant"] == "harbor"
        and body["correlation_id"] != "caller-controlled"
    )
    for role, path in [
        ("documents", "/v1/documents/doc-harbor"),
        ("metrics", "/v1/metrics/metric-harbor"),
    ]:
        await observe(
            lab,
            result,
            "direct-missing-" + role,
            role,
            path,
            None,
            401,
            "missing_token",
            headers=spoof,
        )
        await observe(
            lab, result, "direct-access-token-" + role, role, path, good, 401, "invalid_token"
        )
    delegated = lab.remember(delegate(delegation, payload, "documents", "doc-harbor", "a" * 32))
    await observe(
        lab,
        result,
        "direct-valid-delegation",
        "documents",
        "/v1/documents/doc-harbor",
        delegated,
        200,
    )
    await observe(
        lab,
        result,
        "wrong-backend-audience",
        "metrics",
        "/v1/metrics/metric-harbor",
        delegated,
        401,
        "invalid_token",
    )
    await observe(
        lab,
        result,
        "wrong-delegated-resource",
        "documents",
        "/v1/documents/doc-meadow",
        delegated,
        403,
        "binding_denied",
    )
    checks["spoofed_headers_discarded_and_direct_backends_enforce"] = True

    result["stage"] = "policy_failure_and_exact_restore"
    policy = safe_path(lab.workspace / "policy.json")
    original = read_private(policy)
    try:
        policy.write_bytes(b"{}")
        await observe(
            lab,
            result,
            "gateway-policy-failure",
            "gateway",
            "/v1/documents/doc-harbor",
            good,
            503,
            "policy_unavailable",
        )
        await observe(
            lab,
            result,
            "backend-policy-failure",
            "documents",
            "/v1/documents/doc-harbor",
            delegated,
            503,
            "policy_unavailable",
        )
        assert (await lab.health("gateway"))["policy_ready"] is False
    finally:
        safe_path(policy).write_bytes(original)
    result["policy_restoration"] = {
        "exact_original_sha256": fingerprint(original),
        "restored_sha256": fingerprint(read_private(policy)),
    }
    assert read_private(policy) == original
    await observe(lab, result, "policy-restored", "gateway", "/v1/documents/doc-harbor", good, 200)
    checks["policy_failure_denies_and_only_exact_bytes_restore"] = True

    result["stage"] = "backend_stop_and_recovery"
    stopped = lab.stop_service("documents")
    await observe(
        lab,
        result,
        "backend-unavailable",
        "gateway",
        "/v1/documents/doc-harbor",
        good,
        503,
        "upstream_unavailable",
    )
    fresh = await lab.start("documents")
    assert fresh["process_id"] != result["initial_health"]["documents"]["process_id"]
    result["backend_restart"] = {
        "stopped": stopped,
        "new_process_id": fresh["process_id"],
        "new_pid": fresh["pid"],
    }
    await observe(
        lab, result, "backend-recovered", "gateway", "/v1/documents/doc-harbor", good, 200
    )
    await observe(
        lab,
        result,
        "direct-still-denied-after-restart",
        "documents",
        "/v1/documents/doc-harbor",
        None,
        401,
        "missing_token",
    )
    checks["backend_restart_recovers_without_weakening_authorization"] = True
    result["final_audit"] = {}
    for role in ROLES:
        audit = (await lab.health(role))["audit"]
        result["final_audit"][role] = {
            **{key: audit[key] for key in ("allowed", "denied", "retained_decisions")},
            "last_decision": audit["recent_decisions"][-1],
        }
    assert all(value not in encoded(result) for value in lab.private)
    checks["sanitized_bounded_decisions_and_secret_free_evidence"] = True
    result["stage"] = "scenarios_passed"
    assert len(checks) == 7 and all(checks.values())


async def run_lab(lab, result):
    try:
        await exercise(lab, result)
    finally:
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, signal.SIG_IGN)
        result["cleanup"] = await lab.close()


def main():
    root = Path.cwd().resolve()
    scratch = output_path(root / ".scratch", root, directory=True)
    scratch.mkdir(exist_ok=True)
    evidence = output_path(
        Path(os.environ.get("PROJECT100_EVIDENCE_DIR", str(root / "evidence"))),
        root,
        directory=True,
    )
    evidence.mkdir(parents=True, exist_ok=True)
    output_path(evidence / "runtime.json", root)
    output_path(evidence / "runtime-logs", root, directory=True)
    result = {
        "status": "FAIL",
        "python": platform.python_version(),
        "platform": platform.platform(),
        "runtime_kind": "three independent HTTP processes with independent authorization",
        "cryptographic_runtime": {
            "pyjwt": jwt.__version__,
            "cryptography": cryptography.__version__,
            "openssl": backend.openssl_version_text(),
            "native_security_assessment": "not performed by the Python dependency audit",
        },
        "checks": {},
        "observations": [],
    }
    started = time.monotonic()
    temporary = None
    private = []
    previous = {}
    failure = None

    def interrupted(signum, _frame):
        raise InterruptedError(f"owned demonstration interrupted by signal {signum}")

    for sig in (signal.SIGINT, signal.SIGTERM):
        previous[sig] = signal.signal(sig, interrupted)
    try:
        with tempfile.TemporaryDirectory(prefix="trust-runtime-", dir=scratch) as directory:
            temporary = Path(directory)
            lab = Lab(temporary)
            private = lab.private
            try:
                asyncio.run(run_lab(lab, result))
                result["status"] = "PASS"
            finally:
                for sig in previous:
                    signal.signal(sig, signal.SIG_IGN)
                result["processes"] = lab.processes
                logs = output_path(evidence / "runtime-logs", root, directory=True)
                logs.mkdir(exist_ok=True)
                result["retained_child_logs"] = {}
                for path in sorted(temporary.glob("*.jsonl")):
                    with path.open("rb") as source:
                        retained = source.read(MAX_LOG)
                    assert all(value not in retained for value in private)
                    output_path(logs / path.name, root).write_bytes(retained)
                    size = path.stat().st_size
                    result["retained_child_logs"][path.name] = {
                        "sha256": fingerprint(retained),
                        "retained_bytes": len(retained),
                        "observed_bytes": size,
                        "truncated": size > len(retained),
                    }
    except BaseException as error:
        failure = error
        result["status"] = "FAIL"
        result["failure"] = {
            "exception_type": type(error).__name__,
            "code": getattr(error, "code", "scenario_failed"),
        }
    finally:
        result.setdefault("cleanup", {})["owned_temporary_keys_removed"] = (
            temporary is None or not temporary.exists()
        )
        if not all(result["cleanup"].values()):
            result["status"] = "FAIL"
        result["observed_seconds"] = round(time.monotonic() - started, 6)
        raw = encoded(result) + b"\n"
        if any(value in raw for value in private):
            raise RuntimeError("private material detected before evidence publication")
        if len(raw) > 16000:
            result["status"] = "FAIL"
            result["receipt_size_limit_exceeded"] = True
            raw = encoded(result) + b"\n"
        output_path(evidence / "runtime.json", root).write_bytes(raw)
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        sys.stdout.write(raw.decode())
    if failure is not None or result["status"] != "PASS":
        raise RuntimeError("authorization demonstration failed; see sanitized receipt") from None


if __name__ == "__main__":
    main()
