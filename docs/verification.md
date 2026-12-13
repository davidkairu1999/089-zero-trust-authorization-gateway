# Verification record

The implementation author ran 84 focused tests on Python 3.12.2/macOS. All passed
in 5.57 seconds with statement and branch coverage; combined coverage reported
86%. Ruff lint and formatting checks passed. The framework emitted its documented
TestClient deprecation warning for HTTPX; tests still passed with the pinned stack.
Aggregate release quality, clean installed-wheel execution, dependency audit and
exact-commit Actions are separate gates whose generated receipts determine final
release status.

Tests use freshly generated synthetic Ed25519 keys. They cover missing and wrongly
typed claims, time bounds, signature failure, wrong algorithms/issuer/audience,
signed duplicate JSON, remote key references, independent backend checks, exact
request binding, policy-file changes, private-file guards, duplicate Authorization,
spoofed headers, malformed peers, total deadlines and cancellation cleanup. ASGI
and explicit fake byte-stream tests are labeled as protocol tests, not real
independent-process evidence. A captured outbound request test proves caller
identity/forwarding headers and the original access token are not forwarded.

## First genuine runtime

[The immutable first receipt](first-runtime.json) records PASS in 5.409358 seconds.
It observed three independent service processes, a documents-service restart and
27 actual HTTP requests. All seven scenario checks and all six cleanup checks
passed. Exact stdout matched the 11,745-byte receipt; stderr was empty. This small
run establishes the observed scenarios, not a performance or availability benchmark.

| Observed HTTP status | Requests | Meaning in this fixed demonstration |
| --- | ---: | --- |
| 200 | 7 | Authorized gateway/backend content, spoofed-header handling and recovery |
| 401 | 11 | Missing or invalid credentials, wrong signature/issuer/audience/algorithm, expiry and unauthorized direct access |
| 403 | 6 | Scope, tenant membership, cross-tenant, unknown-resource/subject or delegation-binding denial |
| 503 | 3 | Controlled gateway/backend policy failure and stopped-backend failure |

Every denied observation required an error-only response and unchanged backend
allow counters. Successful requests reached both independent backends. A valid
direct delegation succeeded, demonstrating that authorization is credential-based;
direct requests with no token, spoofed headers or the original access token failed.
Wrong-backend delegation and wrong-resource binding also failed.

The policy probe modified only the owned disposable policy file, observed denial
at both gateway and backend, and restored the exact original bytes. The restart
probe stopped only the owned documents process, observed a gateway failure, then
started a new process and confirmed both authorized recovery and continuing direct
unauthorized denial. No policy or cryptographic check was relaxed for recovery.

The receipt retains token fingerprints, sanitized correlation/decision data and
public-key fingerprints. Raw tokens, signature segments and private PEM bytes were
checked absent from public evidence and retained bounded logs. Owned HTTP clients,
processes, listeners and descriptors closed, and temporary key state was removed.

The observed cryptographic runtime was PyJWT 2.15.1, cryptography 51.0.1 and OpenSSL
4.1.1 (1 Dec 2026). These are provenance observations, not a native security audit.
The package dependency audit does not assess the native OpenSSL or operating-system
attack surface. The final direct and installed-wheel demonstrations are retained
separately by the release runner, preserving this first-attempt evidence.

## Recorded authoring verification — 2026-12-12 (America/New_York)

The full quality runner passed Ruff lint and format, pytest, dependency consistency, hash-locked dependency audit, source/wheel builds, and a clean installed-wheel real runtime demonstration.

- Tests: 84 collected, 0 failures, 0 errors, 0 skipped.
- Statements: 493/553 (89.15%).
- Branches: 141/182 (77.47%).
- Combined coverage: 86.26%.
- Dependency audit: 57 distributions, 0 known findings at audit time.
- Direct actual runtime: PASS; 7 named scenario checks, reported separately from pytest cases.
- Clean installed wheel: real network/process demonstration passed from outside the source tree; temporary environment removed.
- Scoped cleanup: every recorded direct and installed-runtime cleanup condition passed.

Measurements: [quality.json](quality.json), [direct runtime](runtime.json), [installed runtime](installed-runtime.json), and [captured demonstration](demo.txt). The two runtime executions are repeated verification, not distinct feature or test-case counts. Their timings are measurements of a tiny synthetic demonstration, not throughput or scalability benchmarks.

This authoring evidence is distinct from Linux GitHub Actions. The batch release checkpoint records the matching published SHA and successful CI run. Source fingerprints cover program, tests, runtime scripts and dependency/CI configuration; report sealing happens afterward. The authoring archive hash describes the archive built during that gate, before these measured reports were sealed. CI builds the published documentation too. Dependency audit coverage does not constitute a complete native-library or infrastructure security assessment. Personal documentation review, code walkthrough and independent practice remain pending.
