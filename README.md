# Zero-Trust Authorization Gateway

Project 089 protects two independent fictional HTTP services through a local
gateway. The gateway validates short-lived Ed25519 access credentials and explicit
tenant/resource policy. Each backend independently validates a different, narrowly
bound delegation credential. Being on loopback is never sufficient authorization.

This is a bounded educational system, not production identity infrastructure.
It has no TLS, remote identity provider, dynamic key lookup, replay prevention or
token revocation. All identities, documents and metrics are fictional.

## Install and run

Use Python 3.12 on macOS or Linux. No Docker, models or external services are needed.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements-dev.txt
mkdir -p .scratch/build-temp .cache/pip
TMPDIR="$PWD/.scratch/build-temp" PIP_CACHE_DIR="$PWD/.cache/pip" \
  .venv/bin/python -m pip install --no-deps --no-build-isolation -e .
.venv/bin/python scripts/demo.py
```

The demo owns three independent service processes, disposable key files and ports.
It writes `evidence/runtime.json` and prints the identical sanitized JSON object.
Cleanup removes its temporary credentials and stops only its own children. The
clean installed-wheel check retains a separate `evidence/installed-runtime.json`.

For manual use, initialize an ignored workspace:

```sh
mkdir -p .scratch
.venv/bin/trustgate init --workspace .scratch/auth
```

Run each role in its own terminal, using the same explicit ports:

```sh
.venv/bin/trustgate serve --role documents --workspace .scratch/auth \
  --gateway-port 18091 --documents-port 18092 --metrics-port 18093
.venv/bin/trustgate serve --role metrics --workspace .scratch/auth \
  --gateway-port 18091 --documents-port 18092 --metrics-port 18093
.venv/bin/trustgate serve --role gateway --workspace .scratch/auth \
  --gateway-port 18091 --documents-port 18092 --metrics-port 18093
```

Issue a credential to a new private file, then request a fixed resource:

```sh
.venv/bin/trustgate issue --workspace .scratch/auth --subject alice \
  --scope documents:read --output .scratch/alice-access.jwt
.venv/bin/trustgate request --gateway-port 18091 --documents-port 18092 \
  --metrics-port 18093 --service documents --resource doc-harbor \
  --token-file .scratch/alice-access.jwt
```

Issuance prints only a fingerprint. It refuses to overwrite a token file. Access
credentials last at most 60 seconds; issue a fresh credential to a different owned
file after expiry. Token bytes never appear in process arguments or normal CLI
output. Stop manual servers with Ctrl-C. Manual key/token files remain private
until their owner removes them; initialization never overwrites existing state.

## Fixed authorization contract

| Subject | Tenant | Documents | Metrics |
| --- | --- | --- | --- |
| `alice` | `harbor` | `doc-harbor` | `metric-harbor` |
| `bob` | `meadow` | `doc-meadow` | `metric-meadow` |

The only protected methods are GET on `/v1/documents/{resource_id}` and
`/v1/metrics/{resource_id}`. They require `documents:read` and `metrics:read`
respectively. A valid signature and tenant claim alone never establish membership.
Unknown subjects, resources, scopes and cross-tenant access deny by default.

Access credentials require exact claims, integer ordered times, a fixed issuer,
gateway-only audience and maximum 60-second lifetime. Headers contain exactly
the fixed EdDSA algorithm, JWT type and access key ID. Duplicate JSON, extra
header fields, remote key references, unsigned tokens and algorithm substitution
are rejected before resource authorization.

The gateway signs a distinct delegation credential with at most ten seconds of
life, never beyond the access expiry. It binds the backend audience, exact method,
route, resource, scope, tenant, subject and a generated correlation ID. Incoming
identity, forwarding and correlation headers are discarded; only freshly
constructed headers reach the backend. The original access token is never
forwarded. Backends independently verify the delegation signature, claims,
request binding and the same explicit policy.

`policy.json` must retain its exact initialized bytes. Startup validates it, and
every protected request checks it again. A missing, changed or invalid file denies
before forwarding or data access. Restoring those exact original owned bytes
restores the fixed policy; arbitrary policy edits and dynamic grants are unsupported.

## Bounds and operational metadata

The application uses explicit `127.0.0.1` endpoints, no redirects or proxies,
8-KiB request-header/response limits, a 4-KiB compact-token limit, bounded decoded
JWT segments, a two-second upload deadline and a one-second upstream deadline.
Protected GET requests reject bodies and queries. Upstream responses must match
the authorized service, resource, subject, tenant and generated correlation.

`GET /health` exposes service identity, public-key fingerprints, policy readiness
and a bounded sanitized decision summary. This public operational metadata is
fictional and intended for this local laboratory; it is not a protected document
endpoint or a production audit API. The in-memory ring retains at most 64 decisions
and exposes its eight most recent entries. It disappears on restart. Unverified
token claims, raw credentials, signatures and arbitrary headers are never retained.

Keys use guarded mode-0600 files outside tracked source. The gateway loads access
public and delegation private keys; backends load only delegation public keys.
The offline issuer uses the access private key. Filesystem ownership and the local
operator are trusted; no malicious-host isolation or key-rotation guarantee is made.
Bearer credentials remain usable until expiry, and token replay is not prevented.

## Verification and pending learning

```sh
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/python -m pytest --cov=trustgate --cov-branch --cov-report=term-missing
.venv/bin/python scripts/verify_wheel.py
```

See [architecture](docs/architecture.md), [verification](docs/verification.md),
[learning guide](docs/learning-guide.md) and [project report](docs/project-report.md).
The implementation follows the fixed-algorithm guidance in the
[PyJWT API reference](https://pyjwt.readthedocs.io/en/latest/api.html); library
validation and the explicit local policy are separate checks.

Reserved independent challenge, **unimplemented**: **Add bounded scoped-token
revocation with deterministic expiry tests.** Personal documentation review,
walkthrough and independent implementation remain pending.

## Recorded full authoring gate

The final local gate passed 84 tests with zero failures, errors or skips, Ruff, dependency consistency and source/wheel builds. Statement coverage was 493/553 (89.15%), branch coverage 141/182 (77.47%) and combined coverage 86.26%. The hash-locked Python dependency audit checked 57 distributions with zero returned known findings; native OpenSSL and host security are outside that scan.

The final direct run passed in 5.43646 seconds; the separate clean installed-wheel run passed in 12.441204 seconds. Each verified all seven scenarios and all six owned-cleanup conditions. These synthetic durations are observations, not performance benchmarks. The first run remains separately preserved. Exact-commit hosted CI and shared publication are recorded by the batch release checkpoint. All personal learning remains pending.
