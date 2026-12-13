# Authorization architecture

Three separate HTTP processes implement a fixed local trust boundary: a gateway,
a fictional documents service and a fictional metrics service. The only bind and
connect host is `127.0.0.1`; all three ports are explicitly configured and distinct.
Loopback location never substitutes for a credential at a protected endpoint.

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant B as Selected backend
    C->>G: Access credential and fixed GET route
    G->>G: Verify access signature, issuer, audience, time and policy
    G->>G: Mint short delegation bound to exact request
    G->>B: Fresh headers with delegation credential
    B->>B: Independently verify delegation and membership policy
    B-->>G: Bound resource response and correlation
    G->>G: Check response identity and byte bounds
    G-->>C: Authorized fictional content
```

## Distinct credential roles

The offline access issuer signs Ed25519 credentials with issuer
`project100-access-issuer`, audience `project100-gateway` and key ID `access-v1`.
The gateway validates them using only that access public key. Its separate
delegation private key signs issuer `project100-gateway-issuer`, key ID
`delegation-v1` and exactly one selected backend audience. Each backend loads
only the delegation public key; it neither loads access private keys nor trusts
the original client credential.

Headers contain exactly `alg`, `typ` and `kid`, with fixed expected values.
Compact tokens and decoded segments are bounded; base64url encoding must be
canonical. Duplicate JSON keys, nonfinite numbers, invalid Unicode, extra claims,
remote key references and critical-header extensions are rejected. Algorithm
selection is hard-coded to EdDSA and the trusted key; attacker header values never
select a key or verification algorithm. This follows the
[PyJWT API guidance](https://pyjwt.readthedocs.io/en/latest/api.html).

All credentials require `iss`, `aud`, `sub`, `jti`, `iat`, `nbf`, `exp`, `tenant`
and `scopes`. Time fields are strict integers with ordered bounds and a limited
lifetime. PyJWT verifies signature, issuer, exact audience, not-before, issued-at
and expiration with zero leeway. Access lifetime is at most 60 seconds. Delegation
lifetime is at most ten seconds and cannot exceed the original access expiration.
These use wall-clock JWT time; a reliable local clock is required. There is no
distributed-clock or clock-rollback defense claim.

A delegation additionally binds GET, the exact path/resource and generated
correlation ID. It carries only the selected backend's read scope. Original
Authorization, identity, forwarding and correlation headers never reach the
upstream; a new header set carries only the new delegation and standard transport
headers. Backends ignore untrusted identity headers and validate the signed
identity and request binding themselves.

## Policy and resource authorization

The fixed policy maps alice to harbor and bob to meadow, and binds each of four
fixed resources to its tenant and service. A tenant claim alone cannot change a
subject's membership. The route's read scope must be present and no unknown scope
is accepted. Unknown subject, resource, service or cross-tenant access denies.
No caller-selected backend URL, arbitrary query, path rewriting or dynamic grant
configuration exists.

Initialization writes the exact canonical `policy.json`. Every process validates
it before serving and every protected request checks its bytes again before
forwarding or reading data. Missing, malformed or changed policy denies with a
sanitized error. The controlled demo restores only its exact original owned bytes.
This is configuration-failure handling, not token revocation or arbitrary hot
policy editing. A protected endpoint never serves stale cached policy after a
failed check. Health reports degraded policy readiness without resource content.

## Bounds, failures and audit

JWT input is at most 4 KiB, with smaller decoded header/payload bounds and an exact
64-byte Ed25519 signature. Requests have at most 32 headers and 8 KiB of header
content. Duplicate Authorization fields fail. Protected GET routes reject bodies,
queries and percent-encoded paths. Body reading has a two-second overall deadline.
Uvicorn has bounded admission, a short backlog/keep-alive, no WebSockets and no
trusted proxy-header interpretation.

The gateway's upstream client has a one-second whole-operation deadline, bounded
raw response streaming, disabled environment proxies and redirects, and no
automatic retries. It rejects compressed, malformed or identity-mismatched replies.
Service, resource, tenant, subject and correlation must match the authorized
request, including the response correlation header. An unavailable or rejected
backend produces a sanitized failure; no locally invented resource response is
substituted. Response and client objects close on cancellation.

Each service retains at most 64 sanitized decisions in memory, with saturated
allow/deny counters. Only verified claims may populate subject and tenant; token
bytes, signatures and arbitrary headers are never retained. Health exposes the
eight most recent fictional decisions as public local operational metadata.
Restart clears this educational trail; it is not a durable compliance audit log.
The gateway creates a new correlation for each request and disregards caller
correlation headers. Replaying a delegation can repeat its correlation value.

## Key handling and limitations

Two independent disposable key pairs use guarded regular single-link mode-0600
files below an owned workspace. Symbolic-link paths, oversized files, mismatched
key pairs and unsafe permissions fail closed. Issuance creates a new private
token file and prints only its fingerprint. No public token endpoint exists.
The demo removes its key workspace; manual state remains operator-owned.

This design trusts the local operator and filesystem ownership. It does not
provide TLS, key rotation, external identity federation, production audit storage,
malicious-host isolation or high availability. A copied valid bearer delegation
can be replayed until expiry. Network location is not authentication, and JWT
verification alone is not resource authorization.

Cryptographic library/OpenSSL versions are measured in the runtime receipt.
A Python dependency audit does not establish native OpenSSL or operating-system
security status. The reserved learner challenge remains **unimplemented**:
**Add bounded scoped-token revocation with deterministic expiry tests.**
