# Personal learning guide — pending

Implementation and automated evidence do not establish personal mastery. All
documentation review, code walkthrough and independent-change flags remain pending.

## Source reading order

1. [`models.py`](../trustgate/models.py): fixed fictional identities, resources,
   route construction and strict JSON bounds.
2. [`files.py`](../trustgate/files.py) and [`keys.py`](../trustgate/keys.py): private
   file guards, independent issuers and which keys each process loads.
3. [`tokens.py`](../trustgate/tokens.py): compact parsing, fixed cryptographic
   validation, time limits and exact delegation binding.
4. [`policy.py`](../trustgate/policy.py): membership, resource scope and policy-file
   consistency. Compare a valid signature with an actual authorization decision.
5. [`api.py`](../trustgate/api.py), [`upstream.py`](../trustgate/upstream.py) and
   [`audit.py`](../trustgate/audit.py): request flow, forwarding, independent backend
   enforcement and bounded sanitized decisions.
6. [`__main__.py`](../trustgate/__main__.py), [tests](../tests/) and
   [`demo.py`](../scripts/demo.py): private CLI issuance, deterministic negative
   cases and genuine separate-process evidence.

## Plain concepts

A signature shows that the holder of a trusted signing key issued a credential.
It does not itself grant permission to a particular tenant's document. The issuer
names who created a credential; the audience names the service allowed to accept
it. A scope describes a limited action, and membership policy decides whether
that subject may perform it on that resource.

Delegation gives the selected backend a new, narrower credential for the already
authorized request. A bearer credential can be used by whoever possesses its
bytes until its validity ends. A correlation ID connects request observations;
it is not proof of identity or an authorization permission.

## Walkthrough questions

1. Follow an access token through bounded compact parsing, strict claims,
   cryptographic verification and resource policy. Explain why each check has a
   separate purpose.
2. Trace the new delegation token and the backend's independent validation.
   Explain issuer/audience separation and why an original access token fails at a
   backend even when it was accepted at the gateway.
3. Inspect the captured forwarding test. Identify which caller headers disappear
   and why a generated correlation belongs to a verified request rather than a
   trusted caller assertion.
4. Walk through a valid-signature cross-tenant denial and the policy-file failure
   probe. Explain how signature validity differs from authorization and readiness.
5. Explain the limits of short expiration: a bearer token can still be copied and
   replayed before expiry. Describe the wall-clock and filesystem assumptions.
6. Review sanitized decisions and native-library provenance. State what this
   educational audit trail and the Python dependency audit do not prove.

## Prediction and debugging practice — pending

Before running each change in a fresh owned workspace, predict its status and
whether any backend allow counter should increase. Then compare the actual
response, generated correlation and sanitized decision with that prediction.

- Give alice a correctly signed token claiming meadow and request `doc-meadow`.
- Send a valid gateway access token directly to the documents backend.
- Send a documents delegation to metrics, or change the resource in the URL.
- Add one harmless-looking space to the policy file, then restore its exact bytes.
- Stop the selected backend while the other remains healthy.
- Replay a valid delegation before expiry; explain why replay currently remains
  possible and why that differs from the reserved revocation work.

For a failure, first identify whether rejection occurred at input parsing,
cryptographic validation, policy, request binding or the upstream response check.
Do not print tokens to debug; use fingerprints, fixed error codes and correlations.
Do not weaken a validation check merely to make a demonstration pass.

## Interview questions — pending preparation

- Why must the backend validate a credential even when a gateway fronts it?
- How can a valid signature still lead to a cross-tenant denial?
- Why are issuer and audience checks both necessary?
- Why should an untrusted token header never choose the verification algorithm?
- How does delegation narrow privilege and expiration without providing revocation?
- What does a one-second overall deadline guarantee that an inactivity timeout does not?
- What can this local audit trail and a Python dependency audit legitimately prove?

Reserved independent challenge, **not implemented**: **Add bounded scoped-token
revocation with deterministic expiry tests.** Define scope, capacity, expiry and
revocation behavior before writing the independent change. Do not mark learning
complete until the user's own work is genuinely verified.
