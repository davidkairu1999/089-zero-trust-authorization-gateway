"""Cryptographic negative cases use freshly generated synthetic keys only."""

import base64
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from trustgate.models import GateError
from trustgate.tokens import delegate, issue_access, segments, verify, verify_binding


def signed(key, claims, header=None):
    return jwt.encode(
        claims, key, algorithm="EdDSA", headers=header or {"typ": "JWT", "kid": "access-v1"}
    )


def claims(key):
    return segments(issue_access(key, "alice", "harbor", ["documents:read"]))[1]


def test_separate_issuers_audiences_and_exact_binding(access_key, delegation_key):
    access = issue_access(access_key, "alice", "harbor", ["documents:read", "metrics:read"])
    identity = verify(access, access_key.public_key())
    token = delegate(delegation_key, identity, "documents", "doc-harbor", "a" * 32)
    delegated = verify(token, delegation_key.public_key(), service="documents")
    assert delegated["exp"] <= identity["exp"] and delegated["exp"] - delegated["iat"] <= 10
    assert delegated["scopes"] == ["documents:read"]
    verify_binding(delegated, "documents", "doc-harbor", "/v1/documents/doc-harbor", "GET")
    for key, service, value in [
        (delegation_key.public_key(), "documents", access),
        (access_key.public_key(), None, token),
        (delegation_key.public_key(), "metrics", token),
    ]:
        with pytest.raises(GateError, match="invalid_token"):
            verify(value, key, service=service)
    with pytest.raises(GateError, match="binding_denied"):
        verify_binding(delegated, "documents", "doc-meadow", "/v1/documents/doc-meadow", "GET")


@pytest.mark.parametrize(
    "field,value",
    [
        ("iss", "other"),
        ("aud", "other"),
        ("aud", ["project100-gateway"]),
        ("iat", True),
        ("nbf", 1.0),
        ("exp", True),
        ("sub", 3),
        ("tenant", "bad tenant"),
        ("jti", "bad"),
        ("scopes", "documents:read"),
        ("scopes", ["documents:read"] * 2),
        ("exp", 2**53),
        ("extra", 1),
    ],
)
def test_strict_claim_types_and_bindings(access_key, field, value):
    payload = claims(access_key)
    payload[field] = value
    with pytest.raises(GateError, match="invalid_token"):
        verify(signed(access_key, payload), access_key.public_key())


@pytest.mark.parametrize(
    "field", ["iss", "aud", "sub", "jti", "iat", "nbf", "exp", "tenant", "scopes"]
)
def test_all_claims_required(access_key, field):
    payload = claims(access_key)
    del payload[field]
    with pytest.raises(GateError):
        verify(signed(access_key, payload), access_key.public_key())


@pytest.mark.parametrize("variant", ["expired", "future", "too-long", "unordered", "signature"])
def test_signature_and_time_checks(access_key, variant):
    payload = claims(access_key)
    key = access_key
    now = int(time.time())
    if variant == "expired":
        payload.update(iat=now - 20, nbf=now - 20, exp=now - 1)
    elif variant == "future":
        payload.update(iat=now + 20, nbf=now + 20, exp=now + 30)
    elif variant == "too-long":
        payload["exp"] = payload["iat"] + 61
    elif variant == "unordered":
        payload["nbf"] = payload["exp"]
    else:
        key = Ed25519PrivateKey.generate()
    with pytest.raises(GateError, match="invalid_token"):
        verify(signed(key, payload), access_key.public_key())


@pytest.mark.parametrize(
    "extra",
    [
        {"kid": "unknown"},
        {"typ": "other"},
        {"jku": "https://example.com/keys"},
        {"crit": ["exp"]},
        {"x5u": "https://example.com/key"},
    ],
)
def test_header_extensions_denied(access_key, extra):
    header = {"typ": "JWT", "kid": "access-v1", **extra}
    with pytest.raises(GateError):
        verify(signed(access_key, claims(access_key), header), access_key.public_key())


@pytest.mark.parametrize("raw", ["", "a.b", "a.b.c.d", "x" * 4097, "a=.b.c", "@@.x.y"])
def test_bad_compact_token(access_key, raw):
    with pytest.raises(GateError):
        verify(raw, access_key.public_key())


@pytest.mark.parametrize("part", ["header", "payload"])
def test_valid_signature_does_not_accept_duplicate_json(access_key, part):
    header = b'{"alg":"EdDSA","typ":"JWT","kid":"access-v1"}'
    payload = json.dumps(claims(access_key), separators=(",", ":")).encode()
    if part == "header":
        header = header[:-1] + b',"alg":"EdDSA"}'
    else:
        payload = payload[:-1] + b',"tenant":"meadow"}'

    def enc(value):
        return base64.urlsafe_b64encode(value).rstrip(b"=")

    material = enc(header) + b"." + enc(payload)
    token = (material + b"." + enc(access_key.sign(material))).decode()
    with pytest.raises(GateError):
        verify(token, access_key.public_key())


def test_wrong_algorithm_rejected(access_key):
    for algorithm, key in [("none", None), ("HS256", "synthetic-test-key-which-is-long-enough")]:
        token = jwt.encode(
            claims(access_key), key, algorithm=algorithm, headers={"kid": "access-v1"}
        )
        with pytest.raises(GateError):
            verify(token, access_key.public_key())
