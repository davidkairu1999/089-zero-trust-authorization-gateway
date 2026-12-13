"""Strict compact framing plus maintained cryptographic JWT validation."""

import base64
import re
import time
import uuid

import jwt

from .models import (
    AUDIENCE,
    DELEGATION_ISSUER,
    ISSUER,
    MAX_TOKEN,
    GateError,
    correlation,
    identifier,
    route,
    strict_json,
)

BASE = {"iss", "aud", "sub", "jti", "iat", "nbf", "exp", "tenant", "scopes"}
BOUND = {"method", "path", "resource", "correlation_id"}


def segments(token):
    if type(token) is not str or not 1 <= len(token) <= MAX_TOKEN:
        raise GateError("invalid_token", 401)
    try:
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError("compact JWT")
        decoded = []
        for part, limit in zip(parts, (512, 2048, 64), strict=True):
            if not re.fullmatch(r"[A-Za-z0-9_-]+", part):
                raise ValueError("base64url")
            if len(part) > (limit * 4 + 2) // 3:
                raise ValueError("segment bound")
            value = base64.urlsafe_b64decode(part + "=" * ((-len(part)) % 4))
            if len(value) > limit or base64.urlsafe_b64encode(value).rstrip(b"=").decode() != part:
                raise ValueError("noncanonical segment")
            decoded.append(value)
        if len(decoded[2]) != 64:
            raise ValueError("Ed25519 signature length")
        return strict_json(decoded[0], 512), strict_json(decoded[1], 2048)
    except (ValueError, UnicodeError, GateError) as error:
        raise GateError("invalid_token", 401) from error


def validate_claims(claims, delegated=False):
    if type(claims) is not dict or set(claims) != (BASE | BOUND if delegated else BASE):
        raise GateError("invalid_token", 401)
    if (
        not all(
            type(claims[k]) is int and 0 <= claims[k] <= 2**53 - 1 for k in ("iat", "nbf", "exp")
        )
        or not claims["iat"] <= claims["nbf"] < claims["exp"]
        or claims["exp"] - claims["iat"] > (10 if delegated else 60)
        or type(claims["iss"]) is not str
        or type(claims["aud"]) is not str
        or not identifier(claims["sub"])
        or not identifier(claims["tenant"])
        or not correlation(claims["jti"])
        or type(claims["scopes"]) is not list
        or len(claims["scopes"]) > 4
        or any(
            type(s) is not str or not re.fullmatch(r"[a-z]{1,16}:[a-z]{1,16}", s)
            for s in claims["scopes"]
        )
        or len(set(claims["scopes"])) != len(claims["scopes"])
    ):
        raise GateError("invalid_token", 401)
    if delegated and (
        claims["method"] != "GET"
        or not identifier(claims["resource"])
        or type(claims["path"]) is not str
        or len(claims["path"]) > 100
        or not correlation(claims["correlation_id"])
    ):
        raise GateError("invalid_token", 401)


def verify(token, key, *, service=None):
    header, claims = segments(token)
    delegated = service is not None
    kid = "delegation-v1" if delegated else "access-v1"
    if header != {"alg": "EdDSA", "typ": "JWT", "kid": kid}:
        raise GateError("invalid_token", 401)
    validate_claims(claims, delegated)
    try:
        result = jwt.decode(
            token,
            key,
            algorithms=["EdDSA"],
            issuer=DELEGATION_ISSUER if delegated else ISSUER,
            audience=f"project100-{service}" if delegated else AUDIENCE,
            options={"require": sorted(BASE | BOUND if delegated else BASE), "strict_aud": True},
            leeway=0,
        )
        if result != claims:
            raise ValueError("claim ambiguity")
        return result
    except (jwt.PyJWTError, ValueError, TypeError) as error:
        raise GateError("invalid_token", 401) from error


def issue_access(key, subject, tenant, scopes, *, now=None, lifetime=60):
    now = int(time.time()) if now is None else now
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": subject,
        "tenant": tenant,
        "scopes": list(scopes),
        "jti": uuid.uuid4().hex,
        "iat": now,
        "nbf": now,
        "exp": now + lifetime,
    }
    validate_claims(claims)
    return jwt.encode(claims, key, algorithm="EdDSA", headers={"typ": "JWT", "kid": "access-v1"})


def delegate(key, claims, service, resource, correlation_id):
    now = int(time.time())
    payload = {
        "iss": DELEGATION_ISSUER,
        "aud": f"project100-{service}",
        "sub": claims["sub"],
        "tenant": claims["tenant"],
        "scopes": [f"{service}:read"],
        "jti": uuid.uuid4().hex,
        "iat": now,
        "nbf": now,
        "exp": min(now + 10, claims["exp"]),
        "method": "GET",
        "path": route(service, resource),
        "resource": resource,
        "correlation_id": correlation_id,
    }
    validate_claims(payload, True)
    return jwt.encode(
        payload, key, algorithm="EdDSA", headers={"typ": "JWT", "kid": "delegation-v1"}
    )


def verify_binding(claims, service, resource, path, method):
    if (claims["method"], claims["path"], claims["resource"]) != (method, path, resource):
        raise GateError("binding_denied", 403)
    if path != route(service, resource):
        raise GateError("binding_denied", 403)
