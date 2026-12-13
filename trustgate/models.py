"""Bounded strict data and fixed fictional routing contracts."""

import hashlib
import json
import math
import re
from dataclasses import dataclass

MAX_TOKEN = 4096
MAX_BODY = 8192
ISSUER = "project100-access-issuer"
DELEGATION_ISSUER = "project100-gateway-issuer"
AUDIENCE = "project100-gateway"
BACKENDS = ("documents", "metrics")
SCOPES = ("documents:read", "metrics:read")
MEMBERS = {"alice": "harbor", "bob": "meadow"}
RESOURCES = {
    "doc-harbor": {"service": "documents", "tenant": "harbor", "text": "Fictional Harbor guide"},
    "doc-meadow": {"service": "documents", "tenant": "meadow", "text": "Fictional Meadow guide"},
    "metric-harbor": {
        "service": "metrics",
        "tenant": "harbor",
        "text": "Fictional Harbor count: 7",
    },
    "metric-meadow": {
        "service": "metrics",
        "tenant": "meadow",
        "text": "Fictional Meadow count: 11",
    },
}
POLICY = {
    "schema_version": 1,
    "members": MEMBERS,
    "resources": {
        key: {"service": v["service"], "tenant": v["tenant"]} for key, v in RESOURCES.items()
    },
    "scopes": list(SCOPES),
}


class GateError(ValueError):
    def __init__(self, code, status=403):
        self.code = code
        self.status = status
        super().__init__(code)


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode()


def fingerprint(value):
    return hashlib.sha256(value).hexdigest()


def strict_json(raw, limit=MAX_BODY):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    def number(value):
        result = float(value)
        if not math.isfinite(result):
            raise ValueError("nonfinite value")
        return result

    def reject(_):
        raise ValueError("nonfinite value")

    def inspect(value, depth=0):
        if depth > 8:
            raise ValueError("nesting")
        if isinstance(value, str):
            value.encode("utf-8")
        elif isinstance(value, dict):
            for key, item in value.items():
                inspect(key, depth + 1)
                inspect(item, depth + 1)
        elif isinstance(value, list):
            for item in value:
                inspect(item, depth + 1)

    if type(raw) is not bytes or len(raw) > limit:
        raise GateError("invalid_data", 400)
    try:
        value = json.loads(raw, object_pairs_hook=pairs, parse_float=number, parse_constant=reject)
        if type(value) is not dict:
            raise ValueError("object required")
        inspect(value)
        return value
    except (ValueError, UnicodeError, RecursionError) as error:
        raise GateError("invalid_data", 400) from error


def identifier(value):
    return type(value) is str and re.fullmatch(r"[a-z][a-z0-9-]{0,39}", value) is not None


def correlation(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{32}", value) is not None


def route(service, resource):
    if service not in BACKENDS or not identifier(resource):
        raise GateError("resource_denied")
    return f"/v1/{service}/{resource}"


@dataclass(frozen=True)
class Configuration:
    gateway_port: int
    documents_port: int
    metrics_port: int

    def __post_init__(self):
        ports = (self.gateway_port, self.documents_port, self.metrics_port)
        if any(type(p) is not int or not 1 <= p <= 65535 for p in ports) or len(set(ports)) != 3:
            raise GateError("invalid_ports", 422)

    def url(self, role):
        if role not in ("gateway", *BACKENDS):
            raise GateError("invalid_role", 422)
        return f"http://127.0.0.1:{getattr(self, role + '_port')}"
