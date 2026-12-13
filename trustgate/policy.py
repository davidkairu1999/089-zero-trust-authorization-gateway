"""Fixed policy and per-request binding: changed policy denies before data access."""

from .files import read_private, safe_path
from .models import (
    MEMBERS,
    POLICY,
    RESOURCES,
    SCOPES,
    GateError,
    canonical,
    fingerprint,
    route,
    strict_json,
)


class Policy:
    def __init__(self, workspace):
        self.path = safe_path(workspace, directory=True) / "policy.json"
        self.expected = canonical(POLICY)
        self.sha256 = fingerprint(self.expected)
        self.ensure()

    def ensure(self):
        try:
            raw = read_private(self.path, 4096)
            if strict_json(raw) != POLICY or raw != self.expected:
                raise ValueError("policy binding")
        except (GateError, ValueError, TypeError) as error:
            raise GateError("policy_unavailable", 503) from error

    def authorize(self, claims, service, resource):
        self.ensure()
        route(service, resource)
        record = RESOURCES.get(resource)
        if (
            record is None
            or record["service"] != service
            or MEMBERS.get(claims["sub"]) != claims["tenant"]
            or record["tenant"] != claims["tenant"]
            or f"{service}:read" not in claims["scopes"]
            or any(scope not in SCOPES for scope in claims["scopes"])
        ):
            raise GateError("policy_denied", 403)
        return dict(record)
