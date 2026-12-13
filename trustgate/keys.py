"""Independent Ed25519 issuers and role-specific key loading."""

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .files import read_private, safe_path, write_private
from .models import POLICY, GateError, canonical, fingerprint


def public_bytes(key):
    return key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def load_public(workspace, issuer):
    if issuer not in ("access", "delegation"):
        raise GateError("invalid_issuer", 422)
    try:
        key = serialization.load_pem_public_key(
            read_private(workspace / f"{issuer}-public.pem", 1024)
        )
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("wrong key type")
        return key
    except (ValueError, TypeError) as error:
        raise GateError("key_unavailable", 503) from error


def load_private(workspace, issuer):
    if issuer not in ("access", "delegation"):
        raise GateError("invalid_issuer", 422)
    try:
        key = serialization.load_pem_private_key(
            read_private(workspace / f"{issuer}-private.pem", 1024), password=None
        )
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("wrong key type")
        expected = load_public(workspace, issuer)
        if public_bytes(key.public_key()) != public_bytes(expected):
            raise ValueError("key pair mismatch")
        return key
    except (ValueError, TypeError) as error:
        raise GateError("key_unavailable", 503) from error


class Keys:
    def __init__(self, workspace, role):
        self.workspace = safe_path(workspace, directory=True)
        self.role = role
        self.access_public = None
        self.delegation_private = None
        if role == "gateway":
            self.access_public = load_public(self.workspace, "access")
            self.delegation_private = load_private(self.workspace, "delegation")
            self.delegation_public = self.delegation_private.public_key()
        elif role in ("documents", "metrics"):
            self.delegation_public = load_public(self.workspace, "delegation")
        else:
            raise GateError("invalid_role", 422)

    def fingerprints(self):
        value = {"delegation_public_sha256": fingerprint(public_bytes(self.delegation_public))}
        if self.access_public is not None:
            value["access_public_sha256"] = fingerprint(public_bytes(self.access_public))
        return value


def initialize(workspace):
    path = safe_path(workspace, directory=True, exists=False)
    if path.exists():
        raise GateError("workspace_exists", 409)
    path.mkdir(mode=0o700)
    fingerprints = {}
    for issuer in ("access", "delegation"):
        key = Ed25519PrivateKey.generate()
        write_private(
            path / f"{issuer}-private.pem",
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
        public = public_bytes(key.public_key())
        write_private(path / f"{issuer}-public.pem", public)
        fingerprints[f"{issuer}_public_sha256"] = fingerprint(public)
    write_private(path / "policy.json", canonical(POLICY))
    return {"status": "initialized", "key_fingerprints": fingerprints}
