"""Fixed membership and private-file boundaries; no network services."""

import os

import pytest

from trustgate.files import read_private, write_private
from trustgate.keys import Keys, initialize, load_private
from trustgate.models import GateError
from trustgate.policy import Policy
from trustgate.tokens import issue_access, segments


def test_policy_membership_scope_and_resource(workspace, access_key):
    policy = Policy(workspace)
    good = segments(issue_access(access_key, "alice", "harbor", ["documents:read"]))[1]
    assert policy.authorize(good, "documents", "doc-harbor")["tenant"] == "harbor"
    for changes, service, resource in [
        ({"sub": "mallory"}, "documents", "doc-harbor"),
        ({"tenant": "meadow"}, "documents", "doc-meadow"),
        ({}, "documents", "doc-meadow"),
        ({"scopes": []}, "documents", "doc-harbor"),
        ({"scopes": ["documents:read", "admin:all"]}, "documents", "doc-harbor"),
        ({}, "metrics", "doc-harbor"),
        ({}, "documents", "unknown"),
    ]:
        with pytest.raises(GateError):
            policy.authorize({**good, **changes}, service, resource)


def test_policy_change_and_exact_restoration(workspace):
    policy = Policy(workspace)
    path = workspace / "policy.json"
    original = path.read_bytes()
    path.write_bytes(original + b" ")
    with pytest.raises(GateError, match="policy_unavailable"):
        policy.ensure()
    with pytest.raises(GateError, match="policy_unavailable"):
        Policy(workspace)
    path.write_bytes(original)
    policy.ensure()
    path.unlink()
    with pytest.raises(GateError, match="policy_unavailable"):
        policy.ensure()


def test_backends_do_not_load_private_or_access_keys(workspace):
    for name in ("access-private.pem", "access-public.pem", "delegation-private.pem"):
        (workspace / name).unlink()
    for role in ("documents", "metrics"):
        keys = Keys(workspace, role)
        assert keys.access_public is None and keys.delegation_private is None
    with pytest.raises(GateError):
        Keys(workspace, "gateway")


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo", "permissions", "oversized"])
def test_guarded_private_files(workspace, kind):
    source = workspace / "test-private"
    target = workspace / "target"
    target.write_bytes(b"synthetic")
    if kind == "symlink":
        source.symlink_to(target)
    elif kind == "hardlink":
        os.link(target, source)
    elif kind == "fifo":
        os.mkfifo(source)
    elif kind == "permissions":
        source.write_bytes(b"synthetic")
        source.chmod(0o644)
    else:
        source.write_bytes(b"x" * 8193)
        source.chmod(0o600)
    with pytest.raises(GateError):
        read_private(source)
    assert target.read_bytes() == b"synthetic"


def test_initialization_and_issue_output_never_overwrite(workspace):
    original = (workspace / "access-private.pem").read_bytes()
    with pytest.raises(GateError, match="workspace_exists"):
        initialize(workspace)
    assert (workspace / "access-private.pem").read_bytes() == original
    output = workspace / "token"
    receipt = write_private(output, b"synthetic-test-not-a-credential")
    assert receipt["bytes"] == 31 and output.stat().st_mode & 0o777 == 0o600
    with pytest.raises(GateError):
        write_private(output, b"overwrite")


def test_wrong_key_pair_fails_startup(workspace):
    (workspace / "delegation-public.pem").write_bytes(
        (workspace / "access-public.pem").read_bytes()
    )
    with pytest.raises(GateError, match="key_unavailable"):
        Keys(workspace, "gateway")
    with pytest.raises(GateError, match="invalid_issuer"):
        load_private(workspace, "unknown")
