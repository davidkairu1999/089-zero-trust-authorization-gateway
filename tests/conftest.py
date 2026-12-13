"""Disposable synthetic keys; never serialized to test reports."""

import pytest

from trustgate.keys import initialize, load_private


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "keys"
    initialize(path)
    return path


@pytest.fixture
def access_key(workspace):
    return load_private(workspace, "access")


@pytest.fixture
def delegation_key(workspace):
    return load_private(workspace, "delegation")
