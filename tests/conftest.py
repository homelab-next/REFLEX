"""Fake credentials and region for every test: nothing may reach a real AWS."""
import os

import pytest


@pytest.fixture(autouse=True)
def _fake_aws(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    # moto only mocks; belt and braces: no config/credential files are read
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", os.devnull)
    monkeypatch.setenv("AWS_CONFIG_FILE", os.devnull)


@pytest.fixture
def env(monkeypatch):
    """moto-backed AWS with the product's objects created. moto has no CheckCapacity, so a
    small hand-written fake stands in (design section 12): 5 units per rule, 4 for the watch rule."""
    from moto import mock_aws

    import awsenv
    from reflex.aws_io import Aws

    def fake_capacity(self, scope, rules):
        return sum(4 if r["Name"] == "reflex-watch-set" else 5 for r in rules)

    monkeypatch.setattr(Aws, "check_capacity", fake_capacity)
    with mock_aws():
        yield awsenv.make_env()
