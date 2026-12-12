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
    hand-written stand-in answers (design section 12, 0.4.0): the estimate of `rulebuilder.estimate_wcu`, written from the capacity table in the docs, NOT from the service,
    so what WAF really charges stays unproven (README, known limits)."""
    from moto import mock_aws

    import awsenv
    from reflex.aws_io import Aws

    def fake_capacity(self, scope, rules):
        from reflex import rulebuilder as rb
        return sum(rb.estimate_wcu(r) for r in rules)

    monkeypatch.setattr(Aws, "check_capacity", fake_capacity)
    # moto treats "no rules" and "no response bodies" in an update as "leave as they are"; the real service
    # replaces both (the kill switch empties the enforce group), so the fake is made to match.
    from moto.wafv2 import models as wafm
    real = wafm.WAFV2Backend.update_rule_group

    def update_rule_group(self, name, scope, id, description, rules, visibility_config, lock_token, custom_response_bodies):
        group = real(self, name, scope, id, description, rules, visibility_config, lock_token, custom_response_bodies)
        group.rules = [wafm.FakeRule(**{wafm.camelcase_to_underscores(k): v for k, v in r.items()}) for r in (rules or [])]
        group.custom_response_bodies = custom_response_bodies or {}
        return group
    monkeypatch.setattr(wafm.WAFV2Backend, "update_rule_group", update_rule_group)
    with mock_aws():
        yield awsenv.make_env()
