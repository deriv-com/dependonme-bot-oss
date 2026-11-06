"""ENABLE_REMOTE_SOCKETS keeps local backends from racing production Slack/GitHub workers."""

import os
from contextlib import contextmanager
from unittest.mock import patch

import pytest

from config import Settings


REQUIRED = {
    "secret_key": "test-secret-key-for-unit-tests-only-0000",
    "encryption_key": "test-encryption-key-for-unit-tests-0000",
}


@contextmanager
def _without_enable_remote_sockets_env():
    """Ignore developer shell/env so defaults are what Settings would compute alone."""
    with patch.dict(os.environ, {}, clear=False):
        previous = os.environ.pop("ENABLE_REMOTE_SOCKETS", None)
        try:
            yield
        finally:
            if previous is not None:
                os.environ["ENABLE_REMOTE_SOCKETS"] = previous


def test_explicit_false_disables_even_on_production_urls():
    s = Settings(
        **REQUIRED,
        frontend_url="https://dependonme.example.com",
        backend_url="https://dependonme.example.com",
        debug=False,
        enable_remote_sockets=False,
        _env_file=None,
    )
    assert s.enable_remote_sockets is False


def test_explicit_true_allows_local_dev():
    s = Settings(
        **REQUIRED,
        frontend_url="http://localhost:4321",
        backend_url="http://localhost:8000",
        debug=True,
        enable_remote_sockets=True,
        _env_file=None,
    )
    assert s.enable_remote_sockets is True


def test_localhost_urls_auto_disable_when_unset():
    with _without_enable_remote_sockets_env():
        s = Settings(
            **REQUIRED,
            frontend_url="http://localhost:4321",
            backend_url="http://127.0.0.1:8000",
            debug=False,
            _env_file=None,
        )
    assert s.enable_remote_sockets is False


def test_debug_auto_disables_when_unset():
    with _without_enable_remote_sockets_env():
        s = Settings(
            **REQUIRED,
            frontend_url="https://dependonme.example.com",
            backend_url="https://dependonme.example.com",
            debug=True,
            _env_file=None,
        )
    assert s.enable_remote_sockets is False


def test_production_urls_keep_sockets_enabled_by_default():
    with _without_enable_remote_sockets_env():
        s = Settings(
            **REQUIRED,
            frontend_url="https://dependonme.example.com",
            backend_url="https://dependonme.example.com",
            debug=False,
            _env_file=None,
        )
    assert s.enable_remote_sockets is True


@pytest.mark.parametrize("value,expected", [("false", False), ("true", True), ("0", False)])
def test_env_var_is_honored(value, expected):
    env = {
        "SECRET_KEY": REQUIRED["secret_key"],
        "ENCRYPTION_KEY": REQUIRED["encryption_key"],
        "FRONTEND_URL": "http://localhost:4321",
        "BACKEND_URL": "http://localhost:8000",
        "DEBUG": "true",
        "ENABLE_REMOTE_SOCKETS": value,
    }
    with patch.dict(os.environ, env, clear=False):
        # Avoid picking up the developer's real .env for this assertion.
        s = Settings(_env_file=None)
    assert s.enable_remote_sockets is expected


def test_neutral_defaults_without_env():
    """A fresh install has every optional integration off and no organisation baked in."""
    env = {
        "SECRET_KEY": REQUIRED["secret_key"],
        "ENCRYPTION_KEY": REQUIRED["encryption_key"],
    }
    with patch.dict(os.environ, env, clear=True):
        s = Settings(_env_file=None)
    assert s.org_scan_github_orgs == []
    assert s.ADMIN_USERS == []
    assert s.super_admin_github_logins == []
    assert s.org_scan_auto_critical_fix is False
    assert s.ai_configured is False
    assert s.lockfile_workflows_enabled is False
    assert s.schedule_timezone == "UTC"
    assert s.bot_name == "DependOnMe"
    # Default URLs are localhost, so sockets and background workers stay off.
    assert s.enable_remote_sockets is False
