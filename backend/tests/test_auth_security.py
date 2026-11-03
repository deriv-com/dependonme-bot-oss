"""Sign-in hardening: signed OAuth state, session-token auth, and generic 500 responses."""

import asyncio
import time
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

import deps
from config import Settings
from services.auth_service import AuthService


def _service(secret: str = "s" * 32) -> AuthService:
    return AuthService(Settings(_env_file=None, secret_key=secret, encryption_key="e" * 32))


def test_github_state_round_trip():
    svc = _service()
    url, state = svc.generate_github_oauth_url()
    assert f"state={state}" in url
    assert svc.verify_state(state, "github")
    # Stateless: a second instance (another replica, or after a restart) accepts it too.
    assert _service().verify_state(state, "github")


@pytest.mark.parametrize("state", ["", "garbage", "a.b", "a.b.c.d", "nonce.notanumber.mac"])
def test_github_state_rejects_malformed(state):
    assert not _service().verify_state(state, "github")


def test_github_state_rejects_tampering_and_other_keys():
    svc = _service()
    _, state = svc.generate_github_oauth_url()
    nonce, issued, mac = state.split(".")
    assert not svc.verify_state(f"{nonce}x.{issued}.{mac}", "github")
    assert not _service(secret="t" * 32).verify_state(state, "github")


def test_github_state_expires(monkeypatch):
    svc = _service()
    _, state = svc.generate_github_oauth_url()
    real_time = time.time
    monkeypatch.setattr(time, "time", lambda: real_time() + AuthService.GITHUB_STATE_MAX_AGE_SEC + 5)
    assert not svc.verify_state(state, "github")


def test_github_callback_requires_state(monkeypatch):
    from models.schemas import OAuthCallbackRequest
    from routers import auth as auth_router

    monkeypatch.setattr(
        "config.get_settings",
        lambda: SimpleNamespace(github_client_id="id", github_client_secret="secret"),
    )
    svc = _service()
    exchanged = []

    async def _exchange(code):
        exchanged.append(code)
        return "token"

    monkeypatch.setattr(svc, "exchange_github_code", _exchange)
    for state in (None, "forged.1.0"):
        with pytest.raises(HTTPException) as err:
            asyncio.run(
                auth_router.github_callback(OAuthCallbackRequest(code="c", state=state), svc)
            )
        assert err.value.status_code == 400
    assert exchanged == []


def test_get_current_user_requires_a_valid_session(monkeypatch):
    svc = _service()
    monkeypatch.setattr(deps, "get_auth_service", lambda: svc)
    monkeypatch.setattr(
        deps.users_store, "get_by_id", lambda uid: {"id": uid, "github_access_token": None}
    )

    with pytest.raises(HTTPException) as err:
        asyncio.run(deps.get_current_user(credentials=None, request=None))
    assert err.value.status_code == 401

    bad = SimpleNamespace(credentials="not-a-jwt")
    with pytest.raises(HTTPException) as err:
        asyncio.run(deps.get_current_user(credentials=bad, request=None))
    assert err.value.status_code == 401

    token, _ = svc.create_session_token("u1", "alice")
    user = asyncio.run(
        deps.get_current_user(credentials=SimpleNamespace(credentials=token), request=None)
    )
    assert user["id"] == "u1" and user["_github_token"] is None


def test_unhandled_errors_do_not_leak_details():
    from fastapi.testclient import TestClient

    import main

    @main.app.get("/__test_boom")
    async def _boom():
        raise RuntimeError("secret bucket name and stack details")

    client = TestClient(main.app, raise_server_exceptions=False)
    resp = client.get("/__test_boom")
    assert resp.status_code == 500
    assert "secret bucket" not in resp.text
    assert "reference" in resp.json()["detail"]
