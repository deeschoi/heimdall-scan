"""Auth adapters: login/register credentials must not leak into evidence."""

import httpx
import respx

from heimdall.auth import build_identities
from heimdall.http_client import HttpClient
from heimdall.scope import Scope

BASE = "http://127.0.0.1:8000"


def _evidence_for(username: str, body: str):
    respx.post(f"{BASE}/login").mock(
        return_value=httpx.Response(200, json={"auth_token": "T0KEN123"})
    )
    respx.get(f"{BASE}/x").mock(return_value=httpx.Response(200, text=body))
    client = HttpClient(Scope.from_targets([BASE]), rate_limit_per_sec=0)
    try:
        build_identities(
            BASE,
            {"user_a": {"type": "login", "login": {
                "path": "/login",
                "json": {"username": username, "password": "hunter2-long"},
            }}},
            client,
        )
        return client.evidence_from(client.request("GET", f"{BASE}/x"))
    finally:
        client.close()


@respx.mock
def test_login_password_is_masked_in_evidence():
    ev = _evidence_for("u", '{"username":"u","password":"hunter2-long"}')
    assert "hunter2-long" not in ev.response_body_excerpt
    assert "[REDACTED]" in ev.response_body_excerpt


@respx.mock
def test_username_is_not_masked():
    ev = _evidence_for("alice_long", '{"users":["u","alice_long"],"pw":"hunter2-long"}')
    assert '"u"' in ev.response_body_excerpt
    assert "alice_long" in ev.response_body_excerpt
    assert "hunter2-long" not in ev.response_body_excerpt


@respx.mock
def test_login_without_token_warns(capsys):
    respx.post(f"{BASE}/login").mock(return_value=httpx.Response(200, json={}))
    client = HttpClient(Scope.from_targets([BASE]), rate_limit_per_sec=0)
    try:
        ids = build_identities(
            BASE, {"user_a": {"type": "login", "login": {"path": "/login", "json": {}}}}, client
        )
    finally:
        client.close()
    assert ids["user_a"].headers == {}
    assert "login for user_a returned no token (HTTP 200, token_field='auth_token')" in capsys.readouterr().err
