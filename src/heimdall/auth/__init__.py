"""Authentication adapters.

IDOR/BOLA detection is meaningless without at least two authenticated
identities, so auth is a first-class concept. An :class:`Identity` carries the
headers Heimdall attaches to a request when acting *as* that principal.

Adapters are described declaratively in a suite YAML (``auth:`` block) and
built by :func:`build_identities`, so no target-specific code lives here.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import Any, Optional

from heimdall.http_client import _SENSITIVE_NAME, HttpClient


@dataclass
class Identity:
    name: str
    headers: dict[str, str] = field(default_factory=dict)
    token: Optional[str] = None

    def apply(self, headers: Optional[dict[str, str]] = None) -> dict[str, str]:
        merged = dict(headers or {})
        merged.update(self.headers)
        return merged


def _register_and_login(
    base_url: str,
    name: str,
    spec: dict[str, Any],
    client: HttpClient,
) -> Identity:
    """Run an optional register step then a login step, extract a token.

    ``spec`` shape (from suite YAML)::

        register: { path: /users/v1/register, json: {...} }   # optional
        login:    { path: /users/v1/login, json: {...},
                    token_field: auth_token, header: Authorization,
                    prefix: "Bearer " }

    Password-like values in the register/login bodies are registered as
    secrets so they are masked wherever they appear in evidence (e.g. a debug
    endpoint that dumps users). Values under 6 chars stay visible (see
    ``_MIN_SECRET_LEN``); a 6+ char password that is also a common word is
    masked everywhere in the report.
    """
    for step in (spec.get("register") or {}, spec["login"]):
        for key, value in (step.get("json") or {}).items():
            if isinstance(value, str) and _SENSITIVE_NAME.search(key):
                client.register_secret(value=value)

    reg = spec.get("register")
    if reg:
        client.request(
            "POST",
            base_url.rstrip("/") + reg["path"],
            json=reg.get("json", {}),
        )

    login = spec["login"]
    resp = client.request(
        "POST",
        base_url.rstrip("/") + login["path"],
        json=login.get("json", {}),
    )
    token_field = login.get("token_field", "auth_token")
    token = None
    try:
        token = _dig(resp.json(), token_field)
    except Exception:
        token = None

    if not token:
        # Not fatal (the identity falls back to anonymous), but a scan that needed it can't test.
        print(
            f"[warn] login for {name} returned no token "
            f"(HTTP {resp.status_code}, token_field={token_field!r})",
            file=sys.stderr,
        )

    header_name = login.get("header", "Authorization")
    prefix = login.get("prefix", "Bearer ")
    headers = {header_name: f"{prefix}{token}"} if token else {}
    return Identity(name=name, headers=headers, token=token)


def _dig(data: Any, dotted: str) -> Any:
    cur = data
    for part in dotted.split("."):
        cur = cur[part]
    return cur


def build_identities(
    base_url: str,
    auth_cfg: dict[str, Any],
    client: HttpClient,
) -> dict[str, Identity]:
    """Build named identities from a suite ``auth:`` block.

    Login and register requests go through ``client``, so they are scope-checked,
    rate-limited, and use the same TLS policy as the rest of the scan.

    Supported per-identity ``type`` values:
      * ``login``  – register (optional) + login, extract bearer token
      * ``bearer`` – a static token supplied in the suite/env
      * ``header`` – static headers (e.g. a raw cookie)
      * ``none``   – the anonymous identity
    """
    identities: dict[str, Identity] = {"anon": Identity(name="anon")}
    if not auth_cfg:
        return identities

    for name, cfg in auth_cfg.items():
        kind = cfg.get("type", "login")
        if kind == "login":
            ident = _register_and_login(base_url, name, cfg, client)
        elif kind == "bearer":
            header = cfg.get("header", "Authorization")
            prefix = cfg.get("prefix", "Bearer ")
            ident = Identity(
                name=name,
                headers={header: f"{prefix}{cfg['token']}"},
                token=cfg["token"],
            )
        elif kind == "header":
            ident = Identity(name=name, headers=dict(cfg.get("headers", {})))
        else:  # none
            ident = Identity(name=name)
        ident.name = name
        # Whatever header an identity uses to carry its credential, the scan's
        # evidence must not keep it -- nor the token, wherever it shows up.
        for header, value in ident.headers.items():
            client.register_secret(header=header, value=value)
        if ident.token:
            client.register_secret(value=str(ident.token))
        identities[name] = ident
    return identities
