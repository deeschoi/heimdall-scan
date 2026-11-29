"""Suite loading and the scan engine that wires crawler + auth + checks."""

from __future__ import annotations

import sys
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Optional

import yaml

from heimdall.auth import build_identities
from heimdall.checks import Check, ScanContext, TraceEvent, get_check, load_builtin_checks
from heimdall.crawler import load_spec, parse_endpoints
from heimdall.http_client import HttpClient
from heimdall.models import Finding
from heimdall.scope import Scope, ScopeError


class ScanError(Exception):
    """Raised when a scan cannot proceed."""


@dataclass
class Suite:
    name: str
    target: str
    checks: list[str]
    openapi: Optional[str] = None
    safe_target: Optional[str] = None
    auth: dict[str, Any] = field(default_factory=dict)
    hints: dict[str, Any] = field(default_factory=dict)
    expected: Optional[str] = None
    payloads_dir: Optional[str] = None
    exclude: list[str] = field(default_factory=list)
    safe_checks: Optional[list[str]] = None
    _base_dir: Optional[Path] = None

    @classmethod
    def load(cls, path: str) -> "Suite":
        p = Path(path)
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
        return cls(
            name=data.get("name", p.stem),
            target=data["target"],
            checks=data.get("checks", []),
            openapi=data.get("openapi"),
            safe_target=data.get("safe_target"),
            auth=data.get("auth", {}),
            hints=data.get("hints", {}),
            expected=data.get("expected"),
            payloads_dir=data.get("payloads_dir"),
            exclude=data.get("exclude", []),
            safe_checks=data.get("safe_checks"),
            _base_dir=p.parent,
        )

    def retarget(self, target: str) -> "Suite":
        """This suite aimed at another host; a spec URL on the old host moves with it."""
        openapi = self.openapi
        if openapi and openapi.startswith(("http://", "https://")):
            openapi = openapi.replace(self.target, target)
        return replace(self, target=target, openapi=openapi)

    def resolve(self, rel: Optional[str]) -> Optional[Path]:
        if not rel:
            return None
        p = Path(rel)
        if not p.is_absolute() and self._base_dir:
            p = (self._base_dir / p).resolve()
        return p


def _load_endpoints(
    openapi: Optional[str], checks: list[Check], client: HttpClient
) -> list:
    """Load the OpenAPI document, or fail when a spec-driven check needs it.

    A spec URL is fetched through the scan's ``client``: scope-checked,
    rate-limited, and TLS-verified unless ``--insecure``.
    """
    needs_spec = any(c.spec_driven for c in checks)
    if not openapi:
        if needs_spec:
            raise ScanError("could not load OpenAPI spec: not provided")
        return []
    try:
        return parse_endpoints(load_spec(openapi, client))
    except ScopeError:
        raise
    except Exception as exc:
        if needs_spec:
            raise ScanError(
                f"could not load OpenAPI spec from {openapi}: {exc}"
            ) from exc
        print(
            f"[warn] could not load OpenAPI spec from {openapi}: {exc}",
            file=sys.stderr,
        )
        return []


def scan(
    target: str,
    check_ids: list[str],
    *,
    openapi: Optional[str] = None,
    auth: Optional[dict] = None,
    hints: Optional[dict] = None,
    payloads_dir: Optional[Path] = None,
    scope_hosts: Optional[list[str]] = None,
    allow_public: bool = False,
    unsafe: bool = False,
    rate_limit: float = 20.0,
    verify_tls: bool = True,
    exclude: Optional[list[str]] = None,
    on_trace: Optional[Callable[[TraceEvent], None]] = None,
    errors: Optional[list[str]] = None,
) -> list[Finding]:
    """Run the given checks against ``target`` and return findings.

    If ``errors`` is given, the id of every check that was blocked or raised is
    appended to it, so callers can tell "no findings" from "could not test".
    """
    load_builtin_checks()
    is_spec_url = bool(openapi) and str(openapi).startswith(("http://", "https://"))
    # The spec URL is operator-named (flag or suite), so its host:port is in scope.
    named = [target] + (scope_hosts or []) + ([openapi] if is_spec_url else [])
    scope = Scope.from_targets(named, allow_public=allow_public)
    scope.validate()
    checks = [get_check(cid) for cid in check_ids]

    findings: list[Finding] = []
    hint_map = hints or {}
    with HttpClient(
        scope, rate_limit_per_sec=rate_limit, unsafe=unsafe, verify_tls=verify_tls
    ) as client:
        # user:pass@ in a URL becomes Basic auth for that host only, and never
        # reaches a finding's url, evidence, or the report.
        target = client.adopt_userinfo(target)
        if is_spec_url:
            openapi = client.adopt_userinfo(openapi)
        endpoints = _load_endpoints(openapi, checks, client)

        # Drop side-effecting / utility endpoints (e.g. /createdb) from the crawl so
        # crawl-based checks don't mutate the target and invalidate other checks.
        exclude = exclude or []
        if exclude:
            endpoints = [e for e in endpoints if e.path_template not in exclude]

        identities = build_identities(target, auth or {}, client)
        ctx = ScanContext(
            base_url=target,
            client=client,
            endpoints=endpoints,
            identities=identities,
            payloads_dir=payloads_dir,
            extras=hint_map,
            on_trace=on_trace,
        )
        for cid, check in zip(check_ids, checks):
            if check.hint_key and not hint_map.get(check.hint_key):
                print(
                    f"[info] check {cid} skipped: no hints.{check.hint_key} in suite",
                    file=sys.stderr,
                )
                continue
            ctx.check_id = cid
            if on_trace is not None:
                on_trace(TraceEvent(check_id=cid, kind="check", text=cid))
            try:
                findings.extend(check.run(ctx))
            except ScopeError:
                raise
            except PermissionError as exc:
                print(f"[warn] check {cid} blocked: {exc}", file=sys.stderr)
                if errors is not None:
                    errors.append(cid)
            except Exception as exc:  # a broken check must not abort the scan
                print(f"[warn] check {cid} errored: {exc}", file=sys.stderr)
                if errors is not None:
                    errors.append(cid)

    # De-duplicate on fingerprint.
    unique: dict[str, Finding] = {}
    for f in findings:
        unique.setdefault(f.fingerprint, f)
    return list(unique.values())


def scan_suite(suite: Suite, **overrides) -> list[Finding]:
    payloads = suite.resolve(suite.payloads_dir)
    openapi = suite.openapi
    # File paths are suite-relative (same convention as expected/payloads_dir).
    # URLs are left untouched so VAmPI/vulnapp keep fetching live specs.
    if openapi and not str(openapi).startswith(("http://", "https://")):
        resolved = suite.resolve(openapi)
        openapi = str(resolved) if resolved else openapi
    return scan(
        suite.target,
        suite.checks,
        openapi=openapi,
        auth=suite.auth,
        hints=suite.hints,
        payloads_dir=payloads,
        exclude=suite.exclude,
        **overrides,
    )
