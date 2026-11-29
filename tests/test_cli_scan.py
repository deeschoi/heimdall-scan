"""`heimdall scan --suite` honours --check / --target / --openapi overrides."""

import json

import httpx
import pytest
import respx
from click.testing import CliRunner

from heimdall.checks import Check
from heimdall.cli import main

BASE = "http://127.0.0.1:8000"
OTHER = "http://127.0.0.1:9001"
SQL_ERROR = "sqlite3.OperationalError: unrecognized token"

SPEC = {
    "openapi": "3.0.0",
    "paths": {
        "/search": {
            "get": {"parameters": [{"name": "q", "in": "query", "schema": {"type": "string"}}]}
        },
    },
}

SUITE = f"""
name: clitest
target: {BASE}
openapi: {BASE}/openapi.json
checks: [sqli, mass_assignment]
hints:
  mass_assignment:
    - create:  {{ path: /api/register, method: POST,
                 base: {{ username: "__RAND__", password: "pw123" }},
                 escalate: {{ admin: true }} }}
      confirm: {{ path: /api/debug/users, method: GET,
                 match_field: username, privileged_field: admin, privileged_value: true }}
"""


@pytest.fixture
def suite_file(tmp_path):
    p = tmp_path / "suite.yaml"
    p.write_text(SUITE, encoding="utf-8")
    return str(p)


def _mock(base: str) -> dict:
    return {
        "spec": respx.get(f"{base}/openapi.json").mock(return_value=httpx.Response(200, json=SPEC)),
        "sqli": respx.get(url__startswith=f"{base}/search").mock(
            return_value=httpx.Response(500, text=SQL_ERROR)
        ),
        "register": respx.post(f"{base}/api/register").mock(return_value=httpx.Response(201, json={})),
        "debug": respx.get(f"{base}/api/debug/users").mock(return_value=httpx.Response(200, json=[])),
    }


def _scan(*args):
    return CliRunner().invoke(main, ["scan", *args, "--format", "json", "--rate-limit", "0", "--quiet"])


@respx.mock
def test_suite_check_flag_limits_checks(suite_file):
    routes = _mock(BASE)
    result = _scan("--suite", suite_file, "--check", "sqli")
    assert result.exit_code == 0, result.output
    assert routes["register"].call_count == 0
    assert routes["sqli"].call_count >= 1


@respx.mock
def test_suite_target_flag_moves_scan_and_spec(suite_file):
    old = _mock(BASE)
    new = _mock(OTHER)
    result = _scan("--suite", suite_file, "--target", OTHER)
    assert result.exit_code == 0, result.output
    assert new["spec"].call_count == 1
    assert new["sqli"].call_count >= 1
    assert sum(r.call_count for r in old.values()) == 0
    assert json.loads(result.stdout)["target"] == OTHER


@respx.mock
def test_suite_openapi_file_is_cwd_relative(suite_file, tmp_path, monkeypatch):
    routes = _mock(BASE)
    sub = tmp_path / "elsewhere"
    sub.mkdir()
    (sub / "spec.json").write_text(json.dumps(SPEC), encoding="utf-8")
    monkeypatch.chdir(sub)  # suite.yaml lives in tmp_path, so a suite-relative lookup would miss
    result = _scan("--suite", suite_file, "--openapi", "spec.json", "--check", "sqli")
    assert result.exit_code == 0, result.output
    assert routes["spec"].call_count == 0
    assert routes["sqli"].call_count >= 1


@respx.mock
def test_suite_without_flags_unchanged(suite_file):
    routes = _mock(BASE)
    result = _scan("--suite", suite_file)
    assert result.exit_code == 0, result.output
    counts = {k: r.call_count for k, r in routes.items()}
    assert counts == {"spec": 1, "sqli": 1, "register": 1, "debug": 1}
    assert json.loads(result.stdout)["target"] == BASE



class _Boom(Check):
    id = "boom"

    def run(self, ctx):
        raise RuntimeError("check exploded")


@pytest.fixture
def boom(monkeypatch):
    from heimdall import engine
    real = engine.get_check
    monkeypatch.setattr(engine, "get_check", lambda cid: _Boom() if cid == "boom" else real(cid))


@respx.mock
def test_fail_on_exits_3_when_a_check_errors(boom):
    _mock(BASE)
    result = _scan("--target", BASE, "--check", "boom", "--fail-on", "high")
    assert result.exit_code == 3, result.output


@respx.mock
def test_no_fail_on_keeps_exit_0_when_a_check_errors(boom):
    _mock(BASE)
    result = _scan("--target", BASE, "--check", "boom")
    assert result.exit_code == 0, result.output
    assert "1 check(s) did not run to completion: boom" in result.stderr
