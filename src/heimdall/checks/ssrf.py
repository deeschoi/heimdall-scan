"""Server-Side Request Forgery.

Oracle: point a URL-valued parameter at an internal canary and confirm the
server actually fetched it — either by a reflected marker in the response or by
metadata-service fingerprints. No blind timing guesses, so no false positives
on apps without a fetch sink (it simply reports nothing).

Payload vectors are derived from PayloadsAllTheThings/HackTricks (redirect,
decimal IP, IPv6, link-local metadata) and live in ``payloads/ssrf.txt``.

Configured via ``hints.ssrf``::

    ssrf:
      - path: /workshop/api/merchant/contact_mechanic
        method: POST
        param: mechanic_api
        location: body            # body | query
        canary: "http://169.254.169.254/latest/meta-data/"
        match: "ami-id"           # substring proving the fetch happened
"""

from __future__ import annotations

import re

import httpx

from heimdall.checks import Check, ScanContext, register, replay_request_headers
from heimdall.models import Finding, Severity

# Response fingerprints of common internal/metadata endpoints.
_METADATA_SIGNS = [
    r"ami-id",
    r"instance-id",
    r"iam/security-credentials",
    r"computeMetadata",
    r"\"AccessKeyId\"",
]
_META_RE = re.compile("|".join(_METADATA_SIGNS), re.IGNORECASE)


@register
class SsrfCheck(Check):
    id = "ssrf"
    title = "Server-side request forgery"
    cwe = "CWE-918"
    owasp_api = "API7:2023"
    wstg = "WSTG-INPV-19"
    asvs = "12.6.1"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N"
    hint_key = "ssrf"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for spec in ctx.extras.get("ssrf") or []:
            f = self._probe_hint(ctx, spec)
            if f:
                findings.append(f)
        return findings

    def _probe_hint(self, ctx: ScanContext, spec: dict):
        canary = spec["canary"]
        match = spec.get("match")
        param = spec["param"]
        location = spec.get("location", "body")
        method = spec.get("method", "POST")
        url = ctx.url(spec["path"])
        ctx.trace("step", f"{method} {spec['path']} parameter `{param}` set to {canary}.")
        identity = ctx.identities.get(spec.get("as", "anon"))
        headers = identity.apply() if identity else None
        kwargs: dict = {"headers": headers}
        if location == "query":
            kwargs["params"] = {param: canary}
        else:
            kwargs["json"] = {param: canary}
        try:
            resp = ctx.client.request(method, url, **kwargs)
        except httpx.HTTPError:
            ctx.trace("miss", "request failed.")
            return None
        hit = self._fired(resp.text or "", match)
        if not hit:
            ctx.trace("miss", "server did not fetch the canary.")
            return None
        fired, detail = hit
        ev = ctx.client.evidence_from(
            resp, matcher=fired, note=f"match={match}" if match else ""
        )
        finding = Finding(
            check_id=self.id,
            title=self.title,
            severity=Severity.HIGH,
            cwe=self.cwe,
            owasp_api=self.owasp_api,
            wstg=self.wstg,
            cvss_vector=self.cvss_vector,
            asvs=self.asvs,
            method=method,
            path_template=spec["path"],
            url=url,
            description="A URL parameter caused the server to fetch an attacker-controlled internal resource.",
            remediation="Validate against an egress allowlist; block link-local/RFC1918; disable redirects.",
            evidence=[ev],
        )
        ctx.trace("hit", detail, finding=finding)
        return finding

    def replay(self, finding: Finding, ctx: ScanContext) -> bool:
        """Re-send the canary request and judge it by the same rule as the scan."""
        if not finding.evidence:
            return False
        ev = finding.evidence[0]
        # Reports from before the note was recorded fall back to metadata-only.
        match = ev.note.split("match=", 1)[1] if ev.note.startswith("match=") else None
        resp = ctx.client.request(
            ev.request_method,
            ev.request_url,
            headers=replay_request_headers(ev, ctx),
            content=ev.request_body,
        )
        return self._fired(resp.text or "", match) is not None

    @staticmethod
    def _fired(body: str, match):
        """(matcher, trace detail) when the body proves the fetch, else None."""
        if match and match in body:
            return (
                f"Injected canary reflected in response: {match!r}",
                f"match {match!r} came back in the response.",
            )
        if meta := _META_RE.search(body):
            return (
                f"Metadata fingerprint in response: {meta.group(0)!r}",
                f"metadata fingerprint {meta.group(0)!r} in the response.",
            )
        return None
