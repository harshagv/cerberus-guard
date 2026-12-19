"""Tools the teams use to touch a target. Every call goes through the control plane, so
the scope guard, audit log, approvals, and rate limits apply uniformly — a team can never
reach a target except through this seam.
"""

from __future__ import annotations

import json
import socket
import urllib.request
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

from ..governance import Action, ControlPlane, Impact
from ..governance.untrusted import Untrusted


@dataclass(frozen=True)
class Response:
    status: int
    body: str
    headers: dict[str, str]
    url: str

    def json(self) -> Any:
        try:
            return json.loads(self.body)
        except json.JSONDecodeError:
            return None

    def untrusted(self) -> str:
        """Render as untrusted data for a model prompt (redacted + injection-fenced)."""
        return Untrusted(source=f"http response from {self.url}", content=self.body).render()


class _PinnedHTTPConnection:
    """Connect to a specific IP while preserving the Host header — the DNS-rebinding defense
    from SECURITY.md: the tool connects to the address the guard already resolved and checked,
    not one re-resolved at request time."""

    def __init__(self, resolved_ip: str | None):
        self.resolved_ip = resolved_ip


class HttpTool:
    def __init__(self, control_plane: ControlPlane, base_url: str, team: str, *, timeout: float = 15.0):
        self.cp = control_plane
        self.base_url = base_url
        self.team = team
        self.timeout = timeout

    def request(self, method: str, path: str, *, technique: str, impact: Impact,
                headers: dict[str, str] | None = None, body: Any = None, description: str = "") -> Response:
        # Encode unsafe characters (spaces, quotes, angle brackets) while preserving URL
        # structure, so a probe can pass a human-readable path with a raw payload.
        url = urljoin(self.base_url, quote(path, safe="/?=&%:+@"))
        action = Action(tool="http.request", target=url, technique=technique, impact=impact,
                        team=self.team, description=description,
                        params={"method": method, "path": path, "body": body, "headers": headers or {}})

        def run(decision) -> Response:
            return self._send(method, url, decision.resolved_ips, headers, body)

        return self.cp.execute(action, run)

    def get(self, path: str, *, technique: str, impact: Impact = Impact.ACTIVE_SAFE,
            headers: dict[str, str] | None = None, description: str = "") -> Response:
        return self.request("GET", path, technique=technique, impact=impact, headers=headers, description=description)

    def post(self, path: str, *, technique: str, impact: Impact = Impact.ACTIVE_SAFE,
             json_body: Any = None, headers: dict[str, str] | None = None, description: str = "") -> Response:
        return self.request("POST", path, technique=technique, impact=impact, headers=headers,
                            body=json_body, description=description)

    def _send(self, method: str, url: str, resolved_ips, headers, body) -> Response:
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        # Pin to the guard-resolved IP for non-loopback hosts (preserve Host header).
        target_url = url
        host = urlsplit(url).hostname or ""
        if resolved_ips and host and not _is_ip(host):
            hdrs.setdefault("Host", host)
            target_url = url.replace(host, resolved_ips[0], 1)
        req = urllib.request.Request(target_url, method=method, data=data, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 (scope-checked target)
                return Response(r.status, r.read().decode("utf-8", "replace"), dict(r.headers), url)
        except urllib.error.HTTPError as e:
            return Response(e.code, e.read().decode("utf-8", "replace"), dict(e.headers or {}), url)


def _is_ip(host: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET, host)
        return True
    except OSError:
        try:
            socket.inet_pton(socket.AF_INET6, host)
            return True
        except OSError:
            return False
