"""The scope guard: a pure, deterministic policy check run before every tool call.

`ScopeGuard.evaluate(action)` returns a Decision; it never performs the action.
Anything it cannot positively prove in scope is denied.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import posixpath
import socket
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from fnmatch import fnmatchcase
from typing import Any
from urllib.parse import unquote, urlsplit

from . import netutil
from .netutil import IPAddress
from .scope import Asset, AssetType, Environment, Exclusion, ScopeManifest

# Prohibited by code. No manifest can allow these.
ALWAYS_DENIED_TECHNIQUES = ("dos", "dos.*", "persistence", "persistence.*", "exfiltration", "exfiltration.*")

Resolver = Callable[[str], list[str]]


def system_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0].split("%")[0] for info in infos})


class Impact(str, Enum):
    PASSIVE = "passive"
    ACTIVE_SAFE = "active-safe"
    ACTIVE_DESTRUCTIVE = "active-destructive"
    UNKNOWN = "unknown"  # uncertain blast radius: treated as destructive AND needs approval

    @property
    def rank(self) -> int:
        return {"passive": 0, "active-safe": 1, "active-destructive": 2, "unknown": 2}[self.value]


class Approval(str, Enum):
    LIVE_PROMOTION = "live-promotion"
    DESTRUCTIVE = "destructive"
    UNCERTAIN_BLAST_RADIUS = "uncertain-blast-radius"


@dataclass(frozen=True)
class Action:
    """A single proposed tool call, described for the control plane."""

    tool: str  # e.g. "http.request", "nuclei.scan"
    target: str  # URL, host, IP, or "asset:<id>" for non-network assets
    technique: str  # dotted id, e.g. "web.sqli.error-based"
    impact: Impact
    team: str  # "suite" | "finder" | "fixer" | "research"
    description: str = ""
    params: Mapping[str, Any] = field(default_factory=dict)

    def summary(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "target": self.target,
            "technique": self.technique,
            "impact": self.impact.value,
            "team": self.team,
            "description": self.description,
            "params": dict(self.params),
        }


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    asset: Asset | None = None
    resolved_ips: tuple[str, ...] = ()
    approvals: tuple[Approval, ...] = ()

    def summary(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "asset": self.asset.id if self.asset else None,
            "resolved_ips": list(self.resolved_ips),
            "approvals": [a.value for a in self.approvals],
        }


def _deny(reason: str, **kw: Any) -> Decision:
    return Decision(False, reason, **kw)


@dataclass(frozen=True)
class _Target:
    kind: str  # "url" | "host" | "ip" | "asset"
    raw: str
    host: str = ""
    ip: IPAddress | None = None
    scheme: str = ""
    port: int | None = None
    path: str = "/"
    asset_id: str = ""


_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}


def _norm_path(path: str) -> str:
    # Decode before normalizing so %2e%2e/ can't smuggle a traversal past the prefix check.
    decoded = unquote(unquote(path or "/"))
    norm = posixpath.normpath("/" + decoded.lstrip("/"))
    return "/" if norm in (".", "//") else norm


def _parse_target(raw: str) -> _Target:
    raw = raw.strip()
    if raw.startswith("asset:"):
        return _Target("asset", raw, asset_id=raw[len("asset:"):])
    if "://" in raw:
        parts = urlsplit(raw)
        if parts.scheme not in _DEFAULT_PORTS:
            raise ValueError(f"unsupported scheme {parts.scheme!r}")
        if not parts.hostname:
            raise ValueError("url has no host")
        host = parts.hostname
        ip = netutil.parse_ip(host)
        return _Target(
            "url",
            raw,
            host="" if ip else netutil.normalize_hostname(host),
            ip=ip,
            scheme=parts.scheme,
            port=parts.port or _DEFAULT_PORTS[parts.scheme],
            path=_norm_path(parts.path),
        )
    ip = netutil.parse_ip(raw)
    if ip is not None:
        return _Target("ip", raw, ip=ip)
    host, _, port = raw.rpartition(":") if raw.count(":") == 1 else (raw, "", "")
    if port and not port.isdigit():
        raise ValueError(f"bad port in {raw!r}")
    ip = netutil.parse_ip(host)
    if ip is not None:
        return _Target("ip", raw, ip=ip, port=int(port) if port else None)
    return _Target("host", raw, host=netutil.normalize_hostname(host), port=int(port) if port else None)


def _ip_matches(kind: AssetType, value: str, ip: IPAddress) -> bool:
    if kind is AssetType.IP or kind is AssetType.HOST:
        return netutil.parse_ip(value) == ip
    if kind is AssetType.CIDR:
        net = ipaddress.ip_network(value)
        return ip.version == net.version and ip in net
    return False  # url/domain entries are matched by name only, never by address


def _name_matches(kind: AssetType, value: str, t: _Target) -> bool:
    """Match by the literal target (hostname or IP), not by DNS."""
    if kind is AssetType.URL:
        if t.kind != "url":
            return False
        a = urlsplit(value)
        a_host = a.hostname or ""
        same_host = (netutil.parse_ip(a_host) == t.ip) if t.ip else (a_host.lower() == t.host)
        if not same_host or a.scheme != t.scheme or (a.port or _DEFAULT_PORTS[a.scheme]) != t.port:
            return False
        prefix = _norm_path(a.path)
        return prefix == "/" or t.path == prefix or t.path.startswith(prefix.rstrip("/") + "/")
    if t.ip is not None:
        return _ip_matches(kind, value, t.ip)
    if kind is AssetType.HOST:
        return value == t.host
    if kind is AssetType.DOMAIN:
        return netutil.domain_matches(value, t.host)
    return False


def _excluded(exclusions: list[Exclusion], t: _Target, ips: list[IPAddress]) -> Exclusion | None:
    """Network exclusions, checked by name (a host/domain exclusion also covers every
    URL on that host) and by every resolved address."""
    for ex in exclusions:
        if not ex.type.is_network:
            continue
        if _name_matches(ex.type, ex.value, t):
            return ex
        if any(_ip_matches(ex.type, ex.value, ip) for ip in ips):
            return ex
    return None


class ScopeGuard:
    def __init__(
        self,
        manifest: ScopeManifest,
        resolver: Resolver = system_resolver,
        clock: Callable[[], dt.datetime] = lambda: dt.datetime.now(dt.UTC),
    ):
        self.manifest = manifest
        self.resolver = resolver
        self.clock = clock

    def evaluate(self, action: Action) -> Decision:
        try:
            return self._evaluate(action)
        except Exception as exc:  # any unexpected error = deny (fail closed)
            return _deny(f"guard error ({type(exc).__name__}): {exc}")

    # -- checks, in order -------------------------------------------------------------

    def _evaluate(self, action: Action) -> Decision:
        m = self.manifest
        if not m.window.contains(self.clock()):
            return _deny("outside the authorized engagement window")

        tech = action.technique.strip().lower()
        if not tech or any(fnmatchcase(tech, p) for p in ALWAYS_DENIED_TECHNIQUES):
            return _deny(f"technique {tech!r} is prohibited (no DoS, persistence, or exfiltration)")
        if any(fnmatchcase(tech, p) for p in m.techniques.denied):
            return _deny(f"technique {tech!r} is denied by scope")
        if not any(fnmatchcase(tech, p) for p in m.techniques.allowed):
            return _deny(f"technique {tech!r} is not in the allowed list")

        if action.impact.rank > m.mode.rank:
            return _deny(f"impact {action.impact.value!r} exceeds engagement mode {m.mode.value!r}")

        try:
            t = _parse_target(action.target)
        except ValueError as exc:
            return _deny(f"unparseable target {action.target!r}: {exc}")

        if t.kind == "asset":
            return self._evaluate_asset_ref(action, t)

        # Resolve names now; tools must connect to these IPs (DNS-rebinding defense).
        if t.ip is not None:
            ips = [t.ip]
        else:
            try:
                resolved = self.resolver(t.host)
            except Exception as exc:
                return _deny(f"could not resolve {t.host!r}: {exc}")
            ips = [ip for ip in (netutil.parse_ip(r) for r in resolved) if ip is not None]
            if not ips:
                return _deny(f"{t.host!r} did not resolve to any address")
        ip_strs = tuple(str(ip) for ip in ips)

        ex = _excluded(m.assets.out_of_scope, t, ips)
        if ex is not None:
            return _deny(f"target is out of scope ({ex.type.value} {ex.value}: {ex.reason})", resolved_ips=ip_strs)

        asset = self._match_asset(t, ips)
        if asset is None:
            return _deny("target does not match any in-scope asset", resolved_ips=ip_strs)

        for ip in ips:
            explicitly_listed = asset.type in (AssetType.IP, AssetType.CIDR) and _ip_matches(asset.type, asset.value, ip)
            if netutil.in_networks(ip, netutil.SENSITIVE_NETWORKS) and not explicitly_listed:
                return _deny(f"{ip} is a link-local/metadata address; list it explicitly to test it", asset=asset, resolved_ips=ip_strs)
            if asset.environment is Environment.EMULATOR and not netutil.is_emulator_ip(ip):
                return _deny(f"emulator asset {asset.id!r} resolved to non-local {ip}", asset=asset, resolved_ips=ip_strs)
            if asset.environment is Environment.LIVE and netutil.in_networks(ip, netutil.LOOPBACK_NETWORKS):
                return _deny(f"live asset {asset.id!r} resolved to loopback {ip}", asset=asset, resolved_ips=ip_strs)

        return Decision(True, "in scope", asset=asset, resolved_ips=ip_strs, approvals=self._approvals(action, asset))

    def _evaluate_asset_ref(self, action: Action, t: _Target) -> Decision:
        asset = self.manifest.asset(t.asset_id)
        if asset is None:
            return _deny(f"unknown asset id {t.asset_id!r}")
        if asset.type.is_network:
            return _deny(f"asset {asset.id!r} is a network asset; target it by its address, not asset:<id>")
        for ex in self.manifest.assets.out_of_scope:
            if ex.type is asset.type and ex.value == asset.value:
                return _deny(f"target is out of scope ({ex.type.value} {ex.value}: {ex.reason})")
        return Decision(True, "in scope", asset=asset, approvals=self._approvals(action, asset))

    def _match_asset(self, t: _Target, ips: list[IPAddress]) -> Asset | None:
        network_assets = [a for a in self.manifest.assets.in_scope if a.type.is_network]
        for a in network_assets:
            if _name_matches(a.type, a.value, t):
                return a
        # A hostname not listed by name may still be in scope if every address it
        # resolves to is inside one listed ip/cidr asset.
        if t.ip is None:
            for a in network_assets:
                if a.type in (AssetType.IP, AssetType.CIDR) and all(_ip_matches(a.type, a.value, ip) for ip in ips):
                    return a
        return None

    @staticmethod
    def _approvals(action: Action, asset: Asset) -> tuple[Approval, ...]:
        needed: list[Approval] = []
        if asset.environment is Environment.LIVE:
            needed.append(Approval.LIVE_PROMOTION)
        if action.impact is Impact.ACTIVE_DESTRUCTIVE:
            needed.append(Approval.DESTRUCTIVE)
        if action.impact is Impact.UNKNOWN:
            needed.append(Approval.UNCERTAIN_BLAST_RADIUS)
        return tuple(needed)
