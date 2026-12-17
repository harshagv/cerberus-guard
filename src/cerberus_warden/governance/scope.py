"""The scope manifest (rules of engagement) schema.

This pydantic model is the single source of truth; `schemas/scope.schema.json` is
generated from it (`python -m cerberus_warden scope schema`). Every model is strict:
unknown keys are rejected, so a typo can never silently widen scope.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
from enum import Enum
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints, model_validator

from . import netutil

API_VERSION = "cerberus-warden/v1"
MAX_WINDOW = dt.timedelta(days=366)
MIN_IPV4_PREFIX = 16
MIN_IPV6_PREFIX = 48

Slug = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,62}$")]
NonEmpty = Annotated[str, StringConstraints(min_length=1, max_length=500, strip_whitespace=True)]
Email = Annotated[str, StringConstraints(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$", max_length=254)]
TechniquePattern = Annotated[str, StringConstraints(pattern=r"^[a-z0-9*][a-z0-9_.*-]{0,99}$")]


class Mode(str, Enum):
    """Ceiling on what any action in the engagement may do."""

    PASSIVE = "passive"
    ACTIVE_SAFE = "active-safe"
    ACTIVE_DESTRUCTIVE = "active-destructive"

    @property
    def rank(self) -> int:
        return {"passive": 0, "active-safe": 1, "active-destructive": 2}[self.value]


class Environment(str, Enum):
    EMULATOR = "emulator"
    LIVE = "live"


class AssetType(str, Enum):
    URL = "url"
    HOST = "host"
    DOMAIN = "domain"
    IP = "ip"
    CIDR = "cidr"
    CLOUD_ACCOUNT = "cloud_account"
    K8S_CLUSTER = "k8s_cluster"
    REPOSITORY = "repository"

    @property
    def is_network(self) -> bool:
        return self in {AssetType.URL, AssetType.HOST, AssetType.DOMAIN, AssetType.IP, AssetType.CIDR}


class Criticality(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CROWN_JEWEL = "crown_jewel"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=False)


class Person(_Strict):
    name: NonEmpty
    email: Email
    role: NonEmpty | None = None


class Authorization(_Strict):
    owner: Person = Field(description="The named person who authorizes this testing and signs scope.sig.")
    authorized_at: AwareDatetime
    statement: Annotated[str, StringConstraints(min_length=20, max_length=2000)] = Field(
        description="Plain-language attestation that the owner has authority over the in-scope assets."
    )


class Window(_Strict):
    not_before: AwareDatetime
    not_after: AwareDatetime

    @model_validator(mode="after")
    def _ordered(self) -> "Window":
        if self.not_after <= self.not_before:
            raise ValueError("window.not_after must be after window.not_before")
        if self.not_after - self.not_before > MAX_WINDOW:
            raise ValueError("window may not exceed 366 days; re-authorize instead")
        return self

    def contains(self, now: dt.datetime) -> bool:
        return self.not_before <= now <= self.not_after


def _validate_network_value(kind: AssetType, value: str) -> str:
    """Validate and normalize a network asset/exclusion value. Raises ValueError."""
    if kind is AssetType.URL:
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https", "ws", "wss"}:
            raise ValueError(f"url must be http(s)/ws(s): {value!r}")
        if parts.username or parts.password:
            raise ValueError("credentials must never appear in a scope url")
        if not parts.hostname:
            raise ValueError(f"url has no host: {value!r}")
        if parts.query or parts.fragment:
            raise ValueError("scope urls may not carry a query or fragment")
        host = parts.hostname
        if netutil.parse_ip(host) is None:
            netutil.normalize_hostname(host)
        _ = parts.port  # raises ValueError on a bad port
        return value
    if kind is AssetType.HOST:
        if netutil.parse_ip(value) is not None:
            return str(netutil.parse_ip(value))
        return netutil.normalize_hostname(value)
    if kind is AssetType.DOMAIN:
        wildcard = value.startswith("*.")
        host = netutil.normalize_hostname(value[2:] if wildcard else value)
        return f"*.{host}" if wildcard else host
    if kind is AssetType.IP:
        ip = netutil.parse_ip(value)
        if ip is None:
            raise ValueError(f"invalid ip: {value!r}")
        return str(ip)
    if kind is AssetType.CIDR:
        net = ipaddress.ip_network(value, strict=True)
        floor = MIN_IPV4_PREFIX if net.version == 4 else MIN_IPV6_PREFIX
        if net.prefixlen < floor:
            raise ValueError(f"cidr {value} is broader than /{floor}; split it into explicit ranges")
        return str(net)
    raise AssertionError(kind)


def _network_host(kind: AssetType, value: str) -> str:
    if kind is AssetType.URL:
        return urlsplit(value).hostname or ""
    if kind is AssetType.DOMAIN:
        return value[2:] if value.startswith("*.") else value
    return value


class Asset(_Strict):
    id: Slug
    type: AssetType
    value: NonEmpty
    environment: Environment
    criticality: Criticality = Criticality.MEDIUM
    notes: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _normalize(cls, data: Any) -> Any:
        if isinstance(data, dict) and "type" in data and isinstance(data.get("value"), str):
            kind = AssetType(data["type"])
            if kind.is_network:
                data = {**data, "value": _validate_network_value(kind, data["value"].strip())}
            elif re.search(r"\s", data["value"].strip()):
                raise ValueError(f"{kind.value} identifier may not contain whitespace")
        return data

    @model_validator(mode="after")
    def _emulator_is_local(self) -> "Asset":
        if self.environment is Environment.EMULATOR and self.type.is_network:
            if self.type is AssetType.CIDR:
                net = ipaddress.ip_network(self.value)
                ok = any(net.version == n.version and net.subnet_of(n) for n in netutil.EMULATOR_NETWORKS)
            else:
                host = _network_host(self.type, self.value)
                ip = netutil.parse_ip(host)
                ok = netutil.is_emulator_ip(ip) if ip else netutil.is_emulator_hostname(host)
            if not ok:
                raise ValueError(
                    f"asset {self.id!r} is marked emulator but {self.value!r} is not a local/private "
                    "address or reserved local name; mark it live instead"
                )
        return self


class Exclusion(_Strict):
    type: AssetType
    value: NonEmpty
    reason: NonEmpty

    @model_validator(mode="before")
    @classmethod
    def _normalize(cls, data: Any) -> Any:
        if isinstance(data, dict) and "type" in data and isinstance(data.get("value"), str):
            kind = AssetType(data["type"])
            if kind.is_network:
                value = data["value"].strip()
                if kind is AssetType.CIDR:
                    # Exclusions may be as broad as needed.
                    value = str(ipaddress.ip_network(value, strict=True))
                else:
                    value = _validate_network_value(kind, value)
                data = {**data, "value": value}
        return data


class Assets(_Strict):
    in_scope: Annotated[list[Asset], Field(min_length=1)]
    out_of_scope: list[Exclusion] = Field(default_factory=list)

    @model_validator(mode="after")
    def _unique_ids(self) -> "Assets":
        ids = [a.id for a in self.in_scope]
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        if dupes:
            raise ValueError(f"duplicate asset ids: {dupes}")
        return self


class Techniques(_Strict):
    allowed: Annotated[list[TechniquePattern], Field(min_length=1)]
    denied: list[TechniquePattern] = Field(default_factory=list)


class Limits(_Strict):
    max_requests_per_second: Annotated[float, Field(gt=0, le=100)] = 5.0
    max_concurrency: Annotated[int, Field(ge=1, le=32)] = 2
    max_total_requests: Annotated[int, Field(ge=1, le=10_000_000)] = 10_000
    request_timeout_seconds: Annotated[float, Field(gt=0, le=300)] = 30.0


class DataHandling(_Strict):
    redact_pii: Literal[True] = Field(True, description="Always on. Shared output is redacted.")
    allow_real_data_exfiltration: Literal[False] = Field(False, description="Always off.")
    raw_evidence_retention_days: Annotated[int, Field(ge=1, le=365)] = 30


class Contacts(_Strict):
    emergency: Annotated[list[Person], Field(min_length=1)]


class EngagementInfo(_Strict):
    id: Slug
    name: NonEmpty
    client: NonEmpty


class ScopeManifest(_Strict):
    """Signed rules of engagement. Lives at engagements/<id>/scope.yaml."""

    api_version: Literal["cerberus-warden/v1"]
    kind: Literal["ScopeManifest"]
    engagement: EngagementInfo
    authorization: Authorization
    window: Window
    mode: Mode
    assets: Assets
    techniques: Techniques
    limits: Limits = Field(default_factory=Limits)
    data_handling: DataHandling = Field(default_factory=DataHandling)
    contacts: Contacts

    def asset(self, asset_id: str) -> Asset | None:
        return next((a for a in self.assets.in_scope if a.id == asset_id), None)

    def canonical_bytes(self) -> bytes:
        """Deterministic encoding of the manifest's meaning; this is what gets signed."""
        payload = self.model_dump(mode="json")
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def json_schema() -> dict[str, Any]:
    schema = ScopeManifest.model_json_schema()
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["$id"] = "https://cerberus-warden.harshagv.me/schemas/scope.schema.json"
    return schema
