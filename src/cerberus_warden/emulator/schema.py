"""Range manifest schema: `emulator/<id>/range.yaml`.

A range is a disposable, local copy of some target surface. The non-negotiable rule,
enforced here in code: **every address a range exposes is loopback or private**. A range
can never point the finder team at a public host — that is what keeps the default blast
radius zero.
"""

from __future__ import annotations

import ipaddress
from enum import Enum
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from ..governance import netutil

API_VERSION = "cerberus-warden/emulator-v1"

Slug = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,62}$")]
NonEmpty = Annotated[str, StringConstraints(min_length=1, max_length=500, strip_whitespace=True)]


class Provisioner(str, Enum):
    PROCESS = "process"      # a local Python process bound to loopback (no external deps)
    COMPOSE = "compose"      # docker compose
    TERRAFORM = "terraform"  # terraform + LocalStack for cloud-IaC ranges
    KIND = "kind"            # kind/minikube for Kubernetes ranges


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _assert_local(value: str, kind: str) -> None:
    """Raise unless `value` is a loopback/private address or a reserved local name."""
    host = value
    if "://" in value:
        host = urlsplit(value).hostname or ""
    if kind == "cidr":
        net = ipaddress.ip_network(value, strict=False)
        if not any(net.version == n.version and net.subnet_of(n) for n in netutil.EMULATOR_NETWORKS):
            raise ValueError(f"range cidr {value!r} is not inside a private range")
        return
    ip = netutil.parse_ip(host)
    ok = netutil.is_emulator_ip(ip) if ip else netutil.is_emulator_hostname(host)
    if not ok:
        raise ValueError(f"range may only expose local addresses; {value!r} is not loopback/private")


class ExposedAsset(_Strict):
    """An address the range serves. Mirrors a scope asset so the two line up by id."""

    id: Slug
    type: Literal["url", "host", "ip", "cidr", "cloud_account", "k8s_cluster"]
    value: NonEmpty
    note: str | None = None

    @model_validator(mode="after")
    def _local_only(self) -> "ExposedAsset":
        if self.type in ("url", "host", "ip", "cidr"):
            _assert_local(self.value, self.type)
        # cloud_account / k8s_cluster are logical ids (LocalStack / kind); not network-routable.
        return self


class HealthCheck(_Strict):
    url: str | None = None  # a loopback URL polled until it answers
    timeout_seconds: Annotated[float, Field(gt=0, le=300)] = 30.0
    interval_seconds: Annotated[float, Field(gt=0, le=30)] = 0.5

    @model_validator(mode="after")
    def _local(self) -> "HealthCheck":
        if self.url:
            _assert_local(self.url, "url")
        return self


class ProcessSpec(_Strict):
    kind: Literal["process"] = "process"
    module: NonEmpty                      # python -m <module>
    args: list[str] = Field(default_factory=list)
    port_arg: str = "--port"              # how the port is passed
    announce_arg: str = "--announce"      # file the process writes its bound address to


class ComposeSpec(_Strict):
    kind: Literal["compose"] = "compose"
    compose_file: NonEmpty = "docker-compose.yml"
    project_prefix: str = "cerberus"


class TerraformSpec(_Strict):
    kind: Literal["terraform"] = "terraform"
    working_dir: NonEmpty = "."
    var_file: str | None = None


class KindSpec(_Strict):
    kind: Literal["kind"] = "kind"
    cluster_config: NonEmpty = "kind-config.yaml"
    manifests: list[str] = Field(default_factory=list)


Spec = ProcessSpec | ComposeSpec | TerraformSpec | KindSpec


class RangeManifest(_Strict):
    api_version: Literal["cerberus-warden/emulator-v1"]
    kind: Literal["Range"]
    id: Slug
    name: NonEmpty
    summary: NonEmpty
    provisioner: Provisioner
    default_port: Annotated[int, Field(ge=1, le=65535)] | None = None
    spec: Spec = Field(discriminator="kind")
    exposes: Annotated[list[ExposedAsset], Field(min_length=1)]
    health: HealthCheck = Field(default_factory=HealthCheck)
    teardown_removes_data: Literal[True] = True  # ranges are disposable by definition

    @model_validator(mode="after")
    def _spec_matches_provisioner(self) -> "RangeManifest":
        if self.spec.kind != self.provisioner.value:
            raise ValueError(f"provisioner {self.provisioner.value!r} but spec.kind {self.spec.kind!r}")
        ids = [a.id for a in self.exposes]
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate exposed asset ids")
        return self

    def render(self, port: int | None) -> dict[str, Any]:
        """Substitute {port} in exposed values and the health url for display."""
        p = port or self.default_port
        sub = (lambda s: s.replace("{port}", str(p)) if p is not None else s)
        return {
            "assets": [{**a.model_dump(), "value": sub(a.value)} for a in self.exposes],
            "health_url": sub(self.health.url) if self.health.url else None,
        }
