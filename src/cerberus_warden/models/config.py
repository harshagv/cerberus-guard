"""models.yaml: which model runs each role. Config, never code.

Each role has a minimum tool-calling capability. A model that can't meet it is
rejected at load time, so a small local model can only be wired to read-only roles
(triage, report), never to the finder or fixer loops.
"""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from ..governance import netutil


class ToolCalling(str, Enum):
    NONE = "none"  # text only: triage, summarization, report drafting
    BASIC = "basic"  # single tool calls, simple schemas
    RELIABLE = "reliable"  # multi-step tool loops with complex schemas

    @property
    def rank(self) -> int:
        return {"none": 0, "basic": 1, "reliable": 2}[self.value]


# The roles the three teams use, and what each one needs. The control plane is code,
# so it has no role here. Unknown roles in models.yaml are rejected.
ROLE_REQUIREMENTS: dict[str, ToolCalling] = {
    # Test-Suite team
    "suite.range": ToolCalling.RELIABLE,  # stand up / drive the emulator
    "suite.research": ToolCalling.BASIC,  # ingest + synthesize skills (research subsystem)
    # Finder team
    "finder.recon": ToolCalling.BASIC,
    "finder.exploit": ToolCalling.RELIABLE,
    # Fixer team
    "fixer.code": ToolCalling.RELIABLE,
    "fixer.detection": ToolCalling.BASIC,
    # Shared, read-only
    "triage": ToolCalling.NONE,
    "report": ToolCalling.NONE,
}

EnvVar = Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{1,63}$")]
Name = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ProviderConfig(_Strict):
    kind: Literal["anthropic", "openai_compatible", "mock"]
    base_url: str | None = None
    # The NAME of the env var holding the key. Keys never go in this file:
    # extra="forbid" rejects an `api_key` field outright.
    api_key_env: EnvVar | None = None
    timeout_seconds: Annotated[float, Field(gt=0, le=600)] = 120.0

    @model_validator(mode="after")
    def _check_url(self) -> "ProviderConfig":
        if self.kind == "openai_compatible" and not self.base_url:
            raise ValueError("openai_compatible providers need base_url")
        if self.base_url:
            parts = urlsplit(self.base_url)
            host = (parts.hostname or "").lower()
            ip = netutil.parse_ip(host)
            local = host == "localhost" or (ip is not None and ip.is_loopback)
            if parts.scheme != "https" and not (parts.scheme == "http" and local):
                raise ValueError(f"base_url must be https (plain http only to loopback): {self.base_url}")
            if parts.username or parts.password:
                raise ValueError("credentials must not be embedded in base_url")
        return self


class ModelConfig(_Strict):
    provider: Name
    model: Annotated[str, StringConstraints(min_length=1, max_length=200)]
    tool_calling: ToolCalling
    context_window: Annotated[int, Field(ge=1024)]
    max_output_tokens: Annotated[int, Field(ge=256)] = 8192
    notes: str | None = None


class RoleConfig(_Strict):
    model: Name
    fallback: list[Name] = Field(default_factory=list)
    temperature: Annotated[float, Field(ge=0, le=2)] = 0.2


class ModelsConfig(_Strict):
    version: Literal[1]
    providers: dict[Name, ProviderConfig]
    models: dict[Name, ModelConfig]
    roles: dict[str, RoleConfig]

    @model_validator(mode="after")
    def _wiring(self) -> "ModelsConfig":
        unknown = sorted(set(self.roles) - set(ROLE_REQUIREMENTS))
        if unknown:
            raise ValueError(f"unknown roles: {unknown}; valid roles: {sorted(ROLE_REQUIREMENTS)}")
        missing = sorted(set(ROLE_REQUIREMENTS) - set(self.roles))
        if missing:
            raise ValueError(f"roles not assigned a model: {missing}")
        for name, m in self.models.items():
            if m.provider not in self.providers:
                raise ValueError(f"model {name!r} uses unknown provider {m.provider!r}")
        for role, rc in self.roles.items():
            need = ROLE_REQUIREMENTS[role]
            for model_name in [rc.model, *rc.fallback]:
                m = self.models.get(model_name)
                if m is None:
                    raise ValueError(f"role {role!r} references unknown model {model_name!r}")
                if m.tool_calling.rank < need.rank:
                    raise ValueError(
                        f"role {role!r} needs tool_calling={need.value!r} but model {model_name!r} "
                        f"only has {m.tool_calling.value!r}; tier it to a read-only role instead"
                    )
        return self

    def for_role(self, role: str) -> list[tuple[str, ModelConfig, ProviderConfig]]:
        """Primary then fallbacks, as (model name, model, provider)."""
        rc = self.roles[role]
        return [(n, self.models[n], self.providers[self.models[n].provider]) for n in [rc.model, *rc.fallback]]


def load_models_config(path: Path | str = "models.yaml") -> ModelsConfig:
    data = yaml.safe_load(Path(path).read_text())
    return ModelsConfig.model_validate(data)
