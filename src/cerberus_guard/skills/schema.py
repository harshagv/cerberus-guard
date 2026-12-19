"""Schema for a provider-neutral skill.

A skill is a Markdown file with a YAML frontmatter block. The frontmatter is the
machine-readable contract the router matches against; the body is the methodology
text handed to a model. Skills are loaded from any directory, so the library on disk
(`skills/<layer>/<id>/SKILL.md`) and research-authored skills share one format.

Design rule from the spec: each hunt pattern is individually cited. A skill in the
`hunt`, `perimeter`, `cloud`, or `llm` layer must carry at least one reference, so a
pattern can always be traced to a disclosed report, advisory, or standard.
"""

from __future__ import annotations

from enum import Enum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

Id = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,99}$")]
Keyword = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9 ._/+-]{0,63}$")]
TechniqueGlob = Annotated[str, StringConstraints(pattern=r"^[a-z0-9*][a-z0-9_.*-]{0,99}$")]
Trimmed = Annotated[str, StringConstraints(min_length=1, max_length=4000, strip_whitespace=True)]


class Layer(str, Enum):
    THINK = "think"
    EMULATE = "emulate"
    HUNT = "hunt"
    PERIMETER = "perimeter"
    CLOUD = "cloud"
    LLM = "llm"
    VALIDATE = "validate"
    REMEDIATE = "remediate"
    SHIP = "ship"

    @property
    def needs_citation(self) -> bool:
        return self in {Layer.HUNT, Layer.PERIMETER, Layer.CLOUD, Layer.LLM}


# Which team roles a skill is meant for. Mirrors models.config.ROLE_REQUIREMENTS groups.
AUDIENCES = {"think", "suite", "finder", "fixer", "ship", "research"}


class Reference(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    title: Trimmed
    url: str | None = None
    note: str | None = None

    @model_validator(mode="after")
    def _url_shape(self) -> "Reference":
        if self.url is not None and not self.url.startswith(("http://", "https://")):
            raise ValueError(f"reference url must be http(s): {self.url!r}")
        return self


class Triggers(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    keywords: list[Keyword] = Field(default_factory=list)
    techniques: list[TechniqueGlob] = Field(default_factory=list)
    asset_types: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _not_empty(self) -> "Triggers":
        if not (self.keywords or self.techniques or self.asset_types):
            raise ValueError("a skill needs at least one trigger (keyword, technique, or asset_type)")
        return self


class SkillMeta(BaseModel):
    """Everything in the frontmatter. The Markdown body is attached separately as `body`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: Id
    layer: Layer
    title: Trimmed
    summary: Trimmed
    version: int = Field(1, ge=1)
    audience: list[str] = Field(default_factory=list)
    triggers: Triggers
    severity_hint: str | None = None
    references: list[Reference] = Field(default_factory=list)

    @model_validator(mode="after")
    def _checks(self) -> "SkillMeta":
        bad = sorted(set(self.audience) - AUDIENCES)
        if bad:
            raise ValueError(f"unknown audience {bad}; valid: {sorted(AUDIENCES)}")
        if self.layer.needs_citation and not self.references:
            raise ValueError(f"skill {self.id!r} is in layer {self.layer.value!r} and must cite at least one source")
        return self


class Skill(BaseModel):
    model_config = ConfigDict(frozen=True)

    meta: SkillMeta
    body: str
    source_path: str | None = None

    @property
    def id(self) -> str:
        return self.meta.id
