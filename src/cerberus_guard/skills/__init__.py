"""Provider-neutral skill library: schema, loader, and the topic-based router."""

from pathlib import Path

from .loader import SkillLoadError, load_skill_file, load_skills, split_frontmatter
from .router import Match, RouteQuery, SkillRouter
from .schema import Layer, Reference, Skill, SkillMeta, Triggers

# The on-disk library ships at the repository root (skills/<layer>/<id>/SKILL.md).
LIBRARY_ROOT = Path(__file__).resolve().parents[3] / "skills"


def load_library(root: Path | str | None = None) -> SkillRouter:
    return SkillRouter(load_skills(root or LIBRARY_ROOT))


__all__ = [
    "LIBRARY_ROOT", "Layer", "Match", "Reference", "RouteQuery", "Skill", "SkillLoadError",
    "SkillMeta", "SkillRouter", "Triggers", "load_library", "load_skill_file", "load_skills",
    "split_frontmatter",
]
