"""Load skills from disk. A skill file is YAML frontmatter between `---` fences,
followed by a Markdown body.

    ---
    id: web.sqli
    layer: hunt
    ...
    ---
    # SQL injection — detection methodology
    ...
"""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from .schema import Skill, SkillMeta

FRONTMATTER_FENCE = "---"


class SkillLoadError(Exception):
    def __init__(self, path: Path, message: str):
        super().__init__(f"{path}: {message}")
        self.path = path


def split_frontmatter(text: str) -> tuple[str, str]:
    """Return (yaml_text, body). Raises ValueError if no frontmatter block is present."""
    if not text.startswith(FRONTMATTER_FENCE):
        raise ValueError("file does not start with a '---' frontmatter block")
    rest = text[len(FRONTMATTER_FENCE):]
    end = rest.find("\n" + FRONTMATTER_FENCE)
    if end == -1:
        raise ValueError("frontmatter block is not closed with '---'")
    fm = rest[:end]
    body = rest[end + len("\n" + FRONTMATTER_FENCE):].lstrip("\n")
    return fm, body


def load_skill_file(path: Path) -> Skill:
    try:
        fm_text, body = split_frontmatter(path.read_text())
        data = yaml.safe_load(fm_text)
        if not isinstance(data, dict):
            raise ValueError("frontmatter must be a YAML mapping")
        meta = SkillMeta.model_validate(data)
    except (ValueError, yaml.YAMLError, ValidationError) as exc:
        raise SkillLoadError(path, str(exc)) from exc
    if not body.strip():
        raise SkillLoadError(path, "skill body is empty")
    return Skill(meta=meta, body=body, source_path=str(path))


def load_skills(root: Path | str) -> list[Skill]:
    """Load every `*.md` skill under `root`, recursively. Duplicate ids are an error."""
    root = Path(root)
    skills: dict[str, Skill] = {}
    for path in sorted(root.rglob("*.md")):
        if path.name.upper() == "README.MD":
            continue
        skill = load_skill_file(path)
        if skill.id in skills:
            raise SkillLoadError(path, f"duplicate skill id {skill.id!r} (also in {skills[skill.id].source_path})")
        skills[skill.id] = skill
    return list(skills.values())
