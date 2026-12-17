"""Running-range state: where a brought-up range records what it started, so a later
`down`/`status` from a fresh process can find and tear it down.

State lives in a runtime directory (default `$CW_HOME/emulator/`), one JSON file per range.
It is operational metadata only — never evidence or secrets.
"""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from ..governance.signing import cw_home


def runtime_root(override: Path | str | None = None) -> Path:
    return Path(override) if override else cw_home() / "emulator"


@dataclass
class RangeHandle:
    range_id: str
    provisioner: str
    status: str = "starting"           # starting | running | stopped | error
    port: int | None = None
    pid: int | None = None
    assets: list[dict[str, Any]] = field(default_factory=list)
    health_url: str | None = None
    backend: dict[str, Any] = field(default_factory=dict)  # backend-specific (project name, dirs)
    started_at: str = field(default_factory=lambda: dt.datetime.now(dt.UTC).isoformat())
    message: str = ""

    def path(self, root: Path | str | None = None) -> Path:
        return runtime_root(root) / f"{self.range_id}.json"

    def save(self, root: Path | str | None = None) -> "RangeHandle":
        p = self.path(root)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(asdict(self), indent=2))
        tmp.replace(p)
        return self

    def delete(self, root: Path | str | None = None) -> None:
        self.path(root).unlink(missing_ok=True)


def load_handle(range_id: str, root: Path | str | None = None) -> RangeHandle | None:
    p = runtime_root(root) / f"{range_id}.json"
    if not p.exists():
        return None
    return RangeHandle(**json.loads(p.read_text()))


def list_handles(root: Path | str | None = None) -> list[RangeHandle]:
    base = runtime_root(root)
    if not base.exists():
        return []
    return [RangeHandle(**json.loads(p.read_text())) for p in sorted(base.glob("*.json"))]
