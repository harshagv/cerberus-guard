"""Shared context the three team nodes close over: the control plane, the range under
test, the probe suite, and where to write evidence/fixes in the engagement folder."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from ..governance import ControlPlane
from ..governance.redact import redact
from .probes import Probe
from .tools import HttpTool


@dataclass
class TeamContext:
    control_plane: ControlPlane
    range_id: str
    base_url: str
    probes: tuple[Probe, ...]
    engagement_dir: Path
    live: bool = False
    """True when testing a real in-scope `live` asset instead of a disposable emulator range.
    In live mode the Fixer never deploys a patch to the target (we do not control it): it
    records remediation guidance + detections, and nothing is re-tested or auto-closed."""

    def tool(self, team: str) -> HttpTool:
        return HttpTool(self.control_plane, self.base_url, team)

    def asset_criticality(self) -> str:
        """Criticality of the range's scope asset (for business-impact scoring)."""
        manifest = self.control_plane.engagement.manifest
        asset = manifest.asset(self.range_id) or next(
            (a for a in manifest.assets.in_scope if a.environment.value == "emulator"), None)
        return asset.criticality.value if asset else "medium"

    def write(self, kind: str, name: str, payload: dict) -> str:
        """Write a redacted JSON artifact under engagements/<id>/<kind>/ and return its path."""
        d = self.engagement_dir / kind
        d.mkdir(parents=True, exist_ok=True)
        path = d / f"{name}.json"
        path.write_text(json.dumps(redact(payload), indent=2, default=str))
        return str(path.relative_to(self.engagement_dir))
