"""Kill switch: one stop that halts every team at its next action.

Three independent triggers; any one engages it:
  * global sentinel file   $CW_HOME/KILL
  * engagement sentinel    engagements/<id>/KILL
  * in-process trip        KillSwitch.trip()  (cannot be reset for the rest of the run)
The environment variable CW_KILL=1 also engages it.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import threading
from pathlib import Path

from .errors import KillSwitchEngaged
from .signing import cw_home

SENTINEL = "KILL"


def global_sentinel() -> Path:
    return cw_home() / SENTINEL


class KillSwitch:
    def __init__(self, engagement_dir: Path | None = None, global_path: Path | None = None):
        self.global_path = global_path or global_sentinel()
        self.engagement_path = engagement_dir / SENTINEL if engagement_dir else None
        self._tripped = threading.Event()
        self._reason = ""

    def engaged(self) -> str | None:
        """Return the reason if engaged, else None. Errors reading state count as engaged."""
        if self._tripped.is_set():
            return f"in-process: {self._reason}"
        if os.environ.get("CW_KILL", "").strip() not in ("", "0"):
            return "environment: CW_KILL is set"
        for path in (self.global_path, self.engagement_path):
            try:
                if path is not None and path.exists():
                    return f"{path}: {_read_reason(path)}"
            except OSError as exc:
                return f"cannot read kill-switch state ({exc}); failing closed"
        return None

    def check(self) -> None:
        reason = self.engaged()
        if reason:
            raise KillSwitchEngaged(reason)

    def trip(self, reason: str) -> None:
        self._reason = reason
        self._tripped.set()


def _read_reason(path: Path) -> str:
    try:
        return json.loads(path.read_text()).get("reason", "no reason given")
    except (ValueError, OSError):
        return "no reason given"


def engage(path: Path, reason: str, actor: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"reason": reason, "actor": actor, "at": dt.datetime.now(dt.UTC).isoformat()}
    path.write_text(json.dumps(payload) + "\n")


def release(path: Path) -> bool:
    try:
        path.unlink()
        return True
    except FileNotFoundError:
        return False
