"""Human approval gates.

Approvers are injected into the control plane by the operator's entry point. They are
never exposed to a model as a tool, so an agent cannot approve its own action. The
default is DenyAllApprover: in any non-interactive run, every gated action is refused.
"""

from __future__ import annotations

import getpass
import sys
from dataclasses import dataclass
from typing import Any, Protocol, TextIO

from .guard import Approval


@dataclass(frozen=True)
class ApprovalRequest:
    kind: Approval
    engagement_id: str
    asset_id: str
    asset_environment: str
    action: dict[str, Any]


@dataclass(frozen=True)
class ApprovalDecision:
    approved: bool
    approver: str
    note: str = ""


class Approver(Protocol):
    def request(self, req: ApprovalRequest) -> ApprovalDecision: ...


class DenyAllApprover:
    def request(self, req: ApprovalRequest) -> ApprovalDecision:
        return ApprovalDecision(False, "policy:deny-all", "no interactive approver configured")


class ConsoleApprover:
    """Asks on the controlling terminal. Only the exact word `yes` approves."""

    def __init__(self, stdin: TextIO | None = None, stdout: TextIO | None = None, who: str | None = None):
        self.stdin = stdin or sys.stdin
        self.stdout = stdout or sys.stdout
        self.who = who or getpass.getuser()

    def request(self, req: ApprovalRequest) -> ApprovalDecision:
        if not self.stdin.isatty():
            return ApprovalDecision(False, "policy:no-tty", "approval requires an interactive terminal")
        a = req.action
        self.stdout.write(
            "\n=== HUMAN APPROVAL REQUIRED ===\n"
            f"  gate:        {req.kind.value}\n"
            f"  engagement:  {req.engagement_id}\n"
            f"  asset:       {req.asset_id} ({req.asset_environment})\n"
            f"  team/tool:   {a.get('team')} / {a.get('tool')}\n"
            f"  target:      {a.get('target')}\n"
            f"  technique:   {a.get('technique')}  impact={a.get('impact')}\n"
            f"  description: {a.get('description') or '-'}\n"
            "Type 'yes' to approve, anything else to refuse: "
        )
        self.stdout.flush()
        answer = self.stdin.readline().strip()
        return ApprovalDecision(answer == "yes", f"human:{self.who}", f"answered {answer!r}")
