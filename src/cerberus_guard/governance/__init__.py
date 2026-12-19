"""Governance control plane: scope guard, audit log, kill switch, approvals, limits.

Deterministic code, independent of every agent team and every model.
"""

from .approvals import ApprovalDecision, ApprovalRequest, Approver, ConsoleApprover, DenyAllApprover
from .audit import AuditLog, verify_log
from .controlplane import ControlPlane
from .engagement import AuthorizedEngagement, load_engagement, load_manifest
from .errors import (
    ApprovalDenied,
    AuditError,
    AuthorizationError,
    BudgetExceeded,
    CerberusError,
    KillSwitchEngaged,
    ScopeViolation,
)
from .guard import Action, Approval, Decision, Impact, ScopeGuard
from .killswitch import KillSwitch
from .scope import ScopeManifest
from .untrusted import Untrusted

__all__ = [
    "Action", "Approval", "ApprovalDecision", "ApprovalDenied", "ApprovalRequest", "Approver",
    "AuditError", "AuditLog", "AuthorizationError", "AuthorizedEngagement", "BudgetExceeded",
    "CerberusError", "ConsoleApprover", "ControlPlane", "Decision", "DenyAllApprover", "Impact",
    "KillSwitch", "KillSwitchEngaged", "ScopeGuard", "ScopeManifest", "ScopeViolation", "Untrusted",
    "load_engagement", "load_manifest", "verify_log",
]
