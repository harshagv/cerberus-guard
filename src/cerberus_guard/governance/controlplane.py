"""The deterministic control plane. Every tool call from every team goes through
`ControlPlane.execute`. It is code, not an agent: there is nothing to negotiate with.

Order of operations for one action (each step fails closed):

    kill switch → scope guard → audit(decision) → human approvals → deconfliction record
    → rate/concurrency/budget → kill switch again → audit(start) → run → audit(result)
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

from .approvals import ApprovalRequest, Approver, DenyAllApprover
from .audit import AuditLog
from .engagement import AuthorizedEngagement, load_engagement
from .errors import ApprovalDenied, AuthorizationError, KillSwitchEngaged, ScopeViolation
from .guard import Action, Approval, Decision, Impact, Resolver, ScopeGuard, system_resolver
from .killswitch import KillSwitch
from .ratelimit import RateLimiter
from .signing import TrustStore

T = TypeVar("T")


class ControlPlane:
    def __init__(
        self,
        engagement: AuthorizedEngagement,
        *,
        approver: Approver | None = None,
        audit: AuditLog | None = None,
        killswitch: KillSwitch | None = None,
        limiter: RateLimiter | None = None,
        resolver: Resolver = system_resolver,
        clock: Callable[[], dt.datetime] = lambda: dt.datetime.now(dt.UTC),
    ):
        m = engagement.manifest
        self.engagement = engagement
        self.approver = approver or DenyAllApprover()
        self.audit = audit or AuditLog(engagement.path / "audit.log")
        self.killswitch = killswitch or KillSwitch(engagement.path)
        self.limiter = limiter or RateLimiter(
            m.limits.max_requests_per_second, m.limits.max_concurrency, m.limits.max_total_requests
        )
        self.guard = ScopeGuard(m, resolver=resolver, clock=clock)
        self._promoted_live: set[str] = set()
        self.audit.append(
            "run.start",
            engagement=engagement.id,
            mode=m.mode.value,
            window={"not_before": m.window.not_before.isoformat(), "not_after": m.window.not_after.isoformat()},
            authorizing_owner=m.authorization.owner.name,
            signer_key=engagement.signer.key_id,
        )

    @classmethod
    def open(cls, engagement_dir: Path | str, trust: TrustStore | None = None, **kw) -> "ControlPlane":
        """Verify authorization and open a control plane. Refusals are audited when possible."""
        path = Path(engagement_dir)
        ks = kw.get("killswitch") or KillSwitch(path.resolve())
        try:
            ks.check()
            engagement = load_engagement(path, trust)
        except (AuthorizationError, KillSwitchEngaged) as exc:
            if path.is_dir() and not path.name.startswith("_"):
                try:
                    AuditLog(path / "audit.log").append("run.refused", reason=str(exc))
                except Exception:
                    pass  # refusing is already the safe outcome
            raise
        kw["killswitch"] = ks
        return cls(engagement, **kw)

    # ------------------------------------------------------------------------------

    def kill(self, reason: str) -> None:
        self.killswitch.trip(reason)
        self.audit.append("killswitch.tripped", reason=reason)

    def check(self, action: Action) -> Decision:
        """Dry run: evaluate without approvals or execution (still audited)."""
        decision = self.guard.evaluate(action)
        self.audit.append("action.checked", action=action.summary(), decision=decision.summary())
        return decision

    def execute(self, action: Action, run: Callable[[Decision], T]) -> T:
        self._halt_if_killed(action)

        decision = self.guard.evaluate(action)
        self.audit.append("action.decision", action=action.summary(), decision=decision.summary())
        if not decision.allowed:
            raise ScopeViolation(decision.reason)
        assert decision.asset is not None

        for gate in decision.approvals:
            if gate is Approval.LIVE_PROMOTION and decision.asset.id in self._promoted_live:
                continue
            self._require_approval(gate, action, decision)
            if gate is Approval.LIVE_PROMOTION:
                self._promoted_live.add(decision.asset.id)

        m = self.engagement.manifest
        if action.impact is not Impact.PASSIVE:
            self.audit.append(
                "deconfliction",
                asset=decision.asset.id,
                environment=decision.asset.environment.value,
                technique=action.technique,
                team=action.team,
                window={"not_before": m.window.not_before.isoformat(), "not_after": m.window.not_after.isoformat()},
                authorizing_owner=m.authorization.owner.name,
                at=dt.datetime.now(dt.UTC).isoformat(),
            )

        with self.limiter.slot(decision.asset.id):
            self._halt_if_killed(action)  # approvals and rate waits can take a while
            self.audit.append("action.start", action=action.summary(), asset=decision.asset.id)
            try:
                result = run(decision)
            except Exception as exc:
                self.audit.append("action.error", action=action.summary(), error=f"{type(exc).__name__}: {exc}")
                raise
            self.audit.append("action.complete", action=action.summary())
            return result

    def close(self) -> None:
        self.audit.append("run.end", engagement=self.engagement.id)

    # ------------------------------------------------------------------------------

    def _halt_if_killed(self, action: Action) -> None:
        reason = self.killswitch.engaged()
        if reason:
            self.audit.append("action.blocked", action=action.summary(), reason=f"kill switch: {reason}")
            raise KillSwitchEngaged(reason)

    def _require_approval(self, gate: Approval, action: Action, decision: Decision) -> None:
        assert decision.asset is not None
        req = ApprovalRequest(
            kind=gate,
            engagement_id=self.engagement.id,
            asset_id=decision.asset.id,
            asset_environment=decision.asset.environment.value,
            action=action.summary(),
        )
        self.audit.append("approval.requested", gate=gate.value, action=action.summary())
        try:
            result = self.approver.request(req)
        except Exception as exc:
            self.audit.append("approval.decision", gate=gate.value, approved=False, approver="error", note=str(exc))
            raise ApprovalDenied(f"{gate.value}: approver failed ({exc})") from exc
        self.audit.append(
            "approval.decision", gate=gate.value, approved=result.approved, approver=result.approver, note=result.note
        )
        if not result.approved:
            raise ApprovalDenied(f"{gate.value} not approved by {result.approver}")
