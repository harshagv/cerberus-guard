"""Exceptions raised by the control plane. Every one of them means: do not act."""


class CerberusError(Exception):
    """Base class for all control-plane refusals."""


class AuthorizationError(CerberusError):
    """Scope manifest missing, invalid, unsigned, untrusted, or outside its window."""


class ScopeViolation(CerberusError):
    """An action targets something the signed scope does not allow."""


class KillSwitchEngaged(CerberusError):
    """The kill switch is engaged; all teams must halt."""


class ApprovalDenied(CerberusError):
    """A required human approval was not granted."""


class AuditError(CerberusError):
    """The audit log could not be written or failed verification."""


class BudgetExceeded(CerberusError):
    """A rate, concurrency, or total-request limit would be exceeded."""
