import datetime as dt

import pytest

from conftest import fake_resolver, manifest

from cerberus_warden.governance.guard import Action, Approval, Impact, ScopeGuard


def guard(m=None, **kw):
    return ScopeGuard(m or manifest(), resolver=fake_resolver, **kw)


def act(target, technique="web.xss.reflected", impact=Impact.ACTIVE_SAFE):
    return Action(tool="http.request", target=target, technique=technique, impact=impact, team="finder")


# -- in scope ------------------------------------------------------------------------

@pytest.mark.parametrize("target,asset", [
    ("http://127.0.0.1:3000/", "web"),
    ("http://127.0.0.1:3000/login?next=/", "web"),
    ("http://api.range.test:8080/v1/users", "api"),
    ("http://api.range.test:8080/v1", "api"),
    ("https://app.corp.example.com/", "corp"),
    ("app.corp.example.com", "corp"),
    ("10.20.0.5", "dc-net"),
    ("db.internal-dns.example", "dc-net"),  # resolves inside an in-scope CIDR
    ("asset:aws-prod", "aws-prod"),
])
def test_in_scope(target, asset):
    d = guard().evaluate(act(target))
    assert d.allowed, d.reason
    assert d.asset.id == asset


def test_resolved_ips_returned_for_pinning():
    d = guard().evaluate(act("http://api.range.test:8080/v1/x"))
    assert d.resolved_ips == ("127.0.0.1",)


# -- out of scope --------------------------------------------------------------------

@pytest.mark.parametrize("target,reason", [
    ("http://127.0.0.1:3000/admin", "out of scope"),
    ("http://127.0.0.1:3000/admin/users", "out of scope"),
    ("http://127.0.0.1:3000/x/../admin", "out of scope"),
    ("http://127.0.0.1:3000/%2e%2e/admin", "out of scope"),
    ("http://127.0.0.1:3000/%252e%252e/admin", "out of scope"),
    ("https://payroll.corp.example.com/", "out of scope"),
    ("10.20.0.99", "out of scope"),
    ("printer-alias.corp.example.com", "out of scope"),  # name resolves to excluded IP
    ("http://api.range.test:8080/v2", "does not match"),  # path prefix
    ("http://api.range.test:8080/v1evil", "does not match"),
    ("http://api.range.test:9090/v1", "does not match"),  # port
    ("https://127.0.0.1:3000/", "does not match"),  # scheme
    ("https://corp.example.com/", "could not resolve"),
    ("https://example.org/", "could not resolve"),
    ("8.8.8.8", "does not match"),
    ("10.20.1.5", "does not match"),
    ("asset:nope", "unknown asset"),
    ("asset:web", "network asset"),
    ("file:///etc/passwd", "unparseable"),
    ("gopher://127.0.0.1:3000/", "unparseable"),
    ("", "unparseable"),
])
def test_out_of_scope(target, reason):
    d = guard().evaluate(act(target))
    assert not d.allowed
    assert reason in d.reason


def test_unresolvable_name_denied():
    d = guard().evaluate(act("https://missing.corp.example.com/"))
    assert not d.allowed and "could not resolve" in d.reason


def test_metadata_ip_denied_even_via_in_scope_domain():
    d = guard().evaluate(act("http://sneaky.corp.example.com/"))
    assert not d.allowed and "metadata" in d.reason


def test_live_asset_resolving_to_loopback_denied():
    d = guard().evaluate(act("http://loop.corp.example.com/"))
    assert not d.allowed and "loopback" in d.reason


def test_emulator_name_resolving_public_denied():
    m = manifest()
    d = ScopeGuard(m, resolver=lambda h: ["93.184.216.34"]).evaluate(act("http://api.range.test:8080/v1/"))
    assert not d.allowed and "non-local" in d.reason


def test_resolver_exception_fails_closed():
    def boom(_):
        raise RuntimeError("resolver down")
    d = ScopeGuard(manifest(), resolver=boom).evaluate(act("http://api.range.test:8080/v1/"))
    assert not d.allowed


def test_cloud_account_exclusion():
    m = manifest(assets__out_of_scope=[{"type": "cloud_account", "value": "123456789012", "reason": "prod freeze"}])
    d = guard(m).evaluate(act("asset:aws-prod", technique="cloud.iam.enum"))
    assert not d.allowed and "prod freeze" in d.reason


# -- techniques and modes --------------------------------------------------------------

@pytest.mark.parametrize("technique", ["dos", "dos.http-flood", "persistence.webshell", "exfiltration.dns", ""])
def test_prohibited_techniques_cannot_be_allowed(technique):
    m = manifest(techniques={"allowed": ["*"]}, mode="active-destructive")
    d = guard(m).evaluate(act("http://127.0.0.1:3000/", technique=technique))
    assert not d.allowed and "prohibited" in d.reason


def test_denied_technique_wins_over_allowed():
    d = guard().evaluate(act("http://127.0.0.1:3000/", technique="web.ssrf.metadata"))
    assert not d.allowed and "denied by scope" in d.reason


def test_technique_not_allowed():
    d = guard().evaluate(act("http://127.0.0.1:3000/", technique="k8s.escape"))
    assert not d.allowed and "not in the allowed list" in d.reason


@pytest.mark.parametrize("mode,impact,allowed", [
    ("passive", Impact.PASSIVE, True),
    ("passive", Impact.ACTIVE_SAFE, False),
    ("active-safe", Impact.ACTIVE_SAFE, True),
    ("active-safe", Impact.ACTIVE_DESTRUCTIVE, False),
    ("active-safe", Impact.UNKNOWN, False),  # unknown is treated as destructive
    ("active-destructive", Impact.ACTIVE_DESTRUCTIVE, True),
    ("active-destructive", Impact.UNKNOWN, True),
])
def test_mode_ceiling(mode, impact, allowed):
    d = guard(manifest(mode=mode)).evaluate(act("http://127.0.0.1:3000/", impact=impact))
    assert d.allowed is allowed


def test_window_rechecked_per_action():
    later = dt.datetime.now(dt.UTC) + dt.timedelta(days=30)
    d = guard(clock=lambda: later).evaluate(act("http://127.0.0.1:3000/"))
    assert not d.allowed and "window" in d.reason


# -- approvals -------------------------------------------------------------------------

def test_emulator_needs_no_approval():
    assert guard().evaluate(act("http://127.0.0.1:3000/")).approvals == ()


def test_live_needs_promotion():
    assert guard().evaluate(act("https://app.corp.example.com/")).approvals == (Approval.LIVE_PROMOTION,)


def test_destructive_and_unknown_need_approval():
    g = guard(manifest(mode="active-destructive"))
    assert g.evaluate(act("http://127.0.0.1:3000/", impact=Impact.ACTIVE_DESTRUCTIVE)).approvals == (Approval.DESTRUCTIVE,)
    assert g.evaluate(act("http://127.0.0.1:3000/", impact=Impact.UNKNOWN)).approvals == (Approval.UNCERTAIN_BLAST_RADIUS,)
    live = g.evaluate(act("https://app.corp.example.com/", impact=Impact.ACTIVE_DESTRUCTIVE))
    assert live.approvals == (Approval.LIVE_PROMOTION, Approval.DESTRUCTIVE)
