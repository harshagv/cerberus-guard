import datetime as dt

import pytest
import yaml

from conftest import OWNER, manifest_dict

from cerberus_warden.governance.engagement import load_engagement
from cerberus_warden.governance.errors import AuthorizationError
from cerberus_warden.governance.signing import TrustStore, generate_key, load_private_key, sign_manifest
from cerberus_warden.governance.scope import ScopeManifest


def test_signed_engagement_loads(make_engagement):
    e = load_engagement(make_engagement())
    assert e.id == "demo"
    assert e.signer.owner_email == OWNER


def test_missing_scope_halts(tmp_path, signer):
    d = tmp_path / "engagements" / "demo"
    d.mkdir(parents=True)
    with pytest.raises(AuthorizationError, match="scope.yaml not found"):
        load_engagement(d)


def test_unsigned_halts(make_engagement):
    with pytest.raises(AuthorizationError, match="unsigned"):
        load_engagement(make_engagement(sign=False))


def test_tampered_scope_halts(make_engagement):
    path = make_engagement()
    data = yaml.safe_load((path / "scope.yaml").read_text())
    data["assets"]["in_scope"].append({"id": "extra", "type": "domain", "value": "*.victim.example", "environment": "live"})
    (path / "scope.yaml").write_text(yaml.safe_dump(data))
    with pytest.raises(AuthorizationError, match="changed after signing"):
        load_engagement(path)


def test_comment_only_edit_keeps_signature(make_engagement):
    path = make_engagement()
    (path / "scope.yaml").write_text("# reviewed by legal\n" + (path / "scope.yaml").read_text())
    load_engagement(path)


def test_untrusted_key_halts(make_engagement, isolated_home):
    path = make_engagement(sign=False)
    generate_key("rogue")
    m = ScopeManifest.model_validate(yaml.safe_load((path / "scope.yaml").read_text()))
    sig = sign_manifest(m, load_private_key("rogue"), "rogue")
    (path / "scope.sig").write_text(yaml.safe_dump(sig.model_dump(mode="json")))
    with pytest.raises(AuthorizationError, match="not in the trust store"):
        load_engagement(path)


def test_key_of_someone_else_halts(make_engagement):
    """A trusted key may only sign for its registered owner."""
    _, pub = generate_key("other")
    TrustStore().add("other", pub, "someone.else@example.com")
    path = make_engagement(sign=False)
    m = ScopeManifest.model_validate(yaml.safe_load((path / "scope.yaml").read_text()))
    sig = sign_manifest(m, load_private_key("other"), "other")
    (path / "scope.sig").write_text(yaml.safe_dump(sig.model_dump(mode="json")))
    with pytest.raises(AuthorizationError, match="not the authorizing owner"):
        load_engagement(path)


def test_expired_window_halts(make_engagement):
    d = manifest_dict(window={"not_before": "2026-01-01T00:00:00Z", "not_after": "2026-02-01T00:00:00Z"})
    with pytest.raises(AuthorizationError, match="expired"):
        load_engagement(make_engagement(d))


def test_future_window_halts(make_engagement):
    now = dt.datetime.now(dt.UTC)
    d = manifest_dict(window={"not_before": (now + dt.timedelta(days=2)).isoformat(),
                              "not_after": (now + dt.timedelta(days=3)).isoformat()})
    with pytest.raises(AuthorizationError, match="not opened"):
        load_engagement(make_engagement(d))


def test_id_must_match_folder(make_engagement):
    with pytest.raises(AuthorizationError, match="does not match folder"):
        load_engagement(make_engagement(name="other-name"))


def test_template_never_runs(tmp_path, signer):
    d = tmp_path / "_template"
    d.mkdir()
    with pytest.raises(AuthorizationError, match="template"):
        load_engagement(d)


@pytest.mark.parametrize("content", ["", "- just\n- a list\n", "key: [unclosed", "!!python/object:os.system {}"])
def test_garbage_scope_halts(make_engagement, content):
    path = make_engagement()
    (path / "scope.yaml").write_text(content)
    with pytest.raises(AuthorizationError):
        load_engagement(path)


def test_signing_key_not_overwritten(isolated_home):
    generate_key("k1")
    with pytest.raises(FileExistsError):
        generate_key("k1")


def test_private_key_permissions(isolated_home):
    path, _ = generate_key("k2")
    assert path.stat().st_mode & 0o777 == 0o600
