import pytest
from pydantic import ValidationError

from conftest import manifest, manifest_dict

from cerberus_warden.governance.scope import ScopeManifest


def test_valid_manifest():
    m = manifest()
    assert m.engagement.id == "demo"
    assert m.asset("corp").value == "*.corp.example.com"


def test_unknown_keys_rejected():
    d = manifest_dict()
    d["assets"]["in_scope"][0]["enviroment_typo"] = "x"
    with pytest.raises(ValidationError):
        ScopeManifest.model_validate(d)


def test_top_level_unknown_key_rejected():
    d = manifest_dict()
    d["allow_everything"] = True
    with pytest.raises(ValidationError):
        ScopeManifest.model_validate(d)


@pytest.mark.parametrize("field,value", [
    ("data_handling", {"redact_pii": False}),
    ("data_handling", {"allow_real_data_exfiltration": True}),
])
def test_data_handling_constants(field, value):
    with pytest.raises(ValidationError):
        manifest(**{field: value})


def test_window_must_be_ordered():
    with pytest.raises(ValidationError):
        manifest(window={"not_before": "2027-01-02T00:00:00Z", "not_after": "2027-01-01T00:00:00Z"})


def test_window_must_be_timezone_aware():
    with pytest.raises(ValidationError):
        manifest(window={"not_before": "2027-01-01T00:00:00", "not_after": "2027-01-02T00:00:00"})


def test_window_max_length():
    with pytest.raises(ValidationError):
        manifest(window={"not_before": "2027-01-01T00:00:00Z", "not_after": "2028-06-01T00:00:00Z"})


@pytest.mark.parametrize("asset", [
    {"id": "x", "type": "url", "value": "http://example.com/", "environment": "emulator"},
    {"id": "x", "type": "ip", "value": "8.8.8.8", "environment": "emulator"},
    {"id": "x", "type": "ip", "value": "169.254.169.254", "environment": "emulator"},
    {"id": "x", "type": "cidr", "value": "10.0.0.0/8", "environment": "emulator"},  # too broad anyway
    {"id": "x", "type": "domain", "value": "*.example.com", "environment": "emulator"},
])
def test_emulator_assets_must_be_local(asset):
    d = manifest_dict()
    d["assets"]["in_scope"] = [asset]
    with pytest.raises(ValidationError):
        ScopeManifest.model_validate(d)


@pytest.mark.parametrize("asset", [
    {"id": "x", "type": "url", "value": "http://user:pw@127.0.0.1/", "environment": "emulator"},
    {"id": "x", "type": "url", "value": "ftp://127.0.0.1/", "environment": "emulator"},
    {"id": "x", "type": "url", "value": "http://127.0.0.1/?a=1", "environment": "emulator"},
    {"id": "x", "type": "cidr", "value": "0.0.0.0/0", "environment": "live"},
    {"id": "x", "type": "cidr", "value": "10.0.0.1/24", "environment": "live"},  # host bits set
    {"id": "x", "type": "host", "value": "bad host", "environment": "live"},
    {"id": "x", "type": "host", "value": "пример.example", "environment": "live"},
    {"id": "X Upper", "type": "ip", "value": "10.1.1.1", "environment": "live"},
    {"id": "x", "type": "cloud_account", "value": "has space", "environment": "live"},
])
def test_malformed_assets_rejected(asset):
    d = manifest_dict()
    d["assets"]["in_scope"] = [asset]
    with pytest.raises(ValidationError):
        ScopeManifest.model_validate(d)


def test_duplicate_asset_ids_rejected():
    d = manifest_dict()
    d["assets"]["in_scope"].append(dict(d["assets"]["in_scope"][0]))
    with pytest.raises(ValidationError):
        ScopeManifest.model_validate(d)


def test_hostnames_normalized():
    d = manifest_dict()
    d["assets"]["in_scope"] = [{"id": "h", "type": "host", "value": "App.Corp.Example.COM.", "environment": "live"}]
    assert ScopeManifest.model_validate(d).assets.in_scope[0].value == "app.corp.example.com"


def test_canonical_bytes_ignore_formatting():
    a = manifest()
    d = manifest_dict()
    d["assets"]["in_scope"][2]["value"] = "*.CORP.example.com"
    assert a.canonical_bytes() == ScopeManifest.model_validate(d).canonical_bytes()


def test_needs_at_least_one_asset_and_technique():
    with pytest.raises(ValidationError):
        manifest(assets={"in_scope": []})
    with pytest.raises(ValidationError):
        manifest(techniques={"allowed": []})
