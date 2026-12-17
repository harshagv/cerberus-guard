"""Loading an engagement: the only way to obtain an AuthorizedEngagement.

Every failure raises AuthorizationError. Nothing defaults to allow.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import ValidationError

from .errors import AuthorizationError
from .scope import ScopeManifest
from .signing import ScopeSignature, TrustedKey, TrustStore, verify_manifest

SCOPE_FILE = "scope.yaml"
SIGNATURE_FILE = "scope.sig"


@dataclass(frozen=True)
class AuthorizedEngagement:
    path: Path
    manifest: ScopeManifest
    signer: TrustedKey
    verified_at: dt.datetime

    @property
    def id(self) -> str:
        return self.manifest.engagement.id


def _read_yaml(path: Path, what: str) -> dict:
    if not path.is_file():
        raise AuthorizationError(f"{what} not found: {path}")
    try:
        data = yaml.safe_load(path.read_text())
    except yaml.YAMLError as exc:
        raise AuthorizationError(f"{what} is not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise AuthorizationError(f"{what} must be a YAML mapping")
    return data


def load_manifest(engagement_dir: Path) -> ScopeManifest:
    """Parse and schema-validate scope.yaml (no signature or window check)."""
    data = _read_yaml(engagement_dir / SCOPE_FILE, SCOPE_FILE)
    try:
        return ScopeManifest.model_validate(data)
    except ValidationError as exc:
        raise AuthorizationError(f"{SCOPE_FILE} failed validation:\n{exc}") from exc


def load_signature(engagement_dir: Path) -> ScopeSignature:
    data = _read_yaml(engagement_dir / SIGNATURE_FILE, f"{SIGNATURE_FILE} (the manifest is unsigned)")
    try:
        return ScopeSignature.model_validate(data)
    except ValidationError as exc:
        raise AuthorizationError(f"{SIGNATURE_FILE} failed validation:\n{exc}") from exc


def load_engagement(
    engagement_dir: Path | str,
    trust: TrustStore | None = None,
    now: dt.datetime | None = None,
) -> AuthorizedEngagement:
    path = Path(engagement_dir).resolve()
    if path.name.startswith("_"):
        raise AuthorizationError(f"{path.name} is a template, not an engagement; copy it first")
    manifest = load_manifest(path)
    if manifest.engagement.id != path.name:
        raise AuthorizationError(
            f"engagement.id {manifest.engagement.id!r} does not match folder name {path.name!r}"
        )
    signature = load_signature(path)
    signer = verify_manifest(manifest, signature, trust or TrustStore())
    now = now or dt.datetime.now(dt.UTC)
    w = manifest.window
    if now < w.not_before:
        raise AuthorizationError(f"engagement window has not opened (opens {w.not_before.isoformat()})")
    if now > w.not_after:
        raise AuthorizationError(f"engagement authorization expired at {w.not_after.isoformat()}")
    return AuthorizedEngagement(path=path, manifest=manifest, signer=signer, verified_at=now)
