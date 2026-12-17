"""Ed25519 signatures on scope manifests, and the operator's trust store.

Trust lives outside the repository in $CW_HOME (default ~/.config/cerberus-warden):

    $CW_HOME/keys/<key_id>.key          private key (PEM, 0600) - only on the signer's machine
    $CW_HOME/trusted_authorizers.yaml   key_id -> {public_key, owner_email}

A signature is accepted only if its key is trusted AND registered to the manifest's
authorization.owner.email, so nobody can sign on someone else's behalf.
"""

from __future__ import annotations

import base64
import datetime as dt
import os
import re
from dataclasses import dataclass
from pathlib import Path

import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field

from .errors import AuthorizationError
from .scope import ScopeManifest

# Domain separation: a scope signature can never be replayed as some other signed message.
SIGNING_CONTEXT = b"cerberus-warden/scope-signature/v1\n"
KEY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def cw_home() -> Path:
    return Path(os.environ.get("CW_HOME") or Path.home() / ".config" / "cerberus-warden")


class ScopeSignature(BaseModel):
    """Contents of engagements/<id>/scope.sig."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    algorithm: str = Field(pattern=r"^ed25519$")
    key_id: str = Field(pattern=KEY_ID.pattern)
    signed_at: dt.datetime
    value: str = Field(min_length=80, max_length=100)  # base64 of a 64-byte signature


@dataclass(frozen=True)
class TrustedKey:
    key_id: str
    owner_email: str
    public_key: Ed25519PublicKey


class TrustStore:
    def __init__(self, path: Path | None = None):
        self.path = path or cw_home() / "trusted_authorizers.yaml"

    def _read(self) -> dict:
        if not self.path.exists():
            return {}
        data = yaml.safe_load(self.path.read_text()) or {}
        if not isinstance(data, dict):
            raise AuthorizationError(f"trust store {self.path} is malformed")
        return data

    def get(self, key_id: str) -> TrustedKey | None:
        entry = self._read().get(key_id)
        if not isinstance(entry, dict):
            return None
        try:
            raw = base64.b64decode(entry["public_key"], validate=True)
            return TrustedKey(key_id, str(entry["owner_email"]).lower(), Ed25519PublicKey.from_public_bytes(raw))
        except Exception as exc:  # malformed entry = untrusted
            raise AuthorizationError(f"trust store entry {key_id!r} is malformed: {exc}") from exc

    def add(self, key_id: str, public_key_b64: str, owner_email: str) -> None:
        if not KEY_ID.match(key_id):
            raise ValueError(f"invalid key id: {key_id!r}")
        Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64, validate=True))
        data = self._read()
        data[key_id] = {"public_key": public_key_b64, "owner_email": owner_email.lower()}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(yaml.safe_dump(data, sort_keys=True))
        os.chmod(tmp, 0o600)
        tmp.replace(self.path)


def public_key_b64(key: Ed25519PrivateKey | Ed25519PublicKey) -> str:
    pub = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def generate_key(key_id: str, home: Path | None = None) -> tuple[Path, str]:
    """Create a private key at $CW_HOME/keys/<key_id>.key. Returns (path, public key b64)."""
    if not KEY_ID.match(key_id):
        raise ValueError(f"invalid key id: {key_id!r}")
    keys_dir = (home or cw_home()) / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(keys_dir, 0o700)
    path = keys_dir / f"{key_id}.key"
    if path.exists():
        raise FileExistsError(f"{path} already exists; refusing to overwrite a signing key")
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    return path, public_key_b64(key)


def load_private_key(key_id: str, home: Path | None = None) -> Ed25519PrivateKey:
    path = (home or cw_home()) / "keys" / f"{key_id}.key"
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise AuthorizationError(f"{path} is not an Ed25519 key")
    return key


def sign_manifest(manifest: ScopeManifest, key: Ed25519PrivateKey, key_id: str) -> ScopeSignature:
    sig = key.sign(SIGNING_CONTEXT + manifest.canonical_bytes())
    return ScopeSignature(
        algorithm="ed25519",
        key_id=key_id,
        signed_at=dt.datetime.now(dt.UTC).replace(microsecond=0),
        value=base64.b64encode(sig).decode(),
    )


def verify_manifest(manifest: ScopeManifest, signature: ScopeSignature, trust: TrustStore) -> TrustedKey:
    """Raise AuthorizationError unless the signature is valid, trusted, and the owner's."""
    trusted = trust.get(signature.key_id)
    if trusted is None:
        raise AuthorizationError(f"signing key {signature.key_id!r} is not in the trust store ({trust.path})")
    if trusted.owner_email != manifest.authorization.owner.email.lower():
        raise AuthorizationError(
            f"key {signature.key_id!r} belongs to {trusted.owner_email}, "
            f"not the authorizing owner {manifest.authorization.owner.email}"
        )
    try:
        raw = base64.b64decode(signature.value, validate=True)
        trusted.public_key.verify(raw, SIGNING_CONTEXT + manifest.canonical_bytes())
    except (InvalidSignature, ValueError) as exc:
        raise AuthorizationError("scope signature is invalid: the manifest changed after signing") from exc
    return trusted
