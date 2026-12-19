"""Load range manifests from the on-disk library (`emulator/<id>/range.yaml`)."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from .schema import RangeManifest

LIBRARY_ROOT = Path(__file__).resolve().parents[3] / "emulator"
MANIFEST_NAME = "range.yaml"


class RangeLoadError(Exception):
    pass


def load_manifest(path: Path | str) -> RangeManifest:
    path = Path(path)
    if path.is_dir():
        path = path / MANIFEST_NAME
    if not path.is_file():
        raise RangeLoadError(f"range manifest not found: {path}")
    try:
        data = yaml.safe_load(path.read_text())
        return RangeManifest.model_validate(data)
    except (yaml.YAMLError, ValidationError) as exc:
        raise RangeLoadError(f"{path}: {exc}") from exc


def manifest_dir(range_id: str, root: Path | str | None = None) -> Path:
    return Path(root or LIBRARY_ROOT) / range_id


def load_range(range_id: str, root: Path | str | None = None) -> tuple[RangeManifest, Path]:
    """Return (manifest, the directory it lives in — used as the provisioner's working dir)."""
    d = manifest_dir(range_id, root)
    return load_manifest(d), d


def discover(root: Path | str | None = None) -> list[RangeManifest]:
    base = Path(root or LIBRARY_ROOT)
    found: list[RangeManifest] = []
    for manifest in sorted(base.glob(f"*/{MANIFEST_NAME}")):
        found.append(load_manifest(manifest))
    return found
