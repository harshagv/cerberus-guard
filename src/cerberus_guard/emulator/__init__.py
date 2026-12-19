"""Disposable emulator ranges: schema, loader, provisioner backends, and the manager.

Every range exposes only loopback/private addresses (enforced in schema.py), so the finder
team's default blast radius is zero.
"""

from .manager import down, running, status, up
from .ranges import LIBRARY_ROOT, RangeLoadError, discover, load_manifest, load_range
from .runtime import RangeHandle, list_handles, load_handle
from .schema import RangeManifest

__all__ = [
    "LIBRARY_ROOT", "RangeHandle", "RangeLoadError", "RangeManifest", "discover", "down",
    "list_handles", "load_handle", "load_manifest", "load_range", "running", "status", "up",
]
