"""One-command stand-up / tear-down, tying manifest → backend → persisted handle."""

from __future__ import annotations

from pathlib import Path

from .provision import backend_for
from .ranges import load_range
from .runtime import RangeHandle, list_handles, load_handle
from .schema import RangeManifest


def up(range_id: str, *, port: int | None = None, library_root: Path | str | None = None,
       runtime_root: Path | str | None = None, **backend_overrides) -> RangeHandle:
    existing = load_handle(range_id, runtime_root)
    if existing and existing.status == "running":
        backend = _backend(existing.provisioner, backend_overrides)
        if backend.status(existing) == "running":
            return existing
        existing.delete(runtime_root)
    manifest, work_dir = load_range(range_id, library_root)
    backend = backend_for(manifest, **backend_overrides)
    handle = backend.up(manifest, work_dir, port)
    handle.save(runtime_root)
    return handle


def down(range_id: str, *, runtime_root: Path | str | None = None, **backend_overrides) -> bool:
    handle = load_handle(range_id, runtime_root)
    if handle is None:
        return False
    backend = _backend(handle.provisioner, backend_overrides)
    backend.down(handle)
    handle.delete(runtime_root)
    return True


def status(range_id: str, *, runtime_root: Path | str | None = None, **backend_overrides) -> RangeHandle | None:
    handle = load_handle(range_id, runtime_root)
    if handle is None:
        return None
    backend = _backend(handle.provisioner, backend_overrides)
    live = backend.status(handle)
    if live != handle.status:
        handle.status = live
        handle.save(runtime_root)
    return handle


def running(runtime_root: Path | str | None = None) -> list[RangeHandle]:
    return list_handles(runtime_root)


def _backend(provisioner: str, overrides: dict):
    from .provision import _BACKENDS
    return overrides.get(provisioner) or _BACKENDS[provisioner]()
