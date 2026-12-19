"""Append-only, hash-chained, redacted audit log (JSON Lines).

Each entry carries `prev` (the previous entry's hash) and `hash` (SHA-256 over the
canonical entry). Editing, reordering, or deleting any entry breaks the chain.
Tail truncation is the one change the file alone can't reveal: anchor the head hash
externally when that matters (see SECURITY.md).

Writes are serialized with an exclusive flock and fsync'd. If a write fails, the
caller gets AuditError and must not act.
"""

from __future__ import annotations

import datetime as dt
import fcntl
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import AuditError
from .redact import redact

GENESIS = "0" * 64


def _canonical(entry: dict[str, Any]) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def _hash(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(_canonical(body)).hexdigest()


def _last_line(fd: int) -> bytes | None:
    size = os.fstat(fd).st_size
    if size == 0:
        return None
    chunk = min(size, 1 << 16)
    while True:
        data = os.pread(fd, chunk, size - chunk)
        lines = data.rstrip(b"\n").split(b"\n")
        if len(lines) > 1 or chunk == size:
            return lines[-1]
        chunk = min(size, chunk * 4)


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    entries: int
    head: str
    error: str | None = None


class AuditLog:
    def __init__(self, path: Path | str):
        self.path = Path(path)

    def append(self, event: str, **data: Any) -> dict[str, Any]:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
        except OSError as exc:
            raise AuditError(f"cannot open audit log {self.path}: {exc}") from exc
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            last = _last_line(fd)
            if last is None:
                seq, prev = 0, GENESIS
            else:
                prior = json.loads(last)
                seq, prev = prior["seq"] + 1, prior["hash"]
            entry: dict[str, Any] = {
                "seq": seq,
                "ts": dt.datetime.now(dt.UTC).isoformat(timespec="microseconds"),
                "event": event,
                "data": redact(data),
                "prev": prev,
            }
            entry["hash"] = _hash(entry)
            os.write(fd, _canonical(entry) + b"\n")
            os.fsync(fd)
            return entry
        except AuditError:
            raise
        except Exception as exc:
            raise AuditError(f"audit write failed: {exc}") from exc
        finally:
            os.close(fd)  # also releases the lock

    def verify(self) -> VerifyResult:
        return verify_log(self.path)


def verify_log(path: Path | str) -> VerifyResult:
    path = Path(path)
    if not path.exists():
        return VerifyResult(True, 0, GENESIS)
    prev, n = GENESIS, 0
    with path.open("rb") as fh:
        for lineno, line in enumerate(fh, start=1):
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                return VerifyResult(False, n, prev, f"line {lineno}: not JSON")
            if entry.get("seq") != n:
                return VerifyResult(False, n, prev, f"line {lineno}: expected seq {n}, got {entry.get('seq')}")
            if entry.get("prev") != prev:
                return VerifyResult(False, n, prev, f"line {lineno}: chain broken (prev hash mismatch)")
            if entry.get("hash") != _hash(entry):
                return VerifyResult(False, n, prev, f"line {lineno}: entry was modified (hash mismatch)")
            prev, n = entry["hash"], n + 1
    return VerifyResult(True, n, prev)
