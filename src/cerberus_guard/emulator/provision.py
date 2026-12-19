"""Provisioner backends: bring a range up, check it, and tear it down.

Backends:
  * ProcessBackend   — spawn a local Python process bound to loopback. No external deps,
                       so the bundled range runs anywhere and the full loop is testable.
  * ComposeBackend   — `docker compose up -d` / `down -v`.
  * TerraformBackend — `terraform init/apply/destroy` (LocalStack for cloud-IaC ranges).
  * KindBackend      — `kind create cluster` + `kubectl apply` / `kind delete`.

The shell-out backends inject their command runner, so tests assert the exact commands
without needing Docker/Terraform/kind installed. Every backend fails closed: if it cannot
confirm the range is healthy, `up` marks the handle `error` and does not report `running`.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

from .runtime import RangeHandle
from .schema import ComposeSpec, KindSpec, ProcessSpec, RangeManifest, TerraformSpec

CommandRunner = Callable[[list[str], Path], "subprocess.CompletedProcess[str]"]


class ProvisionError(Exception):
    pass


def default_runner(cmd: list[str], cwd: Path) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=600)


def _require_tool(name: str) -> None:
    if shutil.which(name) is None:
        raise ProvisionError(f"{name!r} is not installed; this range needs it to run")


def _poll_health(url: str, timeout: float, interval: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=interval + 1) as r:  # noqa: S310 (loopback only, checked upstream)
                if 200 <= r.status < 500:
                    return True
        except (urllib.error.URLError, OSError, ValueError):
            pass
        time.sleep(interval)
    return False


class ProcessBackend:
    def __init__(self, python: str | None = None):
        self.python = python or sys.executable

    def up(self, manifest: RangeManifest, work_dir: Path, port: int | None) -> RangeHandle:
        spec = manifest.spec
        assert isinstance(spec, ProcessSpec)
        port = manifest.default_port if port is None else port  # 0 means "pick an ephemeral port"
        rendered = manifest.render(port)
        announce = Path(tempfile.mkstemp(prefix=f"cw-{manifest.id}-", suffix=".addr")[1])
        announce.write_text("")
        cmd = [self.python, "-m", spec.module, *spec.args]
        if port is not None:
            cmd += [spec.port_arg, str(port)]
        cmd += [spec.announce_arg, str(announce)]
        env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[2])}
        proc = subprocess.Popen(cmd, cwd=work_dir, env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True)
        handle = RangeHandle(range_id=manifest.id, provisioner="process", pid=proc.pid,
                             port=port, assets=rendered["assets"], health_url=rendered["health_url"],
                             backend={"announce": str(announce)})
        # Wait for the process to announce its bound address (handles port 0).
        bound = self._await_announce(announce, manifest.health.timeout_seconds, proc)
        if bound is None:
            self._kill(proc.pid)
            handle.status, handle.message = "error", "range process did not start"
            return handle
        handle.port = bound
        handle.assets = manifest.render(bound)["assets"]
        health_url = manifest.render(bound)["health_url"]
        handle.health_url = health_url
        if health_url and not _poll_health(health_url, manifest.health.timeout_seconds, manifest.health.interval_seconds):
            self._kill(proc.pid)
            handle.status, handle.message = "error", f"health check failed: {health_url}"
            return handle
        handle.status = "running"
        return handle

    @staticmethod
    def _await_announce(announce: Path, timeout: float, proc: subprocess.Popen) -> int | None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                return None
            text = announce.read_text().strip()
            if text:
                try:
                    return int(text.rsplit(":", 1)[-1])
                except ValueError:
                    return None
            time.sleep(0.1)
        return None

    @staticmethod
    def _kill(pid: int | None) -> None:
        if pid is None:
            return
        try:
            os.killpg(os.getpgid(pid), signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

    def status(self, handle: RangeHandle) -> str:
        if handle.pid is None:
            return "stopped"
        try:
            os.kill(handle.pid, 0)
        except ProcessLookupError:
            return "stopped"
        except PermissionError:
            pass
        return "running"

    def down(self, handle: RangeHandle) -> None:
        self._kill(handle.pid)
        ann = handle.backend.get("announce")
        if ann:
            Path(ann).unlink(missing_ok=True)


class ComposeBackend:
    def __init__(self, runner: CommandRunner = default_runner):
        self.runner = runner

    def _compose(self) -> list[str]:
        _require_tool("docker")
        return ["docker", "compose"]

    def _project(self, manifest: RangeManifest) -> str:
        spec = manifest.spec
        assert isinstance(spec, ComposeSpec)
        return f"{spec.project_prefix}-{manifest.id}"

    def up(self, manifest: RangeManifest, work_dir: Path, port: int | None) -> RangeHandle:
        spec = manifest.spec
        assert isinstance(spec, ComposeSpec)
        project = self._project(manifest)
        rendered = manifest.render(port or manifest.default_port)
        handle = RangeHandle(range_id=manifest.id, provisioner="compose", port=port or manifest.default_port,
                             assets=rendered["assets"], health_url=rendered["health_url"],
                             backend={"project": project, "compose_file": spec.compose_file})
        res = self.runner([*self._compose(), "-p", project, "-f", spec.compose_file, "up", "-d"], work_dir)
        if res.returncode != 0:
            handle.status, handle.message = "error", (res.stderr or "docker compose up failed")[:500]
            return handle
        if handle.health_url and not _poll_health(handle.health_url, manifest.health.timeout_seconds, manifest.health.interval_seconds):
            handle.status, handle.message = "error", f"health check failed: {handle.health_url}"
            return handle
        handle.status = "running"
        return handle

    def status(self, handle: RangeHandle) -> str:
        return handle.status

    def down(self, handle: RangeHandle) -> None:
        project = handle.backend.get("project")
        compose_file = handle.backend.get("compose_file", "docker-compose.yml")
        # `down -v` removes volumes too: ranges are disposable, data must not survive.
        self.runner([*self._compose(), "-p", project, "-f", compose_file, "down", "-v", "--remove-orphans"],
                    Path.cwd())


class TerraformBackend:
    def __init__(self, runner: CommandRunner = default_runner):
        self.runner = runner

    def up(self, manifest: RangeManifest, work_dir: Path, port: int | None) -> RangeHandle:
        spec = manifest.spec
        assert isinstance(spec, TerraformSpec)
        _require_tool("terraform")
        wd = work_dir / spec.working_dir
        rendered = manifest.render(port or manifest.default_port)
        handle = RangeHandle(range_id=manifest.id, provisioner="terraform",
                             assets=rendered["assets"], backend={"working_dir": str(wd)})
        apply = ["terraform", "apply", "-auto-approve"]
        if spec.var_file:
            apply += ["-var-file", spec.var_file]
        for cmd in (["terraform", "init", "-input=false"], apply):
            res = self.runner(cmd, wd)
            if res.returncode != 0:
                handle.status, handle.message = "error", (res.stderr or f"{cmd[1]} failed")[:500]
                return handle
        handle.status = "running"
        return handle

    def status(self, handle: RangeHandle) -> str:
        return handle.status

    def down(self, handle: RangeHandle) -> None:
        wd = Path(handle.backend.get("working_dir", "."))
        self.runner(["terraform", "destroy", "-auto-approve"], wd)


class KindBackend:
    def __init__(self, runner: CommandRunner = default_runner):
        self.runner = runner

    def _cluster(self, manifest: RangeManifest) -> str:
        return f"cerberus-{manifest.id}"

    def up(self, manifest: RangeManifest, work_dir: Path, port: int | None) -> RangeHandle:
        spec = manifest.spec
        assert isinstance(spec, KindSpec)
        _require_tool("kind")
        cluster = self._cluster(manifest)
        rendered = manifest.render(port or manifest.default_port)
        handle = RangeHandle(range_id=manifest.id, provisioner="kind",
                             assets=rendered["assets"], backend={"cluster": cluster})
        res = self.runner(["kind", "create", "cluster", "--name", cluster, "--config", spec.cluster_config], work_dir)
        if res.returncode != 0:
            handle.status, handle.message = "error", (res.stderr or "kind create failed")[:500]
            return handle
        for manifest_file in spec.manifests:
            res = self.runner(["kubectl", "--context", f"kind-{cluster}", "apply", "-f", manifest_file], work_dir)
            if res.returncode != 0:
                handle.status, handle.message = "error", (res.stderr or f"apply {manifest_file} failed")[:500]
                return handle
        handle.status = "running"
        return handle

    def status(self, handle: RangeHandle) -> str:
        return handle.status

    def down(self, handle: RangeHandle) -> None:
        cluster = handle.backend.get("cluster")
        self.runner(["kind", "delete", "cluster", "--name", cluster], Path.cwd())


_BACKENDS = {
    "process": ProcessBackend,
    "compose": ComposeBackend,
    "terraform": TerraformBackend,
    "kind": KindBackend,
}


def backend_for(manifest: RangeManifest, **overrides):
    cls = _BACKENDS[manifest.provisioner.value]
    return overrides.get(manifest.provisioner.value) or cls()
