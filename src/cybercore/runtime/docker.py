"""Hardened, opt-in Docker sandbox backend with strict isolation and zero docker.sock mounts."""

from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator, model_validator

from cybercore.domain.models import ExecutionResult

_FORBIDDEN_MOUNT_TOKENS = ("docker.sock", "docker.pipe", "docker_engine", "/var/run/docker")
_FORBIDDEN_USERS = {"0", "0:0", "root", "root:root"}


class SandboxConfig(BaseModel):
    """Hardened container isolation contract for worker execution."""

    image: str = "ghcr.io/thanhnguyxnorg/cybercore-worker:0.0.1"
    user: str = "65532:65532"
    read_only_rootfs: bool = True
    tmpfs_mounts: list[str] = Field(
        default_factory=lambda: ["/tmp:rw,noexec,nosuid,nodev,size=64m"]  # noqa: S108  # nosec B108
    )
    cap_drop: list[str] = Field(default_factory=lambda: ["ALL"])
    no_new_privileges: bool = True
    cpus: float = Field(default=1.0, ge=0.1, le=16.0)
    memory_limit: str = "512m"
    pids_limit: int = Field(default=128, ge=16, le=4096)
    network_mode: Literal["none", "internal_proxy"] = "none"
    internal_network: str | None = None
    proxy_url: str | None = None
    extra_mounts: list[str] = Field(default_factory=list)
    docker_binary: str = "docker"

    @field_validator("user")
    @classmethod
    def _reject_root_user(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not cleaned or cleaned in _FORBIDDEN_USERS or cleaned.startswith("0:"):
            raise ValueError(
                "Worker container must run as a non-root UID:GID (e.g. '65532:65532')."
            )
        return value.strip()

    @field_validator("extra_mounts")
    @classmethod
    def _reject_docker_socket(cls, mounts: list[str]) -> list[str]:
        for mount in mounts:
            low = mount.lower()
            for token in _FORBIDDEN_MOUNT_TOKENS:
                if token in low:
                    raise ValueError(
                        f"Mounting Docker control socket is strictly forbidden: {mount!r}"
                    )
        return mounts

    @model_validator(mode="after")
    def _validate_network_contract(self) -> SandboxConfig:
        if self.network_mode == "internal_proxy":
            if not self.internal_network:
                raise ValueError("network_mode='internal_proxy' requires internal_network.")
            if not self.proxy_url:
                raise ValueError("network_mode='internal_proxy' requires proxy_url.")
        return self


def build_docker_run_args(
    config: SandboxConfig,
    command: list[str],
    *,
    container_name: str | None = None,
) -> list[str]:
    """Construct a safe, hardened ``docker run`` argv list without invoking a shell."""
    if not command:
        raise ValueError("command must be a non-empty list of strings")

    name = container_name or f"cybercore-{uuid4().hex[:12]}"
    args = [
        config.docker_binary,
        "run",
        "--rm",
        "--name",
        name,
        "--user",
        config.user,
        "--cpus",
        str(config.cpus),
        "--memory",
        config.memory_limit,
        "--pids-limit",
        str(config.pids_limit),
        "--env",
        "HOME=/tmp",
    ]
    if config.read_only_rootfs:
        args.append("--read-only")
    for cap in config.cap_drop:
        args.extend(["--cap-drop", cap])
    if config.no_new_privileges:
        args.extend(["--security-opt", "no-new-privileges:true"])
    for tmpfs in config.tmpfs_mounts:
        args.extend(["--tmpfs", tmpfs])
    for mount in config.extra_mounts:
        args.extend(["--volume", mount])

    if config.network_mode == "none":
        args.extend(["--network", "none"])
    else:
        assert config.internal_network is not None
        assert config.proxy_url is not None
        args.extend(["--network", config.internal_network])
        args.extend(["--env", f"HTTP_PROXY={config.proxy_url}"])
        args.extend(["--env", f"HTTPS_PROXY={config.proxy_url}"])
        args.extend(["--env", f"ALL_PROXY={config.proxy_url}"])

    args.append(config.image)
    args.extend(command)
    return args


def is_internal_network(name: str, *, docker_binary: str = "docker") -> bool:
    """Return ``True`` only if ``name`` exists and Docker reports ``Internal=true``."""
    inspect = subprocess.run(  # noqa: S603
        [docker_binary, "network", "inspect", name, "--format", "{{.Internal}}"],
        capture_output=True,
        check=False,
    )
    if inspect.returncode != 0:
        return False
    return inspect.stdout.decode("utf-8", errors="replace").strip().lower() == "true"


def ensure_internal_network(name: str, *, docker_binary: str = "docker") -> bool:
    """Ensure a Docker network exists AND is truly ``Internal=true`` (no direct egress)."""
    inspect = subprocess.run(  # noqa: S603
        [docker_binary, "network", "inspect", name, "--format", "{{.Internal}}"],
        capture_output=True,
        check=False,
    )
    if inspect.returncode == 0:
        return inspect.stdout.decode("utf-8", errors="replace").strip().lower() == "true"
    create = subprocess.run(  # noqa: S603
        [docker_binary, "network", "create", "--internal", name],
        capture_output=True,
        check=False,
    )
    return create.returncode == 0


class DockerSandboxBackend:
    """Opt-in ExecutionBackend running commands inside a hardened Docker container."""

    def __init__(self, config: SandboxConfig | None = None) -> None:
        self.config = config or SandboxConfig()

    def probe_daemon(self) -> dict[str, object]:
        """Check whether Docker CLI and daemon are reachable on Windows/Linux/Kali."""
        binary = shutil.which(self.config.docker_binary)
        if binary is None:
            return {
                "available": False,
                "reason": f"'{self.config.docker_binary}' CLI not found on PATH.",
                "remediation": (
                    "Install Docker Desktop (Windows/WSL2) or Docker Engine (Linux/Kali)."
                ),
            }
        try:
            proc = subprocess.run(  # noqa: S603
                [binary, "info", "--format", "{{.OSType}} {{.ServerVersion}}"],
                capture_output=True,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {
                "available": False,
                "reason": f"Failed to run Docker CLI: {exc}",
                "remediation": "Start Docker Desktop / Docker Engine and retry.",
            }
        if proc.returncode != 0:
            return {
                "available": False,
                "binary_path": binary,
                "reason": proc.stderr.decode("utf-8", errors="replace").strip()
                or "Docker daemon is not running.",
                "remediation": (
                    "Start Docker Desktop (WSL2 backend) or `sudo systemctl start docker`."
                ),
            }
        return {
            "available": True,
            "binary_path": binary,
            "info": proc.stdout.decode("utf-8", errors="replace").strip(),
        }

    def execute(
        self,
        command: list[str],
        *,
        timeout_seconds: int = 120,
        cwd: Path | None = None,
    ) -> ExecutionResult:
        del cwd  # Worker executes inside the isolated container filesystem.
        # Fail closed before launching if internal_proxy points at a non-internal network.
        if self.config.network_mode == "internal_proxy":
            net = self.config.internal_network
            if not net or not is_internal_network(net, docker_binary=self.config.docker_binary):
                return ExecutionResult(
                    exit_code=1,
                    stdout="",
                    stderr=(
                        f"Refusing to start container: Docker network '{net}' does not exist "
                        "or is not configured with Internal=true."
                    ),
                    duration_ms=0,
                    command=[],
                )
        container_name = f"cybercore-{uuid4().hex[:12]}"
        argv = build_docker_run_args(self.config, command, container_name=container_name)
        start = time.monotonic()
        timed_out = False

        try:
            proc = subprocess.run(  # noqa: S603
                argv,
                capture_output=True,
                stdin=subprocess.DEVNULL,
                shell=False,
                timeout=timeout_seconds,
                check=False,
            )
            stdout = proc.stdout.decode("utf-8", errors="replace")
            stderr = proc.stderr.decode("utf-8", errors="replace")
            exit_code = int(proc.returncode)
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            subprocess.run(  # noqa: S603
                [self.config.docker_binary, "rm", "-f", container_name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            raw_out = exc.stdout or b""
            raw_err = exc.stderr or b""
            stdout = (
                raw_out.decode("utf-8", errors="replace") if isinstance(raw_out, bytes) else raw_out
            )
            stderr = (
                raw_err.decode("utf-8", errors="replace") if isinstance(raw_err, bytes) else raw_err
            )
            exit_code = -1

        duration_ms = int((time.monotonic() - start) * 1000)
        return ExecutionResult(
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            duration_ms=duration_ms,
            timed_out=timed_out,
            command=argv,
        )
