import subprocess
from pathlib import Path

import pytest
from pydantic import ValidationError

from cybercore.core.config import CyberCoreSettings
from cybercore.core.service import CyberCoreService
from cybercore.domain.models import ErrorCode
from cybercore.runtime.docker import (
    DockerSandboxBackend,
    SandboxConfig,
    build_docker_run_args,
    ensure_internal_network,
)
from cybercore.runtime.local import LocalProcessBackend


def test_sandbox_config_hardened_defaults_and_args() -> None:
    cfg = SandboxConfig()
    argv = build_docker_run_args(cfg, ["echo", "ok"], container_name="cybercore-test")
    assert argv[:5] == ["docker", "run", "--rm", "--name", "cybercore-test"]
    assert "--read-only" in argv
    assert "--user" in argv and "65532:65532" in argv
    assert "--cap-drop" in argv and "ALL" in argv
    assert "no-new-privileges:true" in argv
    assert "--cpus" in argv
    assert "--memory" in argv and "512m" in argv
    assert "--pids-limit" in argv and "128" in argv
    assert "--network" in argv and "none" in argv
    assert "HOME=/tmp" in argv


@pytest.mark.parametrize("bad_user", ["0", "0:0", "root", "root:root"])
def test_sandbox_config_rejects_root_user(bad_user: str) -> None:
    with pytest.raises(ValidationError, match="non-root"):
        SandboxConfig(user=bad_user)


@pytest.mark.parametrize(
    "bad_mount",
    [
        "/var/run/docker.sock:/var/run/docker.sock",
        "/tmp/docker.sock:/sock",
        "//./pipe/docker_engine://./pipe/docker_engine",
    ],
)
def test_sandbox_config_rejects_docker_socket_mounts(bad_mount: str) -> None:
    with pytest.raises(ValidationError, match="forbidden"):
        SandboxConfig(extra_mounts=[bad_mount])


def test_sandbox_config_internal_proxy_requires_network_and_url() -> None:
    with pytest.raises(ValidationError, match="internal_network"):
        SandboxConfig(network_mode="internal_proxy", proxy_url="http://proxy:8080")
    with pytest.raises(ValidationError, match="proxy_url"):
        SandboxConfig(network_mode="internal_proxy", internal_network="cybercore-int")

    cfg = SandboxConfig(
        network_mode="internal_proxy",
        internal_network="cybercore-int",
        proxy_url="http://cybercore-proxy:8080",
    )
    argv = build_docker_run_args(cfg, ["python", "-V"])
    assert "cybercore-int" in argv
    assert "HTTP_PROXY=http://cybercore-proxy:8080" in argv
    assert "HTTPS_PROXY=http://cybercore-proxy:8080" in argv
    assert "ALL_PROXY=http://cybercore-proxy:8080" in argv


def test_docker_backend_cleans_up_container_on_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        calls.append(cmd)
        if len(calls) == 1:
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=1, output=b"partial")
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setattr(subprocess, "run", fake_run)
    backend = DockerSandboxBackend(SandboxConfig())
    result = backend.execute(["sleep", "30"], timeout_seconds=1)
    assert result.timed_out is True
    assert result.exit_code == -1
    assert result.stdout == "partial"
    assert len(calls) == 2
    assert calls[1][:3] == ["docker", "rm", "-f"]


def test_service_defaults_to_local_and_opts_into_docker(tmp_path: Path) -> None:
    local_svc = CyberCoreService(settings=CyberCoreSettings(state_dir=tmp_path / "local"))
    assert isinstance(local_svc.backend, LocalProcessBackend)
    assert local_svc.health_check()["backend"] == "local"

    docker_svc = CyberCoreService(
        settings=CyberCoreSettings(state_dir=tmp_path / "docker", backend="docker")
    )
    assert isinstance(docker_svc.backend, DockerSandboxBackend)
    assert docker_svc.health_check()["backend"] == "docker"


def test_ensure_internal_network_rejects_non_internal_existing_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_non_internal(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(cmd, 0, b"false\n", b"")

    monkeypatch.setattr(subprocess, "run", fake_non_internal)
    assert ensure_internal_network("bridge-like") is False

    def fake_internal(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(cmd, 0, b"true\n", b"")

    monkeypatch.setattr(subprocess, "run", fake_internal)
    assert ensure_internal_network("cybercore-int") is True


def test_docker_backend_refuses_host_in_process_http_probe(tmp_path: Path) -> None:
    svc = CyberCoreService(
        settings=CyberCoreSettings(
            state_dir=tmp_path / "docker",
            backend="docker",
            allow_all_targets=True,
        )
    )
    resp = svc.run_tool("http_probe", {"target": "https://example.com"})
    assert not resp.ok
    assert resp.error is not None
    assert resp.error.code == ErrorCode.RISK_DENIED
    assert "host" in resp.error.message.lower()


def test_docker_backend_uses_container_binary_name_not_host_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        captured.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, b"<nmaprun></nmaprun>", b"")

    monkeypatch.setattr(subprocess, "run", fake_run)
    svc = CyberCoreService(
        settings=CyberCoreSettings(
            state_dir=tmp_path / "docker",
            backend="docker",
            allow_all_targets=True,
            allow_private_ips=True,
        )
    )
    resp = svc.run_tool("nmap", {"target": "127.0.0.1", "ports": "80"})
    assert resp.ok
    assert len(captured) == 1
    assert "nmap" in captured[0]
    assert not any(tok.lower().endswith("nmap.exe") for tok in captured[0])


def test_internal_proxy_refuses_non_internal_network_at_runtime(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []

    def fake_run_non_internal(
        cmd: list[str], **kwargs: object
    ) -> subprocess.CompletedProcess[bytes]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, b"false\n", b"")

    monkeypatch.setattr(subprocess, "run", fake_run_non_internal)
    backend = DockerSandboxBackend(
        SandboxConfig(
            network_mode="internal_proxy",
            internal_network="unsafe-bridge",
            proxy_url="http://proxy:8080",
        )
    )
    denied = backend.execute(["nmap", "--version"])
    assert denied.exit_code == 1
    assert "Internal=true" in denied.stderr
    assert len(calls) == 1
    assert calls[0][:3] == ["docker", "network", "inspect"]

    calls.clear()

    def fake_run_internal(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        calls.append(cmd)
        if cmd[:3] == ["docker", "network", "inspect"]:
            return subprocess.CompletedProcess(cmd, 0, b"true\n", b"")
        return subprocess.CompletedProcess(cmd, 0, b"ok\n", b"")

    monkeypatch.setattr(subprocess, "run", fake_run_internal)
    allowed = backend.execute(["nmap", "--version"])
    assert allowed.exit_code == 0
    assert len(calls) == 2
    assert calls[1][:2] == ["docker", "run"]
