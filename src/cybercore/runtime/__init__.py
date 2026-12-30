"""Cross-platform execution backends and opt-in Docker sandbox isolation."""

from cybercore.runtime.docker import (
    DockerSandboxBackend,
    SandboxConfig,
    build_docker_run_args,
    ensure_internal_network,
    is_internal_network,
)
from cybercore.runtime.egress import EgressAllowlist, EgressProxyServer, build_egress_allowlist
from cybercore.runtime.local import ExecutionBackend, LocalProcessBackend

__all__ = [
    "DockerSandboxBackend",
    "EgressAllowlist",
    "EgressProxyServer",
    "ExecutionBackend",
    "LocalProcessBackend",
    "SandboxConfig",
    "build_docker_run_args",
    "build_egress_allowlist",
    "ensure_internal_network",
    "is_internal_network",
]
