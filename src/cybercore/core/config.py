"""Runtime settings loaded from environment variables or defaults."""

from __future__ import annotations

from pathlib import Path
from typing import Literal
from uuid import uuid4

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from cybercore.domain.models import RiskLevel, ScopePolicy


class CyberCoreSettings(BaseSettings):
    """Cross-platform configuration for CyberCore local state and defaults."""

    model_config = SettingsConfigDict(env_prefix="CYBERCORE_", extra="ignore")

    state_dir: Path = Field(default_factory=lambda: Path.cwd() / ".cybercore")
    session_id: str = Field(default_factory=lambda: uuid4().hex[:12])
    default_timeout_seconds: int = Field(default=60, ge=1, le=3600)
    inline_output_chars: int = Field(default=4000, ge=256, le=32000)
    allow_all_targets: bool = False
    allow_private_ips: bool = False
    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_cidrs: list[str] = Field(default_factory=list)
    allowed_paths: list[str] = Field(default_factory=list)
    denied_hosts: list[str] = Field(default_factory=list)
    max_auto_risk: RiskLevel = RiskLevel.ACTIVE_RECON
    privacy_mode: Literal["off", "tokenize"] = "off"
    backend: Literal["local", "docker"] = "local"
    docker_image: str = "ghcr.io/thanhnguyxnorg/cybercore-worker:0.1.0"
    docker_network_mode: Literal["none", "internal_proxy"] = "none"
    docker_internal_network: str | None = None
    docker_memory_limit: str = "512m"
    docker_cpus: float = Field(default=1.0, ge=0.1, le=16.0)
    docker_pids_limit: int = Field(default=128, ge=16, le=4096)

    @property
    def evidence_path(self) -> Path:
        return self.state_dir / "evidence.jsonl"

    @property
    def outputs_dir(self) -> Path:
        return self.state_dir / "outputs"

    @property
    def approvals_path(self) -> Path:
        return self.state_dir / "approvals.db"

    def build_scope_policy(self) -> ScopePolicy:
        return ScopePolicy(
            allow_all=self.allow_all_targets,
            allow_private_ips=self.allow_private_ips,
            allowed_hosts=list(self.allowed_hosts),
            allowed_cidrs=list(self.allowed_cidrs),
            allowed_paths=list(self.allowed_paths),
            denied_hosts=list(self.denied_hosts),
            max_auto_risk=self.max_auto_risk,
        )
