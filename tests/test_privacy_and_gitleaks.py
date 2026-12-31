import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from cybercore.adapters.gitleaks import GitleaksAdapter, GitleaksInput, redact_gitleaks_secrets
from cybercore.core.config import CyberCoreSettings
from cybercore.core.registry import ToolRegistry
from cybercore.core.service import CyberCoreService
from cybercore.domain.models import ErrorCode, ExecutionResult, ProbeResult, ScopePolicy
from cybercore.policy.privacy import PrivacyVault
from cybercore.workflows.engine import WorkflowRegistry


class _FakeBackend:
    def __init__(self, stdout: str) -> None:
        self._stdout = stdout

    def execute(
        self,
        command: list[str],
        *,
        timeout_seconds: int = 120,
        cwd: Path | None = None,
    ) -> ExecutionResult:
        return ExecutionResult(
            exit_code=0,
            stdout=self._stdout,
            stderr="",
            duration_ms=5,
            command=command,
        )


def test_privacy_vault_tokenizes_deterministically() -> None:
    vault = PrivacyVault()
    sample = {
        "summary": "Found AKIAIOSFODNN7EXAMPLE for admin@example.com on 192.168.1.10",
        "headers": ["Authorization: Bearer abcdefghijklmnopqrstuvwx"],
        "repeat": "192.168.1.10",
    }
    tokenized = vault.tokenize_value(sample)
    serialized = json.dumps(tokenized)
    assert "AKIAIOSFODNN7EXAMPLE" not in serialized
    assert "admin@example.com" not in serialized
    assert "192.168.1.10" not in serialized
    assert "abcdefghijklmnopqrstuvwx" not in serialized
    assert "CRED_001" in tokenized["summary"]
    assert "EMAIL_001" in tokenized["summary"]
    assert "IP_PRIV_001" in tokenized["summary"]
    assert tokenized["repeat"] == "IP_PRIV_001"
    assert "Bearer TOKEN_001" in tokenized["headers"][0]


def test_gitleaks_redaction_scope_and_docker_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValidationError):
        GitleaksInput(target="-bad")

    raw_json = json.dumps(
        [
            {
                "RuleID": "generic-api-key",
                "Description": "Generic API Key",
                "File": "config.py",
                "StartLine": 12,
                "EndLine": 12,
                "Secret": "SUPER_SECRET_VALUE_12345",
                "Match": "api_key = SUPER_SECRET_VALUE_12345",
            }
        ]
    )
    redacted = redact_gitleaks_secrets(raw_json)
    assert "SUPER_SECRET_VALUE_12345" not in redacted
    assert "[REDACTED]" in redacted

    allowed_dir = tmp_path / "repo"
    allowed_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()

    adapter = GitleaksAdapter()
    monkeypatch.setattr(
        adapter,
        "probe",
        lambda backend: ProbeResult(tool="gitleaks", available=True, binary_path="gitleaks"),
    )
    reg = ToolRegistry()
    reg.register(adapter)
    svc = CyberCoreService(
        settings=CyberCoreSettings(state_dir=tmp_path / "state"),
        registry=reg,
        backend=_FakeBackend(raw_json),
        policy=ScopePolicy(allowed_paths=[str(allowed_dir)]),
    )

    denied = svc.run_tool("gitleaks", {"target": str(outside_dir)})
    assert not denied.ok
    assert denied.error is not None
    assert denied.error.code == ErrorCode.SCOPE_DENIED

    ok_run = svc.run_tool("gitleaks", {"target": str(allowed_dir)})
    assert ok_run.ok
    assert ok_run.findings[0].rule_id == "gitleaks.generic-api-key"
    assert ok_run.stdout_ref is not None
    persisted = svc.read_output(ok_run.stdout_ref)["content"]
    assert "SUPER_SECRET_VALUE_12345" not in persisted
    assert "[REDACTED]" in persisted

    # Fails closed under DockerSandboxBackend (host paths are not auto-mounted).
    docker_svc = CyberCoreService(
        settings=CyberCoreSettings(
            state_dir=tmp_path / "docker",
            backend="docker",
            allow_all_targets=True,
        ),
        registry=reg,
    )
    docker_resp = docker_svc.run_tool("gitleaks", {"target": str(allowed_dir)})
    assert not docker_resp.ok
    assert docker_resp.error is not None
    assert docker_resp.error.code == ErrorCode.RISK_DENIED

    assert WorkflowRegistry().get("secret_audit") is not None
