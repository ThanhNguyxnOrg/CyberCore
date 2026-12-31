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

    # Unexpected JSON shapes and non-object list items must fail closed.
    assert "DICT_SECRET" not in redact_gitleaks_secrets('{"Secret": "DICT_SECRET"}')
    assert "ARRAY_SECRET_STR" not in redact_gitleaks_secrets('["ARRAY_SECRET_STR"]')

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


def test_privacy_mode_tokenizes_findings_evidence_output_and_sarif(tmp_path: Path) -> None:
    from pydantic import BaseModel

    from cybercore.domain.models import Finding, RiskLevel, Severity, ToolManifest
    from cybercore.sdk.adapter import ParsedToolOutput, ToolAdapter

    class LeakInput(BaseModel):
        target: str

    class LeakAdapter(ToolAdapter):
        manifest = ToolManifest(
            name="leak_test",
            category="test",
            summary="Emits sensitive values to test privacy mode",
            risk_level=RiskLevel.READ_ONLY,
            binary=None,
            requires_target=True,
        )
        input_model = LeakInput

        def build_command(self, params: BaseModel, binary_path: str | None = None) -> list[str]:
            return []

        def execute_in_process(self, params: BaseModel) -> ExecutionResult:
            return ExecutionResult(
                exit_code=0,
                stdout="raw AKIAIOSFODNN7EXAMPLE from 192.168.10.20",
                stderr="warn admin@example.com",
                duration_ms=1,
            )

        def parse_output(self, result: ExecutionResult, params: BaseModel) -> ParsedToolOutput:
            return ParsedToolOutput(
                summary="Found AKIAIOSFODNN7EXAMPLE for admin@example.com",
                data={"host": "192.168.10.20"},
                findings=[
                    Finding(
                        rule_id="test.leak",
                        title="Key AKIAIOSFODNN7EXAMPLE",
                        severity=Severity.HIGH,
                        target="192.168.10.20",
                        description="Contact admin@example.com",
                        evidence={"raw": "AKIAIOSFODNN7EXAMPLE"},
                    )
                ],
                limitations=["Contact admin@example.com about 192.168.10.20"],
            )

    reg = ToolRegistry()
    reg.register(LeakAdapter())
    svc = CyberCoreService(
        settings=CyberCoreSettings(
            state_dir=tmp_path / "state",
            privacy_mode="tokenize",
            allow_all_targets=True,
            allow_private_ips=True,
        ),
        registry=reg,
    )
    resp = svc.run_tool("leak_test", {"target": "192.168.10.20"})
    assert resp.ok
    assert resp.evidence_id is not None
    assert resp.stdout_ref is not None
    assert resp.stderr_ref is not None

    for blob in [
        json.dumps(resp.model_dump(mode="json")),
        json.dumps(svc.get_evidence(resp.evidence_id).model_dump(mode="json")),  # type: ignore[union-attr]
        json.dumps([r.model_dump(mode="json") for r in svc.list_evidence()]),
        json.dumps(svc.read_output(resp.stdout_ref)),
        json.dumps(svc.read_output(resp.stderr_ref)),
        json.dumps(svc.export_sarif()),
    ]:
        assert "AKIAIOSFODNN7EXAMPLE" not in blob
        assert "192.168.10.20" not in blob
        assert "admin@example.com" not in blob

    # Raw JSONL on disk must also have zero plaintext values (including limitations).
    raw_disk = (tmp_path / "state" / "evidence.jsonl").read_text(encoding="utf-8")
    assert "AKIAIOSFODNN7EXAMPLE" not in raw_disk
    assert "192.168.10.20" not in raw_disk
    assert "admin@example.com" not in raw_disk


def test_privacy_mode_tokenizes_timeout_branch_on_disk(tmp_path: Path) -> None:
    from pydantic import BaseModel

    from cybercore.domain.models import RiskLevel, ToolManifest
    from cybercore.sdk.adapter import ParsedToolOutput, ToolAdapter

    class TimeoutInput(BaseModel):
        target: str

    class TimeoutAdapter(ToolAdapter):
        manifest = ToolManifest(
            name="timeout_leak",
            category="test",
            summary="Simulates timeout with sensitive target",
            risk_level=RiskLevel.READ_ONLY,
            binary=None,
            requires_target=True,
        )
        input_model = TimeoutInput

        def build_command(self, params: BaseModel, binary_path: str | None = None) -> list[str]:
            return []

        def execute_in_process(self, params: BaseModel) -> ExecutionResult:
            return ExecutionResult(
                exit_code=-1,
                stdout="partial 10.20.30.40",
                stderr="err admin@example.com",
                duration_ms=1000,
                timed_out=True,
            )

        def parse_output(self, result: ExecutionResult, params: BaseModel) -> ParsedToolOutput:
            return ParsedToolOutput(summary="never used")

    reg = ToolRegistry()
    reg.register(TimeoutAdapter())
    svc = CyberCoreService(
        settings=CyberCoreSettings(
            state_dir=tmp_path / "state",
            privacy_mode="tokenize",
            allow_all_targets=True,
            allow_private_ips=True,
        ),
        registry=reg,
    )
    resp = svc.run_tool("timeout_leak", {"target": "10.20.30.40"})
    assert not resp.ok
    assert resp.error is not None
    assert resp.error.code == ErrorCode.EXECUTION_TIMEOUT

    raw_disk = (tmp_path / "state" / "evidence.jsonl").read_text(encoding="utf-8")
    assert "10.20.30.40" not in raw_disk
    assert "admin@example.com" not in raw_disk
    assert "IP_PRIV_001" in raw_disk
