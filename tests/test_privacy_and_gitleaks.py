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
        "pair": ("admin@example.com", "192.168.1.10"),
        "admin@example.com": {"192.168.1.10": "ok"},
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
    assert isinstance(tokenized["pair"], tuple)
    assert tokenized["pair"] == ("EMAIL_001", "IP_PRIV_001")
    assert "EMAIL_001" in tokenized
    assert "IP_PRIV_001" in tokenized["EMAIL_001"]
    assert "Bearer TOKEN_001" in tokenized["headers"][0]


def test_privacy_vault_session_prefix_prevents_collisions() -> None:
    v1 = PrivacyVault(session_prefix="aaaa1111")
    v2 = PrivacyVault(session_prefix="bbbb2222")
    assert v1.tokenize_text("10.0.0.1") != v2.tokenize_text("10.0.0.1")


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
    assert "IP_PRIV_" in raw_disk


def test_privacy_mode_tokenizes_split_page_secret_and_validation_errors(tmp_path: Path) -> None:
    svc = CyberCoreService(
        settings=CyberCoreSettings(
            state_dir=tmp_path / "state",
            privacy_mode="tokenize",
            allow_all_targets=True,
            allow_private_ips=True,
        )
    )
    # Persist a secret across a small page boundary; read_output must tokenize before slicing.
    meta = svc.outputs.put("prefix123456 AKIAIOSFODNN7EXAMPLE suffix")
    p1 = svc.read_output(meta.ref, offset=0, limit=16)["content"]
    p2 = svc.read_output(meta.ref, offset=16, limit=30)["content"]
    assert "AKIAIOSFODNN7EXAMPLE" not in (p1 + p2)
    assert "CRED_" in (p1 + p2)

    # Early validation error must not leak sensitive input values.
    bad = svc.run_tool("http_probe", {"target": "http://10.9.8.7/", "method": "admin@example.com"})
    assert not bad.ok
    blob = json.dumps(bad.model_dump(mode="json"))
    assert "admin@example.com" not in blob


def test_gitleaks_probe_failure_empty_nonzero_suppression_warning_and_git_subdir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    adapter = GitleaksAdapter()
    monkeypatch.setattr(adapter, "resolve_binary", lambda: "/usr/bin/gitleaks")
    failed_probe = adapter.probe(
        type(
            "FailBackend",
            (),
            {
                "execute": lambda self, cmd, timeout_seconds=10, cwd=None: ExecutionResult(
                    exit_code=1, stdout="", stderr="boom", duration_ms=1
                )
            },
        )()
    )
    assert not failed_probe.available

    # Suppression files trigger explicit limitation warnings, and empty nonzero is not clean.
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".gitleaks.toml").write_text("", encoding="utf-8")
    (repo / ".gitleaksignore").write_text("", encoding="utf-8")
    parsed = adapter.parse_output(
        ExecutionResult(exit_code=2, stdout="", stderr="error", duration_ms=1),
        GitleaksInput(target=str(repo)),
    )
    assert "failed" in parsed.summary.lower()
    assert any(".gitleaks.toml" in note for note in parsed.limitations)
    assert any(".gitleaksignore" in note for note in parsed.limitations)

    # no_git=False on a subdirectory without .git is denied by ScopePolicy.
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
        backend=_FakeBackend("[]"),
        policy=ScopePolicy(allowed_paths=[str(repo)]),
    )
    sub_resp = svc.run_tool("gitleaks", {"target": str(repo), "no_git": False})
    assert not sub_resp.ok
    assert sub_resp.error is not None
    assert sub_resp.error.code == ErrorCode.SCOPE_DENIED


def test_gitleaks_ignore_allow_flag_version_gate_and_malformed_json_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    adapter = GitleaksAdapter()
    cmd = adapter.build_command(GitleaksInput(target="."), binary_path="gitleaks")
    assert "--ignore-gitleaks-allow" in cmd

    monkeypatch.setattr(adapter, "resolve_binary", lambda: "/usr/bin/gitleaks")

    def make_backend(out: str) -> object:
        return type(
            "VerBackend",
            (),
            {
                "execute": lambda self, c, timeout_seconds=10, cwd=None: ExecutionResult(
                    exit_code=0, stdout=out, stderr="", duration_ms=1
                )
            },
        )()

    assert not adapter.probe(make_backend("v8.21.2")).available  # type: ignore[arg-type]
    assert adapter.probe(make_backend("v8.21.3")).available  # type: ignore[arg-type]
    assert not adapter.probe(make_backend("unknown-version")).available  # type: ignore[arg-type]

    # Non-list JSON and non-object entries must fail closed at service level (ok=False).
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(
        adapter,
        "probe",
        lambda backend: ProbeResult(tool="gitleaks", available=True, binary_path="gitleaks"),
    )
    reg = ToolRegistry()
    reg.register(adapter)
    for bad_payload in ('{"unexpected": true}', '["not-an-object"]'):
        svc = CyberCoreService(
            settings=CyberCoreSettings(state_dir=tmp_path / "state"),
            registry=reg,
            backend=_FakeBackend(bad_payload),
            policy=ScopePolicy(allowed_paths=[str(repo)]),
        )
        resp = svc.run_tool("gitleaks", {"target": str(repo)})
        assert not resp.ok
        assert resp.error is not None
        assert resp.error.code == ErrorCode.EXECUTION_FAILED


def test_privacy_mode_tokenizes_policy_denial_errors(tmp_path: Path) -> None:
    svc = CyberCoreService(
        settings=CyberCoreSettings(
            state_dir=tmp_path / "state",
            privacy_mode="tokenize",
            allow_all_targets=True,
            allow_private_ips=False,
        )
    )
    denied = svc.run_tool("http_probe", {"target": "http://10.88.77.66/"})
    assert not denied.ok
    assert denied.error is not None
    assert denied.error.code == ErrorCode.SCOPE_DENIED
    blob = json.dumps(denied.model_dump(mode="json"))
    assert "10.88.77.66" not in blob
    assert "IP_PRIV_" in blob


def test_gitleaks_empty_stdout_zero_exit_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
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
        backend=_FakeBackend(""),
        policy=ScopePolicy(allowed_paths=[str(repo)]),
    )
    resp = svc.run_tool("gitleaks", {"target": str(repo)})
    assert not resp.ok
    assert resp.error is not None
    assert resp.error.code == ErrorCode.EXECUTION_FAILED


def test_privacy_mode_tokenizes_trivy_registry_denial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from cybercore.adapters.trivy import TrivyAdapter

    adapter = TrivyAdapter()
    monkeypatch.setattr(
        adapter,
        "probe",
        lambda backend: ProbeResult(tool="trivy", available=True, binary_path="trivy"),
    )
    reg = ToolRegistry()
    reg.register(adapter)
    svc = CyberCoreService(
        settings=CyberCoreSettings(
            state_dir=tmp_path / "state",
            privacy_mode="tokenize",
            allow_all_targets=True,
            allow_private_ips=False,
        ),
        registry=reg,
        backend=_FakeBackend("{}"),
    )
    denied = svc.run_tool(
        "trivy",
        {"scan_type": "image", "target": "10.99.88.77:5000/org/app:latest"},
    )
    assert not denied.ok
    assert denied.error is not None
    assert denied.error.code == ErrorCode.SCOPE_DENIED
    blob = json.dumps(denied.model_dump(mode="json"))
    assert "10.99.88.77" not in blob
    assert "IP_PRIV_" in blob
