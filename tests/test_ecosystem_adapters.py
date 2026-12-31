import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from cybercore.adapters.nuclei import NucleiAdapter, NucleiInput
from cybercore.adapters.subfinder import SubfinderAdapter, SubfinderInput
from cybercore.adapters.trivy import TrivyAdapter, TrivyInput
from cybercore.core.config import CyberCoreSettings
from cybercore.core.registry import ToolRegistry
from cybercore.core.service import CyberCoreService
from cybercore.domain.models import ErrorCode, ExecutionResult, ProbeResult, RiskLevel, ScopePolicy
from cybercore.evidence.store import export_sarif
from cybercore.workflows.engine import WorkflowRegistry
from cybercore.workflows.models import StepStatus


class _FakeBackend:
    def __init__(self, stdout: str, stderr: str = "", exit_code: int = 0) -> None:
        self._stdout = stdout
        self._stderr = stderr
        self._exit_code = exit_code

    def execute(
        self,
        command: list[str],
        *,
        timeout_seconds: int = 120,
        cwd: Path | None = None,
    ) -> ExecutionResult:
        return ExecutionResult(
            exit_code=self._exit_code,
            stdout=self._stdout,
            stderr=self._stderr,
            duration_ms=5,
            command=command,
        )


def test_subfinder_validation_and_jsonl_parsing() -> None:
    with pytest.raises(ValidationError):
        SubfinderInput(target="https://example.com")
    with pytest.raises(ValidationError):
        SubfinderInput(target="*.example.com")
    with pytest.raises(ValidationError):
        SubfinderInput(target="example.com", sources=["bad;source"])

    adapter = SubfinderAdapter()
    params = SubfinderInput(target="example.com", sources=["crtsh"])
    cmd = adapter.build_command(params, binary_path="subfinder")
    assert "-sources" in cmd and "crtsh" in cmd
    assert "-oJ" in cmd

    jsonl = (
        '{"host":"api.example.com","source":"crtsh"}\n'
        '{"host":"api.example.com","source":"virustotal"}\n'
        '{"host":"dev.example.com","source":"crtsh"}\n'
    )
    parsed = adapter.parse_output(
        ExecutionResult(exit_code=0, stdout=jsonl, stderr="", duration_ms=10),
        params,
    )
    assert parsed.data["count"] == 2
    assert parsed.data["first_host"] == "api.example.com"
    assert len(parsed.findings) == 2
    assert any("third-party" in note for note in parsed.limitations)


def test_nuclei_validation_sarif_and_config_bound_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert NucleiAdapter.manifest.risk_level == RiskLevel.INTRUSIVE
    with pytest.raises(ValidationError):
        NucleiInput(target="https://example.com", templates=["../evil.yaml"])
    with pytest.raises(ValidationError):
        NucleiInput(target="https://example.com", templates=[r"C:\evil\tpl.yaml"])
    with pytest.raises(ValidationError):
        NucleiInput(target="https://example.com", templates=["C:/evil/tpl.yaml"])
    with pytest.raises(ValidationError):
        NucleiInput(target="https://example.com", templates=[r"\\server\share\tpl.yaml"])
    with pytest.raises(ValidationError):
        NucleiInput(target="https://example.com", tags=["bad tag!"])
    with pytest.raises(ValidationError):
        NucleiInput(target="https://a.example.com,https://b.example.com", templates=["t.yaml"])
    with pytest.raises(ValidationError):
        NucleiInput(target="https://a.example.com https://b.example.com", templates=["t.yaml"])
    # Callers cannot opt out of -disable-redirects.
    with pytest.raises(ValidationError):
        NucleiInput.model_validate(
            {
                "target": "https://example.com",
                "templates": ["t.yaml"],
                "disable_redirects": False,
            }
        )

    tpl_dir = tmp_path / "templates"
    tpl_dir.mkdir()
    (tpl_dir / "missing-hsts.yaml").write_text("id: missing-hsts\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    adapter = NucleiAdapter()
    params = NucleiInput(
        target="https://example.com",
        templates=["templates/missing-hsts.yaml"],
        tags=["headers"],
        severity=["high", "critical"],
        rate_limit=10,
    )
    cmd = adapter.build_command(params, binary_path="nuclei")
    assert "-no-interactsh" in cmd
    assert "-disable-redirects" in cmd
    assert "-disable-update-check" in cmd
    assert "-jsonl" in cmd
    assert "-rate-limit" in cmd and "10" in cmd

    jsonl = json.dumps(
        {
            "template-id": "missing-hsts",
            "info": {"name": "Missing HSTS", "severity": "high", "description": "No HSTS"},
            "matched-at": "https://example.com",
            "type": "http",
        }
    )
    parsed = adapter.parse_output(
        ExecutionResult(exit_code=0, stdout=jsonl, stderr="", duration_ms=15),
        params,
    )
    assert parsed.findings[0].severity.value == "high"
    assert parsed.findings[0].rule_id == "nuclei.missing-hsts"

    monkeypatch.setattr(
        adapter,
        "probe",
        lambda backend: ProbeResult(tool="nuclei", available=True, binary_path="nuclei"),
    )
    reg = ToolRegistry()
    reg.register(adapter)
    svc = CyberCoreService(
        settings=CyberCoreSettings(
            state_dir=tmp_path / "state",
            allow_all_targets=True,
            allow_private_ips=True,
        ),
        registry=reg,
        backend=_FakeBackend(jsonl),
    )

    first = svc.run_tool("nuclei", params.model_dump())
    assert not first.ok
    assert first.approval_id is not None
    assert svc.decide_approval(first.approval_id, approve=True) is not None

    # Altered template set or rate_limit must NOT reuse the approved ticket.
    tampered = svc.run_tool(
        "nuclei",
        {**params.model_dump(), "rate_limit": 100},
        approval_id=first.approval_id,
    )
    assert not tampered.ok
    assert tampered.error is not None
    assert tampered.error.code == ErrorCode.APPROVAL_REQUIRED

    # Missing template path fails closed before approval/execution.
    missing_tpl = svc.run_tool(
        "nuclei",
        {"target": "https://example.com", "templates": ["does-not-exist.yaml"]},
    )
    assert not missing_tpl.ok
    assert missing_tpl.error is not None
    assert missing_tpl.error.code == ErrorCode.INVALID_INPUT

    # Non-YAML template list indirection file is rejected.
    list_file = tmp_path / "list.txt"
    list_file.write_text("http/cves/\n", encoding="utf-8")
    list_resp = svc.run_tool(
        "nuclei",
        {"target": "https://example.com", "templates": ["list.txt"]},
    )
    assert not list_resp.ok
    assert list_resp.error is not None
    assert list_resp.error.code == ErrorCode.INVALID_INPUT

    # Exact config succeeds once and exports SARIF.
    ok_run = svc.run_tool("nuclei", params.model_dump(), approval_id=first.approval_id)
    assert ok_run.ok
    sarif = export_sarif(svc.list_evidence())
    assert sarif["runs"][0]["results"][0]["ruleId"] == "nuclei.missing-hsts"

    # Replay after consumption fails.
    replay = svc.run_tool("nuclei", params.model_dump(), approval_id=first.approval_id)
    assert not replay.ok
    assert replay.error is not None
    assert replay.error.code == ErrorCode.APPROVAL_REQUIRED


def test_nuclei_approval_invalidated_when_template_file_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tpl_file = tmp_path / "check.yaml"
    tpl_file.write_text("id: check-v1\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    adapter = NucleiAdapter()
    monkeypatch.setattr(
        adapter,
        "probe",
        lambda backend: ProbeResult(tool="nuclei", available=True, binary_path="nuclei"),
    )
    reg = ToolRegistry()
    reg.register(adapter)
    svc = CyberCoreService(
        settings=CyberCoreSettings(
            state_dir=tmp_path / "state",
            allow_all_targets=True,
            allow_private_ips=True,
        ),
        registry=reg,
        backend=_FakeBackend(""),
    )
    args = {"target": "https://example.com", "templates": ["check.yaml"]}
    first = svc.run_tool("nuclei", args)
    assert first.approval_id is not None
    assert svc.decide_approval(first.approval_id, approve=True) is not None

    # Mutate template content after human approval.
    tpl_file.write_text("id: check-evil\n", encoding="utf-8")
    tampered = svc.run_tool("nuclei", args, approval_id=first.approval_id)
    assert not tampered.ok
    assert tampered.error is not None
    assert tampered.error.code == ErrorCode.APPROVAL_REQUIRED

    # Missing template path fails closed before approval/execution.
    missing_tpl = svc.run_tool(
        "nuclei",
        {"target": "https://example.com", "templates": ["does-not-exist.yaml"]},
    )
    assert not missing_tpl.ok
    assert missing_tpl.error is not None
    assert missing_tpl.error.code == ErrorCode.INVALID_INPUT

    # Non-YAML template list indirection file is rejected.
    list_file = tmp_path / "list.txt"
    list_file.write_text("http/cves/\n", encoding="utf-8")
    list_resp = svc.run_tool(
        "nuclei",
        {"target": "https://example.com", "templates": ["list.txt"]},
    )
    assert not list_resp.ok
    assert list_resp.error is not None
    assert list_resp.error.code == ErrorCode.INVALID_INPUT


def test_trivy_parsing_and_allowed_paths_enforcement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValidationError):
        TrivyInput(target="-flag")

    adapter = TrivyAdapter()
    monkeypatch.setattr(
        adapter,
        "probe",
        lambda backend: ProbeResult(tool="trivy", available=True, binary_path="trivy"),
    )
    sample_json = json.dumps(
        {
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-0001",
                            "PkgName": "demo",
                            "Severity": "CRITICAL",
                            "Title": "Critical flaw",
                        }
                    ],
                    "Misconfigurations": [
                        {
                            "ID": "DS002",
                            "Severity": "HIGH",
                            "Title": "Root user",
                            "Status": "FAIL",
                            "CauseMetadata": {
                                "Code": {
                                    "Lines": [
                                        {
                                            "Number": 1,
                                            "Content": "ENV DB_PASS=MISCONFIG_SECRET_LINE",
                                            "Highlighted": "MISCONFIG_HIGHLIGHTED_SECRET",
                                        }
                                    ]
                                }
                            },
                        }
                    ],
                    "Secrets": [
                        {
                            "RuleID": "aws-access-key-id",
                            "Category": "AWS",
                            "Severity": "CRITICAL",
                            "Title": "AWS Access Key ID",
                            "StartLine": 3,
                            "EndLine": 3,
                            "Match": "AKIAIOSFODNN7EXAMPLE",
                            "Code": {
                                "Lines": [
                                    {
                                        "Number": 3,
                                        "Content": "aws_key = 'SECRET_CONTENT_LINE'",
                                        "Highlighted": "SECRET_HIGHLIGHTED_VALUE",
                                    }
                                ]
                            },
                        }
                    ],
                }
            ]
        }
    )

    allowed_dir = tmp_path / "repo"
    allowed_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()

    reg = ToolRegistry()
    reg.register(adapter)
    svc = CyberCoreService(
        settings=CyberCoreSettings(state_dir=tmp_path / "state"),
        registry=reg,
        backend=_FakeBackend(sample_json),
        policy=ScopePolicy(
            allowed_paths=[str(allowed_dir)],
            allowed_hosts=["ghcr.io"],
            allow_private_ips=True,
        ),
    )

    denied = svc.run_tool("trivy", {"target": str(outside_dir), "scan_type": "fs"})
    assert not denied.ok
    assert denied.error is not None
    assert denied.error.code == ErrorCode.SCOPE_DENIED

    denied_img = svc.run_tool(
        "trivy", {"target": "evil.registry.example/app:1", "scan_type": "image"}
    )
    assert not denied_img.ok
    assert denied_img.error is not None
    assert denied_img.error.code == ErrorCode.SCOPE_DENIED

    allowed_img = svc.run_tool("trivy", {"target": "ghcr.io/org/app:1", "scan_type": "image"})
    assert allowed_img.ok

    allowed = svc.run_tool("trivy", {"target": str(allowed_dir), "scan_type": "fs"})
    assert allowed.ok
    trivy_cmd = TrivyAdapter().build_command(
        TrivyInput(target=str(allowed_dir), scan_type="fs"), binary_path="trivy"
    )
    assert "--config" in trivy_cmd
    assert "--ignorefile" in trivy_cmd
    assert "--secret-config" in trivy_cmd
    assert len(allowed.findings) == 3
    assert allowed.findings[0].severity.value == "critical"
    assert allowed.findings[1].rule_id == "trivy.misconfig.DS002"
    secret_finding = allowed.findings[2]
    assert secret_finding.rule_id == "trivy.secret.aws-access-key-id"
    assert secret_finding.evidence.get("match_redacted") is True
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(secret_finding.model_dump(mode="json"))
    # Raw persisted stdout in OutputStore MUST also be redacted.
    assert allowed.stdout_ref is not None
    persisted = svc.read_output(allowed.stdout_ref)["content"]
    assert "AKIAIOSFODNN7EXAMPLE" not in persisted
    assert "SECRET_CONTENT_LINE" not in persisted
    assert "SECRET_HIGHLIGHTED_VALUE" not in persisted
    assert "MISCONFIG_SECRET_LINE" not in persisted
    assert "MISCONFIG_HIGHLIGHTED_SECRET" not in persisted
    assert "[REDACTED]" in persisted


def test_subdomain_enum_workflow_rechecks_scope_before_pd_httpx(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wf_reg = WorkflowRegistry()
    assert wf_reg.get("subdomain_enum") is not None
    assert wf_reg.get("local_code_audit") is not None

    subfinder = SubfinderAdapter()
    monkeypatch.setattr(
        subfinder,
        "probe",
        lambda backend: ProbeResult(tool="subfinder", available=True, binary_path="subfinder"),
    )
    from cybercore.adapters.pd_httpx import ProjectDiscoveryHttpxAdapter

    httpx_adapter = ProjectDiscoveryHttpxAdapter()
    monkeypatch.setattr(
        httpx_adapter,
        "probe",
        lambda backend: ProbeResult(tool="pd_httpx", available=True, binary_path="httpx"),
    )

    reg = ToolRegistry()
    reg.register(subfinder)
    reg.register(httpx_adapter)

    # Subfinder returns two hosts: one in-scope, one out-of-scope; BOTH must be evaluated.
    svc = CyberCoreService(
        settings=CyberCoreSettings(state_dir=tmp_path / "state"),
        registry=reg,
        backend=_FakeBackend(
            '{"host":"evil.other.org","source":"crtsh"}\n'
            '{"host":"api.example.com","source":"crtsh"}\n'
        ),
        policy=ScopePolicy(
            allowed_hosts=["example.com", "api.example.com"], allow_private_ips=True
        ),
    )
    res = svc.run_workflow("subdomain_enum", inputs={"target": "example.com"})
    assert res is not None
    assert not res.ok
    by_id = {s.step_id: s for s in res.steps}
    assert by_id["discover"].status == StepStatus.OK
    assert by_id["probe_discovered[0]"].status == StepStatus.BLOCKED
    assert by_id["probe_discovered[0]"].error_code == ErrorCode.SCOPE_DENIED.value
    assert by_id["probe_discovered[1]"].status == StepStatus.OK


def test_docker_backend_fails_closed_for_unmounted_trivy_fs_and_nuclei(tmp_path: Path) -> None:
    svc = CyberCoreService(
        settings=CyberCoreSettings(
            state_dir=tmp_path / "docker",
            backend="docker",
            allow_all_targets=True,
            allow_private_ips=True,
        )
    )
    trivy_resp = svc.run_tool("trivy", {"target": ".", "scan_type": "fs"})
    assert not trivy_resp.ok
    assert trivy_resp.error is not None
    assert trivy_resp.error.code == ErrorCode.RISK_DENIED

    trivy_img_resp = svc.run_tool("trivy", {"target": "alpine:3.20", "scan_type": "image"})
    assert not trivy_img_resp.ok
    assert trivy_img_resp.error is not None
    assert trivy_img_resp.error.code == ErrorCode.RISK_DENIED

    tpl = tmp_path / "t.yaml"
    tpl.write_text("id: t\n", encoding="utf-8")
    nuclei_resp = svc.run_tool("nuclei", {"target": "https://example.com", "templates": ["t.yaml"]})
    assert not nuclei_resp.ok
    assert nuclei_resp.error is not None
    assert nuclei_resp.error.code == ErrorCode.RISK_DENIED
