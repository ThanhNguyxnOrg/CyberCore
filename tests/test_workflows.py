import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml
from pydantic import BaseModel, ValidationError
from typer.testing import CliRunner

from cybercore.cli.main import app
from cybercore.core.config import CyberCoreSettings
from cybercore.core.registry import ToolRegistry
from cybercore.core.service import CyberCoreService
from cybercore.domain.models import ExecutionResult, RiskLevel, ToolManifest
from cybercore.sdk.adapter import ParsedToolOutput, ToolAdapter
from cybercore.workflows.engine import (
    WorkflowRegistry,
    WorkflowRunner,
    load_workflow_yaml,
    render_value,
)
from cybercore.workflows.models import StepStatus, WorkflowDefinition, WorkflowStep

runner = CliRunner()


def test_load_workflow_yaml_rejects_python_object_tag(tmp_path: Path) -> None:
    evil = tmp_path / "evil.yaml"
    evil.write_text(
        "name: evil\nsteps:\n  - !!python/object/apply:os.system ['echo hi']\n", encoding="utf-8"
    )
    with pytest.raises(yaml.YAMLError):
        load_workflow_yaml(evil)


def test_workflow_rejects_duplicate_step_ids() -> None:
    with pytest.raises(ValidationError, match="Duplicate"):
        WorkflowDefinition(
            name="dup",
            steps=[
                WorkflowStep(id="s1", tool="http_probe"),
                WorkflowStep(id="s1", tool="nmap"),
            ],
        )


def test_workflow_rejects_unknown_fields_fail_closed() -> None:
    with pytest.raises(ValidationError):
        WorkflowDefinition.model_validate(
            {
                "name": "bad_top",
                "unknown_key": True,
                "steps": [{"id": "s1", "tool": "http_probe"}],
            }
        )
    with pytest.raises(ValidationError):
        WorkflowDefinition.model_validate(
            {
                "name": "bad_step",
                "steps": [{"id": "s1", "tool": "http_probe", "whn": "on_failure"}],
            }
        )


def test_render_value_preserves_types_and_prevents_eval() -> None:
    ctx = {
        "inputs": {"ports": [80, 443], "host": "example.com"},
        "steps": {"a": {"data": {"code": 200}}},
    }
    assert render_value("{{ inputs.ports }}", ctx) == [80, 443]
    assert render_value("https://{{ inputs.host }}:{{ steps.a.data.code }}", ctx) == (
        "https://example.com:200"
    )
    # Non-lookup expressions are not evaluated as code.
    assert render_value("{{ 1 + 1 }}", ctx) == "{{ 1 + 1 }}"
    with pytest.raises(KeyError):
        render_value("{{ inputs.missing }}", ctx)


def test_builtin_workflows_discover_cleanly() -> None:
    reg = WorkflowRegistry()
    names = {w["name"] for w in reg.list_workflows()}
    assert {"web_quick_check", "recon_basic"}.issubset(names)
    assert reg.get("web_quick_check") is not None


def test_workflow_chains_outputs_and_respects_when_conditions(tmp_path: Path) -> None:
    class EchoInput(BaseModel):
        target: str
        note: str = ""
        fail: bool = False

    class EchoAdapter(ToolAdapter):
        manifest = ToolManifest(
            name="echo_tool",
            category="test",
            summary="Echo tool",
            risk_level=RiskLevel.READ_ONLY,
            binary=None,
            requires_target=True,
        )
        input_model = EchoInput

        def build_command(self, params: BaseModel, binary_path: str | None = None) -> list[str]:
            return []

        def execute_in_process(self, params: BaseModel) -> ExecutionResult:
            cfg = EchoInput.model_validate(params)
            return ExecutionResult(
                exit_code=1 if cfg.fail else 0,
                stdout=json.dumps({"target": cfg.target, "note": cfg.note}),
                stderr="",
                duration_ms=1,
            )

        def parse_output(self, result: ExecutionResult, params: BaseModel) -> ParsedToolOutput:
            data = json.loads(result.stdout)
            return ParsedToolOutput(summary=f"note={data['note']}", data=data)

    reg = ToolRegistry()
    reg.register(EchoAdapter())
    svc = CyberCoreService(
        settings=CyberCoreSettings(
            state_dir=tmp_path / "state",
            allow_all_targets=True,
            allow_private_ips=True,
        ),
        registry=reg,
    )

    wf = WorkflowDefinition(
        name="chain_test",
        inputs={"target": "127.0.0.1"},
        steps=[
            WorkflowStep(
                id="s1",
                tool="echo_tool",
                arguments={"target": "{{ inputs.target }}", "note": "first"},
            ),
            WorkflowStep(
                id="s2",
                tool="echo_tool",
                arguments={
                    "target": "{{ inputs.target }}",
                    "note": "after-{{ steps.s1.data.note }}",
                    "fail": True,
                },
            ),
            WorkflowStep(
                id="s3_skip",
                tool="echo_tool",
                when="on_success",
                arguments={"target": "{{ inputs.target }}"},
            ),
            WorkflowStep(
                id="s4_fallback",
                tool="echo_tool",
                when="on_failure",
                arguments={"target": "{{ inputs.target }}", "note": "recovered"},
            ),
            WorkflowStep(
                id="s5_always",
                tool="echo_tool",
                when="always",
                arguments={"target": "{{ inputs.target }}", "note": "cleanup"},
            ),
        ],
    )
    res = WorkflowRunner(svc).run(wf)
    assert not res.ok
    assert res.completed_steps == 3
    assert res.failed_steps == 1
    assert res.skipped_steps == 1
    by_id = {s.step_id: s for s in res.steps}
    assert by_id["s2"].data["note"] == "after-first"
    assert by_id["s3_skip"].status == StepStatus.SKIPPED
    assert by_id["s4_fallback"].status == StepStatus.OK
    assert by_id["s5_always"].status == StepStatus.OK
    assert len(res.evidence_ids) == 4


def test_workflow_blocks_out_of_scope_step_and_skips_downstream(tmp_path: Path) -> None:
    svc = CyberCoreService(settings=CyberCoreSettings(state_dir=tmp_path / "state"))
    res = svc.run_workflow("web_quick_check", inputs={"target": "http://127.0.0.1:9999/"})
    assert res is not None
    assert not res.ok
    assert res.blocked_steps == 1
    assert res.steps[0].status == StepStatus.BLOCKED


def test_workflow_for_each_enforces_max_items_budget(tmp_path: Path) -> None:
    svc = CyberCoreService(settings=CyberCoreSettings(state_dir=tmp_path / "state"))
    wf = WorkflowDefinition(
        name="fanout_cap",
        inputs={"hosts": ["a.example.com", "b.example.com", "c.example.com"]},
        steps=[
            WorkflowStep(
                id="probe_all",
                tool="http_probe",
                for_each="{{ inputs.hosts }}",
                max_items=2,
                arguments={"target": "https://{{ item }}"},
            )
        ],
    )
    res = WorkflowRunner(svc).run(wf)
    assert not res.ok
    assert res.failed_steps == 1
    assert "max_items=2" in (res.steps[0].error_message or "")


def test_cli_workflows_list_show_and_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CYBERCORE_ALLOW_PRIVATE_IPS", "true")
    list_res = runner.invoke(app, ["workflows", "list", "--json"])
    assert list_res.exit_code == 0
    assert any(w["name"] == "web_quick_check" for w in json.loads(list_res.stdout))

    show_res = runner.invoke(app, ["workflows", "show", "web_quick_check"])
    assert show_res.exit_code == 0
    assert json.loads(show_res.stdout)["name"] == "web_quick_check"

    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self) -> None:  # noqa: N802
            self.send_response(200)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        run_res = runner.invoke(
            app,
            [
                "workflows",
                "run",
                "web_quick_check",
                "--inputs",
                json.dumps({"target": f"http://127.0.0.1:{port}/"}),
                "--allow-scope",
                "--state-dir",
                str(tmp_path / "state"),
                "--json",
            ],
        )
        assert run_res.exit_code == 0
        payload = json.loads(run_res.stdout)
        assert payload["ok"] is True
        assert payload["completed_steps"] == 1
    finally:
        server.shutdown()
        server.server_close()


def test_workflow_preserves_raw_chaining_data_under_privacy_mode(tmp_path: Path) -> None:
    seen_targets: list[str] = []

    class ChainInput(BaseModel):
        target: str

    class ChainAdapter(ToolAdapter):
        manifest = ToolManifest(
            name="chain_priv",
            category="test",
            summary="Chaining privacy test adapter",
            risk_level=RiskLevel.READ_ONLY,
            binary=None,
            requires_target=True,
        )
        input_model = ChainInput

        def build_command(self, params: BaseModel, binary_path: str | None = None) -> list[str]:
            return []

        def execute_in_process(self, params: BaseModel) -> ExecutionResult:
            cfg = ChainInput.model_validate(params)
            seen_targets.append(cfg.target)
            return ExecutionResult(
                exit_code=0,
                stdout=json.dumps({"next_url": "http://10.9.8.7/api"}),
                stderr="",
                duration_ms=1,
            )

        def parse_output(self, result: ExecutionResult, params: BaseModel) -> ParsedToolOutput:
            data = json.loads(result.stdout)
            return ParsedToolOutput(summary=f"next={data['next_url']}", data=data)

    reg = ToolRegistry()
    reg.register(ChainAdapter())
    svc = CyberCoreService(
        settings=CyberCoreSettings(
            state_dir=tmp_path / "state",
            privacy_mode="tokenize",
            allow_all_targets=True,
            allow_private_ips=True,
        ),
        registry=reg,
    )
    wf = WorkflowDefinition(
        name="priv_chain",
        steps=[
            WorkflowStep(
                id="first",
                tool="chain_priv",
                arguments={"target": "http://10.1.2.3/"},
            ),
            WorkflowStep(
                id="second",
                tool="chain_priv",
                arguments={"target": "{{ steps.first.data.next_url }}"},
            ),
        ],
    )
    res = WorkflowRunner(svc).run(wf)
    assert res.ok
    assert seen_targets == ["http://10.1.2.3/", "http://10.9.8.7/api"]
    public_blob = json.dumps(res.model_dump(mode="json"))
    assert "10.9.8.7" not in public_blob
    assert "10.1.2.3" not in public_blob
    assert "IP_PRIV_" in public_blob
