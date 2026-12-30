import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cybercore.core.config import CyberCoreSettings
from cybercore.core.service import CyberCoreService
from cybercore.domain.models import ErrorCode


def test_service_end_to_end_http_probe_and_scope(tmp_path: Path) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self) -> None:  # noqa: N802
            self.send_response(204)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        settings = CyberCoreSettings(state_dir=tmp_path / "state", allow_private_ips=True)
        svc = CyberCoreService(settings=settings)

        # Unknown tool
        missing = svc.run_tool("no_such_tool")
        assert not missing.ok
        assert missing.error is not None
        assert missing.error.code == ErrorCode.TOOL_NOT_FOUND

        # Scope denied by default
        denied = svc.run_tool("http_probe", {"target": f"http://127.0.0.1:{port}/"})
        assert not denied.ok
        assert denied.error is not None
        assert denied.error.code == ErrorCode.SCOPE_DENIED

        # Allowed run persists evidence + output ref + SARIF
        ok_resp = svc.run_tool(
            "http_probe",
            {"target": f"http://127.0.0.1:{port}/"},
            allow_scope=True,
        )
        assert ok_resp.ok
        assert ok_resp.evidence_id is not None
        assert ok_resp.stdout_ref is not None

        page = svc.read_output(ok_resp.stdout_ref, offset=0, limit=500)
        assert '"status_code": 204' in page["content"]

        rec = svc.get_evidence(ok_resp.evidence_id)
        assert rec is not None
        assert rec.stdout_sha256 is not None

        sarif = svc.export_sarif()
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) >= 1
    finally:
        server.shutdown()
        server.server_close()


def test_service_approval_binds_effective_timeout(tmp_path: Path) -> None:
    settings = CyberCoreSettings(
        state_dir=tmp_path / "state",
        allow_all_targets=True,
        allow_private_ips=True,
    )
    from pydantic import BaseModel

    from cybercore.core.registry import ToolRegistry
    from cybercore.domain.models import ExecutionResult, RiskLevel, ToolManifest
    from cybercore.sdk.adapter import ParsedToolOutput, ToolAdapter

    class DummyInput(BaseModel):
        target: str

    class DummyAdapter(ToolAdapter):
        manifest = ToolManifest(
            name="dummy_intrusive",
            category="test",
            summary="Dummy intrusive tool",
            risk_level=RiskLevel.INTRUSIVE,
            binary=None,
            requires_target=True,
        )
        input_model = DummyInput

        def build_command(self, params: BaseModel, binary_path: str | None = None) -> list[str]:
            return []

        def execute_in_process(self, params: BaseModel) -> ExecutionResult:
            return ExecutionResult(exit_code=0, stdout="ok", stderr="", duration_ms=1)

        def parse_output(self, result: ExecutionResult, params: BaseModel) -> ParsedToolOutput:
            return ParsedToolOutput(summary="ok")

    reg = ToolRegistry()
    reg.register(DummyAdapter())
    svc = CyberCoreService(settings=settings, registry=reg)

    first = svc.run_tool("dummy_intrusive", {"target": "example.com"}, timeout_seconds=15)
    assert not first.ok
    assert first.approval_id is not None
    assert svc.decide_approval(first.approval_id, approve=True) is not None

    # Replaying with a larger timeout must be rejected.
    tampered = svc.run_tool(
        "dummy_intrusive",
        {"target": "example.com"},
        approval_id=first.approval_id,
        timeout_seconds=300,
    )
    assert not tampered.ok
    assert tampered.error is not None
    assert tampered.error.code == ErrorCode.APPROVAL_REQUIRED

    # Matching timeout succeeds once.
    ok_run = svc.run_tool(
        "dummy_intrusive",
        {"target": "example.com"},
        approval_id=first.approval_id,
        timeout_seconds=15,
    )
    assert ok_run.ok

    # Replay after consumption is rejected.
    replay = svc.run_tool(
        "dummy_intrusive",
        {"target": "example.com"},
        approval_id=first.approval_id,
        timeout_seconds=15,
    )
    assert not replay.ok
    assert replay.error is not None
    assert replay.error.code == ErrorCode.APPROVAL_REQUIRED


def test_settings_allow_private_ips_defaults_false_and_propagates(
    tmp_path: Path, monkeypatch: object
) -> None:
    default_settings = CyberCoreSettings(state_dir=tmp_path / "s1")
    assert default_settings.allow_private_ips is False
    assert default_settings.build_scope_policy().allow_private_ips is False

    monkeypatch.setenv("CYBERCORE_ALLOW_PRIVATE_IPS", "true")  # type: ignore[attr-defined]
    opt_in = CyberCoreSettings(state_dir=tmp_path / "s2")
    assert opt_in.allow_private_ips is True
    assert opt_in.build_scope_policy().allow_private_ips is True


def test_service_rejects_unbounded_timeout_override(tmp_path: Path) -> None:
    svc = CyberCoreService(
        settings=CyberCoreSettings(
            state_dir=tmp_path / "state",
            allow_all_targets=True,
            allow_private_ips=True,
        )
    )
    too_low = svc.run_tool("http_probe", {"target": "http://127.0.0.1/"}, timeout_seconds=0)
    assert not too_low.ok
    assert too_low.error is not None
    assert too_low.error.code == ErrorCode.INVALID_INPUT

    too_high = svc.run_tool("http_probe", {"target": "http://127.0.0.1/"}, timeout_seconds=99999)
    assert not too_high.ok
    assert too_high.error is not None
    assert too_high.error.code == ErrorCode.INVALID_INPUT
