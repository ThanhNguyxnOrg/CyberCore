import asyncio
import json
from pathlib import Path

from typer.testing import CliRunner

from cybercore.cli.main import app
from cybercore.core.config import CyberCoreSettings
from cybercore.core.service import CyberCoreService
from cybercore.mcp.server import create_mcp_server
from cybercore.mcp.setup import write_client_config

runner = CliRunner()


def test_cli_tools_and_doctor_json() -> None:
    res_tools = runner.invoke(app, ["tools", "--json"])
    assert res_tools.exit_code == 0
    names = {item["name"] for item in json.loads(res_tools.stdout)}
    assert names == {"http_probe", "nmap", "pd_httpx", "subfinder", "nuclei", "trivy", "gitleaks"}

    res_doctor = runner.invoke(app, ["doctor", "--json"])
    assert res_doctor.exit_code == 0
    doctor_data = json.loads(res_doctor.stdout)
    assert "http_probe" in doctor_data["available_tools"]


def test_cli_mcp_refuses_non_loopback_host() -> None:
    res = runner.invoke(
        app,
        ["mcp", "serve", "--transport", "http", "--host", "0.0.0.0"],  # noqa: S104
    )
    assert res.exit_code == 1
    assert "loopback" in res.stderr.lower()


def test_cli_approvals_decide_requires_explicit_flag(tmp_path: Path) -> None:
    res_none = runner.invoke(app, ["approvals", "decide", "abc123", "--state-dir", str(tmp_path)])
    assert res_none.exit_code == 1
    assert "exactly one" in res_none.stderr.lower()

    res_both = runner.invoke(
        app,
        ["approvals", "decide", "abc123", "--approve", "--deny", "--state-dir", str(tmp_path)],
    )
    assert res_both.exit_code == 1
    assert "exactly one" in res_both.stderr.lower()


def test_cli_run_rejects_unbounded_timeout(tmp_path: Path) -> None:
    res = runner.invoke(
        app,
        [
            "run",
            "http_probe",
            "--target",
            "http://127.0.0.1/",
            "--timeout",
            "99999",
            "--state-dir",
            str(tmp_path),
        ],
    )
    assert res.exit_code != 0


def test_mcp_setup_merges_and_backs_up(tmp_path: Path) -> None:
    cfg_path = tmp_path / "claude_desktop_config.json"
    cfg_path.write_text(
        json.dumps({"mcpServers": {"existing": {"command": "echo"}}}), encoding="utf-8"
    )

    result = write_client_config(
        "claude", cfg_path, command="cybercore", allowed_hosts=["example.com"]
    )
    assert result["backup"] is not None
    assert Path(result["backup"]).exists()

    merged = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert "existing" in merged["mcpServers"]
    assert "cybercore" in merged["mcpServers"]

    opencode_path = tmp_path / "opencode.json"
    write_client_config("opencode", opencode_path, command="cybercore")
    oc = json.loads(opencode_path.read_text(encoding="utf-8"))
    assert oc["mcp"]["cybercore"]["type"] == "local"


def test_fastmcp_exposes_focused_tool_surface(tmp_path: Path) -> None:
    svc = CyberCoreService(settings=CyberCoreSettings(state_dir=tmp_path / "state"))
    mcp = create_mcp_server(svc)
    tools = asyncio.run(mcp.list_tools())
    tool_names = {t.name for t in tools}
    assert len(tool_names) == 12
    assert "approve_action" not in tool_names
    assert {
        "health_check",
        "doctor",
        "list_tools",
        "describe_tool",
        "run_tool",
        "export_sarif",
        "list_approvals",
        "list_workflows",
        "run_workflow",
    }.issubset(tool_names)
