"""Thin Typer CLI calling the exact same CyberCoreService used by the MCP server."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table

from cybercore.core.config import CyberCoreSettings
from cybercore.core.service import CyberCoreService
from cybercore.domain.models import ApprovalStatus
from cybercore.evidence.store import write_sarif
from cybercore.mcp.server import create_mcp_server
from cybercore.mcp.setup import ClientName, build_client_config, write_client_config
from cybercore.workflows.engine import WorkflowRunner, load_workflow_yaml

app = typer.Typer(
    name="cybercore",
    help="Self-hosted, model-agnostic cybersecurity execution and governance core.",
    no_args_is_help=True,
)
mcp_app = typer.Typer(help="Run or configure the CyberCore FastMCP server.")
evidence_app = typer.Typer(help="Inspect stored evidence and export SARIF 2.1.0.")
approval_app = typer.Typer(help="Review and decide pending risk-gated action tickets.")
workflow_app = typer.Typer(help="List, inspect, and execute declarative YAML workflows.")
app.add_typer(mcp_app, name="mcp")
app.add_typer(evidence_app, name="evidence")
app.add_typer(approval_app, name="approvals")
app.add_typer(workflow_app, name="workflows")

console = Console()


def _make_service(state_dir: Path | None = None) -> CyberCoreService:
    settings = CyberCoreSettings(state_dir=state_dir) if state_dir else CyberCoreSettings()
    return CyberCoreService(settings=settings)


def _emit_json(payload: Any) -> None:
    typer.echo(json.dumps(payload, indent=2, default=str))


@app.command()
def doctor(
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON output.")] = False,
    state_dir: Annotated[Path | None, typer.Option("--state-dir")] = None,
) -> None:
    """Probe registered adapters and report availability across platforms."""
    svc = _make_service(state_dir)
    result = svc.doctor()
    if json_output:
        _emit_json(result)
        return
    table = Table(title=f"CyberCore Doctor ({result['platform']})")
    table.add_column("Tool", style="cyan")
    table.add_column("Status")
    table.add_column("Version / Reason")
    table.add_column("Binary")
    for p in result["probes"]:
        status = "[green]available[/green]" if p["available"] else "[yellow]unavailable[/yellow]"
        table.add_row(
            p["tool"],
            status,
            p.get("version") or p.get("reason") or "",
            p.get("binary_path") or "-",
        )
    console.print(table)


@app.command()
def tools(
    category: Annotated[str | None, typer.Option("--category")] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON output.")] = False,
) -> None:
    """List registered CyberCore tool adapters."""
    svc = _make_service()
    manifests = svc.list_tools(category=category)
    if json_output:
        _emit_json([m.model_dump(mode="json") for m in manifests])
        return
    table = Table(title="CyberCore Tools")
    table.add_column("Name", style="cyan")
    table.add_column("Category")
    table.add_column("Risk")
    table.add_column("Summary")
    for m in manifests:
        table.add_row(m.name, m.category, m.risk_level.value, m.summary)
    console.print(table)


@app.command()
def describe(name: str) -> None:
    """Show manifest and JSON input schema for a registered tool."""
    svc = _make_service()
    info = svc.describe_tool(name)
    if info is None:
        typer.echo(f"Tool '{name}' not found.", err=True)
        raise typer.Exit(code=1)
    _emit_json(info)


@app.command()
def run(
    tool: str,
    target: Annotated[str | None, typer.Option("--target", "-t")] = None,
    args_json: Annotated[
        str | None, typer.Option("--args", help="JSON object of arguments.")
    ] = None,
    allow_scope: Annotated[
        bool, typer.Option("--allow-scope", help="Allow this target for the current invocation.")
    ] = False,
    approval_id: Annotated[str | None, typer.Option("--approval-id")] = None,
    timeout: Annotated[int | None, typer.Option("--timeout", min=1, max=3600)] = None,
    state_dir: Annotated[Path | None, typer.Option("--state-dir")] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON output.")] = False,
) -> None:
    """Execute a tool through CyberCore's scope, risk, and evidence pipeline."""
    svc = _make_service(state_dir)
    payload: dict[str, Any] = {}
    if args_json:
        try:
            parsed = json.loads(args_json)
        except json.JSONDecodeError as exc:
            typer.echo(f"Invalid --args JSON: {exc}", err=True)
            raise typer.Exit(code=1) from exc
        if not isinstance(parsed, dict):
            typer.echo("--args must be a JSON object.", err=True)
            raise typer.Exit(code=1)
        payload = parsed
    if target is not None:
        payload["target"] = target

    resp = svc.run_tool(
        tool,
        arguments=payload,
        approval_id=approval_id,
        allow_scope=allow_scope,
        timeout_seconds=timeout,
    )
    if json_output:
        _emit_json(resp.model_dump(mode="json"))
    elif resp.ok:
        console.print(f"[green]OK[/green] {resp.summary}")
        if resp.evidence_id:
            console.print(f"Evidence: {resp.evidence_id} (stdout_ref={resp.stdout_ref})")
        if resp.findings:
            console.print(f"Findings: {len(resp.findings)}")
    else:
        err = resp.error
        msg = err.message if err else "Execution failed."
        console.print(f"[red]ERROR[/red] {msg}")
        if err and err.remediation:
            console.print(f"Hint: {err.remediation}")
        if resp.approval_id:
            console.print(f"Approval ticket: {resp.approval_id}")

    if not resp.ok:
        raise typer.Exit(code=1)


@evidence_app.command("list")
def evidence_list(
    limit: Annotated[int, typer.Option("--limit")] = 20,
    tool: Annotated[str | None, typer.Option("--tool")] = None,
    state_dir: Annotated[Path | None, typer.Option("--state-dir")] = None,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """List recorded evidence entries."""
    svc = _make_service(state_dir)
    records = svc.list_evidence(limit=limit, tool=tool)
    if json_output:
        _emit_json([r.model_dump(mode="json") for r in records])
        return
    table = Table(title="CyberCore Evidence")
    table.add_column("ID", style="cyan")
    table.add_column("Tool")
    table.add_column("Target")
    table.add_column("Findings")
    table.add_column("Summary")
    for r in records:
        table.add_row(r.id, r.tool, r.target or "-", str(len(r.findings)), r.summary)
    console.print(table)


@evidence_app.command("sarif")
def evidence_sarif(
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
    tool: Annotated[str | None, typer.Option("--tool")] = None,
    state_dir: Annotated[Path | None, typer.Option("--state-dir")] = None,
) -> None:
    """Export findings to SARIF 2.1.0."""
    svc = _make_service(state_dir)
    if output is not None:
        records = svc.list_evidence(limit=10000, tool=tool)
        write_sarif(records, output)
        typer.echo(f"Wrote SARIF 2.1.0 to {output}")
    else:
        _emit_json(svc.export_sarif(tool=tool))


@approval_app.command("list")
def approvals_list(
    status: Annotated[str | None, typer.Option("--status")] = None,
    state_dir: Annotated[Path | None, typer.Option("--state-dir")] = None,
) -> None:
    """List approval tickets."""
    svc = _make_service(state_dir)
    parsed: ApprovalStatus | None = None
    if status is not None:
        try:
            parsed = ApprovalStatus(status)
        except ValueError as exc:
            typer.echo(
                f"Invalid status '{status}'. Expected pending, approved, or denied.",
                err=True,
            )
            raise typer.Exit(code=1) from exc
    _emit_json([t.model_dump(mode="json") for t in svc.list_approvals(status=parsed)])


@approval_app.command("decide")
def approvals_decide(
    approval_id: str,
    approve: Annotated[bool, typer.Option("--approve", help="Approve the ticket.")] = False,
    deny: Annotated[bool, typer.Option("--deny", help="Deny the ticket.")] = False,
    state_dir: Annotated[Path | None, typer.Option("--state-dir")] = None,
) -> None:
    """Explicitly approve or deny a pending ticket."""
    if approve == deny:
        typer.echo("Specify exactly one of --approve or --deny.", err=True)
        raise typer.Exit(code=1)
    svc = _make_service(state_dir)
    ticket = svc.decide_approval(approval_id, approve=approve)
    if ticket is None:
        typer.echo(
            f"Pending approval ticket '{approval_id}' not found or already decided.",
            err=True,
        )
        raise typer.Exit(code=1)
    _emit_json(ticket.model_dump(mode="json"))


@mcp_app.command("serve")
def mcp_serve(
    transport: Annotated[str, typer.Option("--transport")] = "stdio",
    host: Annotated[str, typer.Option("--host")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port")] = 8181,
    state_dir: Annotated[Path | None, typer.Option("--state-dir")] = None,
) -> None:
    """Start the CyberCore FastMCP server (defaults to stdio)."""
    if transport not in {"stdio", "http", "sse"}:
        typer.echo("Unsupported transport. Choose stdio, http, or sse.", err=True)
        raise typer.Exit(code=1)
    if transport in {"http", "sse"} and host not in {"127.0.0.1", "localhost", "::1"}:
        typer.echo(
            "Refusing to bind non-loopback host by default for security. Use 127.0.0.1.",
            err=True,
        )
        raise typer.Exit(code=1)
    svc = _make_service(state_dir)
    server = create_mcp_server(svc)
    if transport == "stdio":
        server.run(transport="stdio", show_banner=False)
    else:
        server.run(transport=transport, host=host, port=port, show_banner=False)  # type: ignore[arg-type]


@mcp_app.command("setup")
def mcp_setup(
    client: Annotated[ClientName, typer.Argument(help="claude, codex, or opencode")],
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
) -> None:
    """Generate or safely merge CyberCore MCP config for Claude, Codex, or OpenCode."""
    if output is None:
        _emit_json(build_client_config(client))
        return
    result = write_client_config(client, output, dry_run=dry_run)
    _emit_json(result)


@workflow_app.command("list")
def workflows_list(
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON output.")] = False,
) -> None:
    """List available declarative YAML workflows."""
    svc = _make_service()
    items = svc.list_workflows()
    if json_output:
        _emit_json(items)
        return
    table = Table(title="CyberCore Workflows")
    table.add_column("Name", style="cyan")
    table.add_column("Version")
    table.add_column("Steps")
    table.add_column("Description")
    for wf in items:
        table.add_row(wf["name"], wf["version"], str(wf["step_count"]), wf["description"])
    console.print(table)


@workflow_app.command("show")
def workflows_show(name: str) -> None:
    """Show the parsed definition of a built-in workflow."""
    svc = _make_service()
    wf = svc.get_workflow(name)
    if wf is None:
        typer.echo(f"Workflow '{name}' not found.", err=True)
        raise typer.Exit(code=1)
    _emit_json(wf.model_dump(mode="json"))


@workflow_app.command("run")
def workflows_run(
    name_or_path: str,
    inputs_json: Annotated[
        str | None, typer.Option("--inputs", help="JSON object of workflow inputs.")
    ] = None,
    allow_scope: Annotated[bool, typer.Option("--allow-scope")] = False,
    state_dir: Annotated[Path | None, typer.Option("--state-dir")] = None,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Run a built-in workflow by name or a local YAML file by path."""
    svc = _make_service(state_dir)
    inputs: dict[str, Any] = {}
    if inputs_json:
        try:
            parsed = json.loads(inputs_json)
        except json.JSONDecodeError as exc:
            typer.echo(f"Invalid --inputs JSON: {exc}", err=True)
            raise typer.Exit(code=1) from exc
        if not isinstance(parsed, dict):
            typer.echo("--inputs must be a JSON object.", err=True)
            raise typer.Exit(code=1)
        inputs = parsed

    candidate = Path(name_or_path)
    if candidate.is_file():
        wf = load_workflow_yaml(candidate)
        res = WorkflowRunner(svc).run(wf, inputs=inputs, allow_scope=allow_scope)
    else:
        found = svc.run_workflow(name_or_path, inputs=inputs, allow_scope=allow_scope)
        if found is None:
            typer.echo(f"Workflow '{name_or_path}' not found.", err=True)
            raise typer.Exit(code=1)
        res = found

    if json_output:
        _emit_json(res.model_dump(mode="json"))
    else:
        tag = "[green]OK[/green]" if res.ok else "[red]FAILED[/red]"
        console.print(
            f"{tag} {res.workflow}: completed={res.completed_steps} "
            f"skipped={res.skipped_steps} failed={res.failed_steps} blocked={res.blocked_steps}"
        )
    if not res.ok:
        raise typer.Exit(code=1)
