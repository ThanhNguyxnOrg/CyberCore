"""Thin FastMCP server exposing CyberCore's focused governance and tool surface."""

from __future__ import annotations

from typing import Any

from fastmcp import FastMCP

from cybercore.core.service import CyberCoreService
from cybercore.domain.models import ApprovalStatus


def create_mcp_server(service: CyberCoreService | None = None) -> FastMCP:
    """Create a FastMCP server bound to a CyberCoreService instance (11 tools total)."""
    svc = service or CyberCoreService()
    mcp = FastMCP("CyberCore")

    @mcp.tool
    def health_check() -> dict[str, Any]:
        """Return CyberCore runtime health, version, session, and platform details."""
        return svc.health_check()

    @mcp.tool
    def doctor() -> dict[str, Any]:
        """Probe all registered adapters and report binary availability and remediation."""
        return svc.doctor()

    @mcp.tool
    def list_tools(category: str | None = None) -> list[dict[str, Any]]:
        """List registered tool manifests, optionally filtered by category."""
        return [m.model_dump(mode="json") for m in svc.list_tools(category=category)]

    @mcp.tool
    def describe_tool(name: str) -> dict[str, Any]:
        """Return the manifest, JSON input schema, and install hint for one tool."""
        desc = svc.describe_tool(name)
        if desc is None:
            return {"ok": False, "error": f"Tool '{name}' is not registered."}
        return {"ok": True, **desc}

    @mcp.tool
    def run_tool(
        name: str,
        arguments: dict[str, Any] | None = None,
        approval_id: str | None = None,
        timeout_seconds: int | None = None,
    ) -> dict[str, Any]:
        """Execute a registered tool through CyberCore's scope, risk, and evidence pipeline."""
        resp = svc.run_tool(
            name,
            arguments=arguments,
            approval_id=approval_id,
            timeout_seconds=timeout_seconds,
        )
        return resp.model_dump(mode="json")

    @mcp.tool
    def list_evidence(limit: int = 50, tool: str | None = None) -> list[dict[str, Any]]:
        """List recent Evidence records stored in the local JSONL evidence store."""
        return [r.model_dump(mode="json") for r in svc.list_evidence(limit=limit, tool=tool)]

    @mcp.tool
    def get_evidence(evidence_id: str) -> dict[str, Any]:
        """Retrieve a single Evidence record with full provenance metadata."""
        rec = svc.get_evidence(evidence_id)
        if rec is None:
            return {"ok": False, "error": f"Evidence '{evidence_id}' not found."}
        return {"ok": True, "evidence": rec.model_dump(mode="json")}

    @mcp.tool
    def read_output(ref: str, offset: int = 0, limit: int = 4000) -> dict[str, Any]:
        """Read a bounded page of raw stdout/stderr referenced by an Evidence record."""
        try:
            return {"ok": True, **svc.read_output(ref, offset=offset, limit=limit)}
        except (ValueError, FileNotFoundError) as exc:
            return {"ok": False, "error": str(exc)}

    @mcp.tool
    def export_sarif(tool: str | None = None) -> dict[str, Any]:
        """Export recorded findings as a SARIF 2.1.0 JSON document."""
        return svc.export_sarif(tool=tool)

    @mcp.tool
    def list_approvals(status: str | None = None) -> list[dict[str, Any]]:
        """List approval tickets (optionally filtered by pending/approved/denied)."""
        parsed_status = ApprovalStatus(status) if status else None
        return [t.model_dump(mode="json") for t in svc.list_approvals(status=parsed_status)]

    @mcp.tool
    def approve_action(approval_id: str, approve: bool = True) -> dict[str, Any]:
        """Approve or deny a pending risk-gated action ticket."""
        ticket = svc.decide_approval(approval_id, approve=approve)
        if ticket is None:
            return {"ok": False, "error": f"Approval ticket '{approval_id}' not found."}
        return {"ok": True, "approval": ticket.model_dump(mode="json")}

    return mcp
