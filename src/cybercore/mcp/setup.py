"""Additive, backup-safe MCP config generators for Claude, Codex, and OpenCode."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any, Literal

ClientName = Literal["claude", "codex", "opencode"]


def build_client_config(
    client: ClientName,
    *,
    command: str | None = None,
    allowed_hosts: list[str] | None = None,
    allowed_cidrs: list[str] | None = None,
) -> dict[str, Any]:
    """Build the MCP registration payload for Claude, Codex, or OpenCode."""
    executable = command or shutil.which("cybercore") or sys.executable
    args = (
        ["mcp", "serve"]
        if executable != sys.executable
        else ["-m", "cybercore.cli.main", "mcp", "serve"]
    )
    env: dict[str, str] = {}
    if allowed_hosts:
        env["CYBERCORE_ALLOWED_HOSTS"] = json.dumps(allowed_hosts)
    if allowed_cidrs:
        env["CYBERCORE_ALLOWED_CIDRS"] = json.dumps(allowed_cidrs)

    if client == "opencode":
        entry: dict[str, Any] = {
            "type": "local",
            "command": [executable, *args],
            "enabled": True,
        }
        if env:
            entry["environment"] = env
        return {"mcp": {"cybercore": entry}}

    server_entry: dict[str, Any] = {"command": executable, "args": args}
    if env:
        server_entry["env"] = env
    return {"mcpServers": {"cybercore": server_entry}}


def write_client_config(
    client: ClientName,
    target_path: Path,
    *,
    command: str | None = None,
    allowed_hosts: list[str] | None = None,
    allowed_cidrs: list[str] | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Merge CyberCore into an existing JSON config file with automatic backup."""
    fragment = build_client_config(
        client,
        command=command,
        allowed_hosts=allowed_hosts,
        allowed_cidrs=allowed_cidrs,
    )
    existing: dict[str, Any] = {}
    if target_path.exists():
        existing = json.loads(target_path.read_text(encoding="utf-8"))

    merged = dict(existing)
    top_key = "mcp" if client == "opencode" else "mcpServers"
    current_section = merged.get(top_key)
    if not isinstance(current_section, dict):
        current_section = {}
    updated_section = dict(current_section)
    updated_section["cybercore"] = fragment[top_key]["cybercore"]
    merged[top_key] = updated_section

    backup_path: Path | None = None
    if not dry_run:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        if target_path.exists():
            backup_path = target_path.with_suffix(target_path.suffix + ".bak")
            shutil.copy2(target_path, backup_path)
        target_path.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")

    return {
        "client": client,
        "path": str(target_path),
        "dry_run": dry_run,
        "backup": str(backup_path) if backup_path else None,
        "config": fragment,
    }
