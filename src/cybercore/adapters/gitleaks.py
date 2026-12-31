"""Gitleaks secret-detection adapter with strict path scope and value redaction."""

from __future__ import annotations

import json
import re
from pathlib import Path

from pydantic import BaseModel, Field, field_validator

from cybercore.domain.models import (
    ExecutionResult,
    Finding,
    ProbeResult,
    RiskLevel,
    Severity,
    ToolManifest,
)
from cybercore.runtime.local import ExecutionBackend
from cybercore.sdk.adapter import ParsedToolOutput, ToolAdapter

_MIN_GITLEAKS_VERSION = (8, 21, 3)
_SEMVER_RE = re.compile(r"\bv?(\d+)\.(\d+)\.(\d+)\b")


def _parse_semver(text: str) -> tuple[int, int, int] | None:
    match = _SEMVER_RE.search(text)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def redact_gitleaks_secrets(raw_stdout: str) -> str:
    """Redact plaintext ``Secret`` and ``Match`` fields before persisting to OutputStore."""
    stripped = raw_stdout.strip()
    if not stripped:
        return raw_stdout
    try:
        items = json.loads(stripped)
    except json.JSONDecodeError:
        return "[REDACTED: non-JSON gitleaks output]"
    if not isinstance(items, list):
        return "[REDACTED: unexpected gitleaks JSON shape]"
    sanitized: list[object] = []
    for item in items:
        if not isinstance(item, dict):
            sanitized.append("[REDACTED]")
            continue
        if "Secret" in item:
            item["Secret"] = "[REDACTED]"  # noqa: S105
        if "Match" in item:
            item["Match"] = "[REDACTED]"
        sanitized.append(item)
    return json.dumps(sanitized)


class GitleaksInput(BaseModel):
    """Input schema for bounded read-only Gitleaks repository scans."""

    target: str = Field(description="Local directory path within ScopePolicy.allowed_paths.")
    no_git: bool = Field(
        default=True,
        description="Scan files directly without requiring git history.",
    )

    @field_validator("target")
    @classmethod
    def _validate_target(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or cleaned.startswith("-"):
            raise ValueError(f"Invalid Gitleaks target path: {value!r}")
        return cleaned


class GitleaksAdapter(ToolAdapter):
    """Wraps Gitleaks JSON output with full secret redaction and allowed_paths enforcement."""

    manifest = ToolManifest(
        name="gitleaks",
        version="0.1.0",
        category="sast",
        summary=(
            "Secret detection via Gitleaks (read-only; restricted to ScopePolicy.allowed_paths "
            "with full secret/match redaction)."
        ),
        risk_level=RiskLevel.READ_ONLY,
        binary="gitleaks",
        requires_target=False,
        tags=["blue-team", "sast", "secrets", "devsecops", "json"],
    )
    input_model = GitleaksInput

    def install_hint(self) -> str:
        return (
            "Windows: winget install Gitleaks.Gitleaks | "
            "Linux/Kali: https://github.com/gitleaks/gitleaks/releases"
        )

    def probe(self, backend: ExecutionBackend) -> ProbeResult:
        base = super().probe(backend)
        if not base.available or not base.binary_path:
            return base
        try:
            res = backend.execute([base.binary_path, "version"], timeout_seconds=10)
        except OSError as exc:
            return ProbeResult(
                tool=self.manifest.name,
                available=False,
                binary_path=base.binary_path,
                reason=f"Failed to execute gitleaks version probe: {exc}",
                remediation=self.install_hint(),
            )
        if res.timed_out or res.exit_code != 0:
            return ProbeResult(
                tool=self.manifest.name,
                available=False,
                binary_path=base.binary_path,
                reason=(
                    f"Gitleaks version probe failed "
                    f"(exit={res.exit_code}, timeout={res.timed_out})."
                ),
                remediation=self.install_hint(),
            )
        combined = f"{res.stdout}\n{res.stderr}".strip()
        parsed_ver = _parse_semver(combined)
        if parsed_ver is None:
            return ProbeResult(
                tool=self.manifest.name,
                available=False,
                binary_path=base.binary_path,
                reason=f"Could not parse Gitleaks version from output: {combined!r}",
                remediation=(
                    "Install Gitleaks >= 8.21.3 (required for --report-path - stdout JSON)."
                ),
            )
        if parsed_ver < _MIN_GITLEAKS_VERSION:
            ver_str = ".".join(str(p) for p in parsed_ver)
            return ProbeResult(
                tool=self.manifest.name,
                available=False,
                binary_path=base.binary_path,
                version=ver_str,
                reason=(
                    f"Gitleaks {ver_str} is below minimum supported version 8.21.3 "
                    "(required for --report-path - stdout JSON)."
                ),
                remediation="Upgrade Gitleaks to >= 8.21.3.",
            )
        ver_str = ".".join(str(p) for p in parsed_ver)
        return ProbeResult(
            tool=self.manifest.name,
            available=True,
            binary_path=base.binary_path,
            version=ver_str,
            reason="Gitleaks binary verified.",
        )

    def build_command(self, params: BaseModel, binary_path: str | None = None) -> list[str]:
        cfg = GitleaksInput.model_validate(params)
        cmd = [
            binary_path or "gitleaks",
            "detect",
            "--source",
            cfg.target,
            "--report-format",
            "json",
            "--report-path",
            "-",
            "--no-banner",
            "--ignore-gitleaks-allow",
            "--redact",
            "--exit-code",
            "0",
        ]
        if cfg.no_git:
            cmd.append("--no-git")
        return cmd

    def parse_output(self, result: ExecutionResult, params: BaseModel) -> ParsedToolOutput:
        cfg = GitleaksInput.model_validate(params)
        raw = result.stdout.strip()
        limitations = ["All secret and match values are redacted before storage and reporting."]
        target_path = Path(cfg.target)
        for sup_file in (".gitleaks.toml", ".gitleaksignore"):
            if (target_path / sup_file).exists():
                limitations.append(
                    f"Target repository contains '{sup_file}' which may suppress findings."
                )

        if not raw:
            if result.exit_code != 0:
                return ParsedToolOutput(
                    summary=(
                        f"gitleaks failed for {cfg.target} (exit={result.exit_code}, no output)."
                    ),
                    data={"target": cfg.target, "count": 0, "parse_error": True},
                    limitations=limitations,
                )
            return ParsedToolOutput(
                summary=(
                    f"gitleaks produced empty stdout for {cfg.target} (exit=0); "
                    "missing JSON report cannot be treated as a clean scan."
                ),
                data={"target": cfg.target, "count": 0, "parse_error": True},
                limitations=[
                    *limitations,
                    "Empty stdout from gitleaks; expected a JSON array report.",
                ],
            )
        try:
            items = json.loads(raw)
        except json.JSONDecodeError as exc:
            return ParsedToolOutput(
                summary=f"Failed to parse gitleaks JSON: {exc}",
                data={"target": cfg.target, "count": 0, "parse_error": True},
                limitations=["Malformed JSON output from gitleaks."],
            )
        if not isinstance(items, list):
            return ParsedToolOutput(
                summary="Unexpected gitleaks JSON shape (expected JSON array).",
                data={"target": cfg.target, "count": 0, "parse_error": True},
                limitations=["Unexpected non-list JSON report from gitleaks."],
            )

        findings: list[Finding] = []
        for item in items:
            if not isinstance(item, dict):
                return ParsedToolOutput(
                    summary="Invalid non-object entry in gitleaks JSON report.",
                    data={"target": cfg.target, "count": 0, "parse_error": True},
                    limitations=["Gitleaks JSON array contained a non-object entry."],
                )
            rule_id = str(item.get("RuleID") or "unknown")
            file_path = str(item.get("File") or cfg.target)
            findings.append(
                Finding(
                    rule_id=f"gitleaks.{rule_id}",
                    title=str(item.get("Description") or f"Secret detected: {rule_id}"),
                    severity=Severity.HIGH,
                    target=file_path,
                    description=f"Potential secret detected ({rule_id}); value redacted.",
                    evidence={
                        "rule_id": rule_id,
                        "file": file_path,
                        "start_line": item.get("StartLine"),
                        "end_line": item.get("EndLine"),
                        "secret_redacted": True,
                    },
                )
            )
        return ParsedToolOutput(
            summary=f"gitleaks found {len(findings)} secret(s) in {cfg.target}.",
            data={"target": cfg.target, "count": len(findings)},
            findings=findings,
            limitations=limitations,
        )
