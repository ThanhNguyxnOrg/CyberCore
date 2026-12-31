"""ProjectDiscovery Nuclei adapter (intrusive, single-use approval bound to scan config)."""

from __future__ import annotations

import json
import re
from pathlib import PurePosixPath, PureWindowsPath
from typing import Literal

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

_TAG_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
_SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


class NucleiInput(BaseModel):
    """Input schema for approval-gated ProjectDiscovery Nuclei scans."""

    target: str = Field(description="Single target URL or hostname within authorized scope.")
    templates: list[str] = Field(
        min_length=1,
        description="Required explicit relative local template file or directory paths.",
    )
    tags: list[str] | None = Field(
        default=None,
        description="Optional template tag filter (e.g. ['headers', 'misconfig']).",
    )
    severity: list[Literal["info", "low", "medium", "high", "critical"]] | None = Field(
        default=None,
        description="Optional severity filter.",
    )
    rate_limit: int = Field(default=25, ge=1, le=150, description="Max requests per second.")
    disable_interactsh: bool = Field(
        default=True,
        description="Disable external OAST/Interactsh callbacks by default.",
    )
    disable_redirects: bool = Field(
        default=True,
        description="Disable HTTP redirects inside templates so scope cannot be bypassed.",
    )

    @field_validator("target")
    @classmethod
    def _validate_single_target(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or cleaned.startswith("-"):
            raise ValueError(f"Invalid Nuclei target: {value!r}")
        if any(ch in cleaned for ch in (",", " ", "\t", "\n", "\r")):
            raise ValueError("Nuclei target must be a single URL or hostname (no lists/spaces).")
        return cleaned

    @field_validator("templates")
    @classmethod
    def _validate_templates(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("Nuclei requires at least one explicit template path.")
        cleaned: list[str] = []
        for tpl in value:
            item = tpl.strip()
            if (
                not item
                or ".." in item
                or item.startswith(("/", "\\", "-"))
                or bool(re.match(r"^[a-zA-Z]:", item))
                or PureWindowsPath(item).is_absolute()
                or PurePosixPath(item).is_absolute()
            ):
                raise ValueError(f"Unsafe or invalid Nuclei template selector: {tpl!r}")
            cleaned.append(item)
        return cleaned

    @field_validator("tags")
    @classmethod
    def _validate_tags(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        cleaned: list[str] = []
        for tag in value:
            item = tag.strip().lower()
            if not item or not _TAG_RE.match(item):
                raise ValueError(f"Invalid Nuclei tag: {tag!r}")
            cleaned.append(item)
        return cleaned


def _is_projectdiscovery_nuclei(output: str) -> bool:
    low = output.lower()
    return "projectdiscovery" in low or "nuclei engine version" in low or "current version:" in low


class NucleiAdapter(ToolAdapter):
    """Wraps ProjectDiscovery Nuclei as RiskLevel.INTRUSIVE with JSONL -> SARIF mapping."""

    manifest = ToolManifest(
        name="nuclei",
        version="0.1.0",
        category="scanner",
        summary=(
            "Template-based vulnerability scanning via ProjectDiscovery Nuclei "
            "(intrusive; requires single-use approval bound to exact scan config)."
        ),
        risk_level=RiskLevel.INTRUSIVE,
        binary="nuclei",
        requires_target=True,
        tags=["vuln", "scanner", "templates", "projectdiscovery", "jsonl", "intrusive"],
    )
    input_model = NucleiInput

    def install_hint(self) -> str:
        return (
            "Install ProjectDiscovery nuclei: "
            "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest "
            "or download from https://github.com/projectdiscovery/nuclei/releases"
        )

    def probe(self, backend: ExecutionBackend) -> ProbeResult:
        base = super().probe(backend)
        if not base.available or not base.binary_path:
            return base
        res = backend.execute([base.binary_path, "-version"], timeout_seconds=10)
        combined = f"{res.stdout}\n{res.stderr}".strip()
        if not _is_projectdiscovery_nuclei(combined):
            return ProbeResult(
                tool=self.manifest.name,
                available=False,
                binary_path=base.binary_path,
                reason=f"Binary at '{base.binary_path}' is not ProjectDiscovery nuclei.",
                remediation=self.install_hint(),
            )
        version_line = next((ln.strip() for ln in combined.splitlines() if ln.strip()), None)
        return ProbeResult(
            tool=self.manifest.name,
            available=True,
            binary_path=base.binary_path,
            version=version_line,
            reason="ProjectDiscovery nuclei verified.",
        )

    def build_command(self, params: BaseModel, binary_path: str | None = None) -> list[str]:
        cfg = NucleiInput.model_validate(params)
        cmd = [
            binary_path or "nuclei",
            "-u",
            cfg.target,
            "-jsonl",
            "-silent",
            "-disable-update-check",
            "-rate-limit",
            str(cfg.rate_limit),
        ]
        if cfg.disable_interactsh:
            cmd.append("-no-interactsh")
        if cfg.disable_redirects:
            cmd.append("-disable-redirects")
        if cfg.templates:
            for tpl in cfg.templates:
                cmd.extend(["-t", tpl])
        if cfg.tags:
            cmd.extend(["-tags", ",".join(cfg.tags)])
        if cfg.severity:
            cmd.extend(["-severity", ",".join(cfg.severity)])
        return cmd

    def parse_output(self, result: ExecutionResult, params: BaseModel) -> ParsedToolOutput:
        cfg = NucleiInput.model_validate(params)
        records: list[dict[str, object]] = []
        findings: list[Finding] = []
        invalid_lines = 0

        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                invalid_lines += 1
                continue
            records.append(item)
            info = item.get("info") if isinstance(item.get("info"), dict) else {}
            template_id = str(item.get("template-id") or "unknown")
            name = str(info.get("name") or template_id)
            raw_sev = str(info.get("severity") or "info").lower()
            sev = _SEVERITY_MAP.get(raw_sev, Severity.INFO)
            matched = str(item.get("matched-at") or item.get("host") or cfg.target)
            desc = str(info.get("description") or name)
            findings.append(
                Finding(
                    rule_id=f"nuclei.{template_id}",
                    title=name,
                    severity=sev,
                    target=matched,
                    description=desc,
                    evidence={
                        "template_id": template_id,
                        "matched_at": matched,
                        "type": item.get("type"),
                        "matcher_name": item.get("matcher-name"),
                    },
                )
            )

        limitations = [
            "Raw JSONL is preserved in stdout_ref; export SARIF via export_sarif for CI/CD."
        ]
        if invalid_lines:
            limitations.append(f"Skipped {invalid_lines} non-JSON line(s).")
        return ParsedToolOutput(
            summary=f"nuclei reported {len(findings)} finding(s) for {cfg.target}.",
            data={"target": cfg.target, "count": len(findings), "matches": records},
            findings=findings,
            limitations=limitations,
        )
