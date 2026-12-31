"""Aqua Trivy adapter for bounded filesystem and container image scanning."""

from __future__ import annotations

import json
import re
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

_IMAGE_REF_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/:@-]*$")
_SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "unknown": Severity.INFO,
}


def _redact_code_lines(obj: dict[str, object]) -> None:
    code = obj.get("Code")
    if not isinstance(code, dict):
        return
    lines = code.get("Lines")
    if not isinstance(lines, list):
        return
    for line in lines:
        if not isinstance(line, dict):
            continue
        if "Content" in line:
            line["Content"] = "[REDACTED]"
        if "Highlighted" in line:
            line["Highlighted"] = "[REDACTED]"


def redact_trivy_secrets(raw_stdout: str) -> str:
    """Redact plaintext secrets and embedded code lines before persisting to OutputStore."""
    stripped = raw_stdout.strip()
    if not stripped or ("Secrets" not in stripped and "CauseMetadata" not in stripped):
        return raw_stdout
    try:
        report = json.loads(stripped)
    except json.JSONDecodeError:
        return "[REDACTED: non-JSON Trivy output contained potential secret or source snippet]"
    if not isinstance(report, dict):
        return raw_stdout
    results = report.get("Results")
    if isinstance(results, list):
        for res_item in results:
            if not isinstance(res_item, dict):
                continue
            secrets = res_item.get("Secrets")
            if isinstance(secrets, list):
                for secret in secrets:
                    if not isinstance(secret, dict):
                        continue
                    if "Match" in secret:
                        secret["Match"] = "[REDACTED]"
                    _redact_code_lines(secret)
            misconfigs = res_item.get("Misconfigurations")
            if isinstance(misconfigs, list):
                for mis in misconfigs:
                    if not isinstance(mis, dict):
                        continue
                    cause = mis.get("CauseMetadata")
                    if isinstance(cause, dict):
                        _redact_code_lines(cause)
    return json.dumps(report)


def _default_scanners() -> list[Literal["vuln", "misconfig", "secret"]]:
    return ["vuln", "misconfig"]


class TrivyInput(BaseModel):
    """Input schema for Trivy filesystem or container image scans."""

    target: str = Field(
        description="Local filesystem path (when scan_type='fs') or container image ref."
    )
    scan_type: Literal["fs", "image"] = Field(default="fs")
    scanners: list[Literal["vuln", "misconfig", "secret"]] = Field(
        default_factory=_default_scanners
    )
    severity: list[Literal["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]] | None = None
    skip_db_update: bool = Field(default=False)

    @field_validator("target")
    @classmethod
    def _validate_target(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or cleaned.startswith("-"):
            raise ValueError(f"Invalid Trivy target: {value!r}")
        return cleaned


class TrivyAdapter(ToolAdapter):
    """Wraps Trivy JSON output with filesystem boundary enforcement in CyberCoreService."""

    manifest = ToolManifest(
        name="trivy",
        version="0.1.0",
        category="cloud",
        summary=(
            "Filesystem and container image vulnerability/misconfiguration scanner via Trivy "
            "(read-only; filesystem scans are restricted to ScopePolicy.allowed_paths)."
        ),
        risk_level=RiskLevel.READ_ONLY,
        binary="trivy",
        requires_target=False,
        tags=["cloud", "containers", "devsecops", "blue-team", "trivy", "json"],
    )
    input_model = TrivyInput

    def install_hint(self) -> str:
        return (
            "Windows: winget install AquaSecurity.Trivy | "
            "Linux/Kali: https://aquasecurity.github.io/trivy/latest/getting-started/installation/"
        )

    def probe(self, backend: ExecutionBackend) -> ProbeResult:
        base = super().probe(backend)
        if not base.available or not base.binary_path:
            return base
        res = backend.execute([base.binary_path, "--version"], timeout_seconds=10)
        first_line = next((ln.strip() for ln in res.stdout.splitlines() if ln.strip()), None)
        return ProbeResult(
            tool=self.manifest.name,
            available=True,
            binary_path=base.binary_path,
            version=first_line,
            reason="Trivy binary detected.",
        )

    def build_command(self, params: BaseModel, binary_path: str | None = None) -> list[str]:
        cfg = TrivyInput.model_validate(params)
        if cfg.scan_type == "image" and not _IMAGE_REF_RE.match(cfg.target):
            raise ValueError(f"Invalid container image reference: {cfg.target!r}")
        cmd = [
            binary_path or "trivy",
            cfg.scan_type,
            "--format",
            "json",
            "--quiet",
            "--config",
            "",
            "--ignorefile",
            "",
            "--secret-config",
            "",
            "--scanners",
            ",".join(cfg.scanners),
        ]
        if cfg.severity:
            cmd.extend(["--severity", ",".join(cfg.severity)])
        if cfg.skip_db_update:
            cmd.append("--skip-db-update")
        cmd.extend(["--", cfg.target])
        return cmd

    def parse_output(self, result: ExecutionResult, params: BaseModel) -> ParsedToolOutput:
        cfg = TrivyInput.model_validate(params)
        raw = result.stdout.strip()
        if not raw:
            return ParsedToolOutput(
                summary=f"trivy returned no JSON output for {cfg.target}.",
                data={"target": cfg.target, "scan_type": cfg.scan_type, "count": 0},
                limitations=["No JSON report found in stdout."],
            )
        try:
            report = json.loads(raw)
        except json.JSONDecodeError as exc:
            return ParsedToolOutput(
                summary=f"Failed to parse trivy JSON: {exc}",
                data={"target": cfg.target, "scan_type": cfg.scan_type, "count": 0},
                limitations=["Malformed JSON output from trivy."],
            )

        findings: list[Finding] = []
        results_list = report.get("Results") if isinstance(report, dict) else []
        if isinstance(results_list, list):
            for res_item in results_list:
                if not isinstance(res_item, dict):
                    continue
                res_target = str(res_item.get("Target") or cfg.target)
                for vuln in res_item.get("Vulnerabilities") or []:
                    if not isinstance(vuln, dict):
                        continue
                    vid = str(vuln.get("VulnerabilityID") or "unknown")
                    pkg = str(vuln.get("PkgName") or "")
                    raw_sev = str(vuln.get("Severity") or "unknown").lower()
                    findings.append(
                        Finding(
                            rule_id=f"trivy.vuln.{vid}",
                            title=str(vuln.get("Title") or f"{vid} in {pkg}"),
                            severity=_SEVERITY_MAP.get(raw_sev, Severity.INFO),
                            target=res_target,
                            description=str(vuln.get("Description") or f"{vid} affects {pkg}"),
                            evidence={
                                "id": vid,
                                "package": pkg,
                                "installed_version": vuln.get("InstalledVersion"),
                                "fixed_version": vuln.get("FixedVersion"),
                            },
                        )
                    )
                for mis in res_item.get("Misconfigurations") or []:
                    if not isinstance(mis, dict):
                        continue
                    mid = str(mis.get("ID") or "unknown")
                    raw_sev = str(mis.get("Severity") or "unknown").lower()
                    findings.append(
                        Finding(
                            rule_id=f"trivy.misconfig.{mid}",
                            title=str(mis.get("Title") or mid),
                            severity=_SEVERITY_MAP.get(raw_sev, Severity.INFO),
                            target=res_target,
                            description=str(mis.get("Description") or mis.get("Message") or mid),
                            evidence={
                                "id": mid,
                                "status": mis.get("Status"),
                                "resolution": mis.get("Resolution"),
                            },
                        )
                    )
                for secret in res_item.get("Secrets") or []:
                    if not isinstance(secret, dict):
                        continue
                    rule_id = str(secret.get("RuleID") or "unknown")
                    raw_sev = str(secret.get("Severity") or "high").lower()
                    # Redact raw secret values so matched credentials never enter evidence/SARIF.
                    findings.append(
                        Finding(
                            rule_id=f"trivy.secret.{rule_id}",
                            title=str(secret.get("Title") or f"Secret detected: {rule_id}"),
                            severity=_SEVERITY_MAP.get(raw_sev, Severity.HIGH),
                            target=res_target,
                            description=f"Potential secret detected ({rule_id}); value redacted.",
                            evidence={
                                "rule_id": rule_id,
                                "category": secret.get("Category"),
                                "start_line": secret.get("StartLine"),
                                "end_line": secret.get("EndLine"),
                                "match_redacted": True,
                            },
                        )
                    )

        limitations = [
            "Registry credentials are never passed on CLI argv; "
            "use standard TRIVY_USERNAME/TRIVY_PASSWORD environment variables if needed."
        ]
        return ParsedToolOutput(
            summary=f"trivy found {len(findings)} finding(s) in {cfg.target}.",
            data={"target": cfg.target, "scan_type": cfg.scan_type, "count": len(findings)},
            findings=findings,
            limitations=limitations,
        )
