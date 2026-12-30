"""ProjectDiscovery httpx adapter with strict binary identity verification."""

from __future__ import annotations

import json

from pydantic import BaseModel, Field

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


class PdHttpxInput(BaseModel):
    """Input schema for ProjectDiscovery httpx."""

    target: str = Field(description="Target hostname or URL to probe.")
    title: bool = Field(default=True, description="Include HTML page title.")
    tech_detect: bool = Field(default=True, description="Enable technology fingerprinting.")
    follow_redirects: bool = Field(
        default=False,
        description="Disabled by default so external redirects cannot bypass ScopePolicy.",
    )
    timeout_seconds: int = Field(default=10, ge=1, le=60)


def _is_projectdiscovery_httpx(output: str) -> bool:
    low = output.lower()
    return "projectdiscovery" in low or "current version:" in low


class ProjectDiscoveryHttpxAdapter(ToolAdapter):
    """Wraps ProjectDiscovery's httpx CLI while rejecting Python's unrelated httpx binary."""

    manifest = ToolManifest(
        name="pd_httpx",
        version="0.1.0",
        category="web",
        summary="Fast HTTP probing and tech detection via ProjectDiscovery httpx (JSONL).",
        risk_level=RiskLevel.ACTIVE_RECON,
        binary="httpx",
        requires_target=True,
        tags=["recon", "web", "projectdiscovery", "jsonl"],
    )
    input_model = PdHttpxInput

    def install_hint(self) -> str:
        return (
            "Install ProjectDiscovery httpx (NOT Python httpx): "
            "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest "
            "or download from https://github.com/projectdiscovery/httpx/releases"
        )

    def probe(self, backend: ExecutionBackend) -> ProbeResult:
        base = super().probe(backend)
        if not base.available or not base.binary_path:
            return base
        res = backend.execute([base.binary_path, "-version"], timeout_seconds=10)
        combined = f"{res.stdout}\n{res.stderr}".strip()
        if not _is_projectdiscovery_httpx(combined):
            return ProbeResult(
                tool=self.manifest.name,
                available=False,
                binary_path=base.binary_path,
                reason=(
                    f"Binary at '{base.binary_path}' is not ProjectDiscovery httpx "
                    "(likely Python's httpx CLI)."
                ),
                remediation=self.install_hint(),
            )
        version_line = next((ln.strip() for ln in combined.splitlines() if ln.strip()), None)
        return ProbeResult(
            tool=self.manifest.name,
            available=True,
            binary_path=base.binary_path,
            version=version_line,
            reason="ProjectDiscovery httpx verified.",
        )

    def build_command(self, params: BaseModel, binary_path: str | None = None) -> list[str]:
        cfg = PdHttpxInput.model_validate(params)
        cmd = [
            binary_path or "httpx",
            "-u",
            cfg.target,
            "-json",
            "-silent",
            "-status-code",
            "-timeout",
            str(cfg.timeout_seconds),
        ]
        if cfg.title:
            cmd.append("-title")
        if cfg.tech_detect:
            cmd.append("-tech-detect")
        if cfg.follow_redirects:
            cmd.append("-follow-redirects")
        return cmd

    def parse_output(self, result: ExecutionResult, params: BaseModel) -> ParsedToolOutput:
        cfg = PdHttpxInput.model_validate(params)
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
            url = str(item.get("url") or cfg.target)
            status = item.get("status_code")
            title = item.get("title")
            tech = item.get("tech") or []
            findings.append(
                Finding(
                    rule_id="pd_httpx.endpoint",
                    title=f"Live HTTP endpoint ({status})",
                    severity=Severity.INFO,
                    target=url,
                    description=(
                        f"{url} responded with HTTP {status}"
                        + (f" — {title}" if title else "")
                        + (f" [tech: {', '.join(tech)}]" if isinstance(tech, list) and tech else "")
                    ),
                    evidence={
                        "status_code": status,
                        "title": title,
                        "webserver": item.get("webserver"),
                        "tech": tech,
                    },
                )
            )

        limitations = [f"Skipped {invalid_lines} non-JSON line(s)."] if invalid_lines else []
        return ParsedToolOutput(
            summary=f"pd_httpx discovered {len(records)} live HTTP endpoint(s) for {cfg.target}.",
            data={"target": cfg.target, "endpoints": records, "count": len(records)},
            findings=findings,
            limitations=limitations,
        )
