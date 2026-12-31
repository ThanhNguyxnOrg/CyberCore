"""ProjectDiscovery Subfinder adapter for scope-gated passive subdomain discovery."""

from __future__ import annotations

import json
import re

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

_DOMAIN_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?$")
_SOURCE_RE = re.compile(r"^[a-zA-Z0-9_-]+$")


class SubfinderInput(BaseModel):
    """Input schema for controlled passive subdomain discovery via Subfinder."""

    target: str = Field(description="Root domain to enumerate (e.g. 'example.com').")
    sources: list[str] | None = Field(
        default=None,
        description="Optional allowlist of passive OSINT source names (e.g. ['crtsh']).",
    )
    all_sources: bool = Field(
        default=False,
        description="Use all passive sources (sends target domain to more third parties).",
    )
    recursive: bool = Field(default=False, description="Enable recursive subdomain enumeration.")
    timeout_seconds: int = Field(default=30, ge=5, le=300)

    @field_validator("target")
    @classmethod
    def _validate_domain(cls, value: str) -> str:
        cleaned = value.strip().lower().rstrip(".")
        if not cleaned or "://" in cleaned or "/" in cleaned or "*" in cleaned:
            raise ValueError(f"Subfinder target must be a plain domain name: {value!r}")
        if not _DOMAIN_RE.match(cleaned) or "." not in cleaned:
            raise ValueError(f"Invalid domain format for Subfinder: {value!r}")
        return cleaned

    @field_validator("sources")
    @classmethod
    def _validate_sources(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        cleaned: list[str] = []
        for src in value:
            name = src.strip().lower()
            if not name or not _SOURCE_RE.match(name):
                raise ValueError(f"Invalid Subfinder source name: {src!r}")
            cleaned.append(name)
        return cleaned


def _is_projectdiscovery_subfinder(output: str) -> bool:
    low = output.lower()
    return "projectdiscovery" in low or "current version:" in low


class SubfinderAdapter(ToolAdapter):
    """Wraps ProjectDiscovery Subfinder using JSONL output and explicit source controls."""

    manifest = ToolManifest(
        name="subfinder",
        version="0.1.0",
        category="recon",
        summary="Passive subdomain discovery via ProjectDiscovery Subfinder (JSONL).",
        risk_level=RiskLevel.READ_ONLY,
        binary="subfinder",
        requires_target=True,
        tags=["osint", "recon", "subdomains", "projectdiscovery", "jsonl"],
    )
    input_model = SubfinderInput

    def install_hint(self) -> str:
        return (
            "Install ProjectDiscovery subfinder: "
            "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest "
            "or download from https://github.com/projectdiscovery/subfinder/releases"
        )

    def probe(self, backend: ExecutionBackend) -> ProbeResult:
        base = super().probe(backend)
        if not base.available or not base.binary_path:
            return base
        res = backend.execute([base.binary_path, "-version"], timeout_seconds=10)
        combined = f"{res.stdout}\n{res.stderr}".strip()
        if not _is_projectdiscovery_subfinder(combined):
            return ProbeResult(
                tool=self.manifest.name,
                available=False,
                binary_path=base.binary_path,
                reason=f"Binary at '{base.binary_path}' is not ProjectDiscovery subfinder.",
                remediation=self.install_hint(),
            )
        version_line = next((ln.strip() for ln in combined.splitlines() if ln.strip()), None)
        return ProbeResult(
            tool=self.manifest.name,
            available=True,
            binary_path=base.binary_path,
            version=version_line,
            reason="ProjectDiscovery subfinder verified.",
        )

    def build_command(self, params: BaseModel, binary_path: str | None = None) -> list[str]:
        cfg = SubfinderInput.model_validate(params)
        cmd = [
            binary_path or "subfinder",
            "-d",
            cfg.target,
            "-oJ",
            "-silent",
            "-timeout",
            str(cfg.timeout_seconds),
        ]
        if cfg.sources:
            cmd.extend(["-sources", ",".join(cfg.sources)])
        if cfg.all_sources:
            cmd.append("-all")
        if cfg.recursive:
            cmd.append("-recursive")
        return cmd

    def parse_output(self, result: ExecutionResult, params: BaseModel) -> ParsedToolOutput:
        cfg = SubfinderInput.model_validate(params)
        hosts: list[str] = []
        seen: set[str] = set()
        sources_seen: set[str] = set()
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
            host = str(item.get("host") or "").strip().lower().rstrip(".")
            if not host or host in seen:
                continue
            seen.add(host)
            hosts.append(host)
            source = str(item.get("source") or "unknown")
            sources_seen.add(source)
            findings.append(
                Finding(
                    rule_id="subfinder.subdomain",
                    title=f"Discovered subdomain: {host}",
                    severity=Severity.INFO,
                    target=host,
                    description=f"Passive discovery for {cfg.target} via source '{source}'.",
                    evidence={"host": host, "source": source, "root_domain": cfg.target},
                )
            )

        limitations = [
            "Passive discovery sends the target domain to third-party OSINT sources; "
            "re-validate every discovered host against ScopePolicy before active probing."
        ]
        if invalid_lines:
            limitations.append(f"Skipped {invalid_lines} non-JSON line(s).")
        return ParsedToolOutput(
            summary=f"subfinder discovered {len(hosts)} unique subdomain(s) for {cfg.target}.",
            data={
                "target": cfg.target,
                "hosts": hosts,
                "first_host": hosts[0] if hosts else cfg.target,
                "count": len(hosts),
                "sources": sorted(sources_seen),
            },
            findings=findings,
            limitations=limitations,
        )
