"""Nmap XML adapter with safe argv construction and structured port/service parsing."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET  # noqa: S405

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

_PORTS_RE = re.compile(r"^[0-9,\-]+$")
_ENTITY_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)


class NmapInput(BaseModel):
    """Input schema for controlled Nmap scans."""

    target: str = Field(description="Target hostname or IP address.")
    ports: str | None = Field(
        default=None,
        description="Optional port list/range (e.g. '22,80,443' or '1-1024').",
    )
    top_ports: int | None = Field(default=100, ge=1, le=65535)
    service_detection: bool = Field(default=False, description="Enable -sV service version probe.")
    timing: int = Field(default=3, ge=0, le=5)


class NmapAdapter(ToolAdapter):
    """Wraps Nmap using -oX - for deterministic XML parsing without temp files."""

    manifest = ToolManifest(
        name="nmap",
        version="0.1.0",
        category="network",
        summary="Network port and service discovery via Nmap (XML output parsed into findings).",
        risk_level=RiskLevel.ACTIVE_RECON,
        binary="nmap",
        requires_target=True,
        tags=["recon", "ports", "network", "xml"],
    )
    input_model = NmapInput

    def install_hint(self) -> str:
        return (
            "Windows: winget install Insecure.Nmap | "
            "Linux/Kali: sudo apt install nmap | macOS: brew install nmap"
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
            reason="Nmap binary detected.",
        )

    def build_command(self, params: BaseModel, binary_path: str | None = None) -> list[str]:
        cfg = NmapInput.model_validate(params)
        cmd = [binary_path or "nmap", "-oX", "-", f"-T{cfg.timing}", "-Pn"]
        if cfg.ports:
            if not _PORTS_RE.match(cfg.ports):
                raise ValueError(f"Invalid Nmap port specification: {cfg.ports!r}")
            cmd.extend(["-p", cfg.ports])
        elif cfg.top_ports is not None:
            cmd.extend(["--top-ports", str(cfg.top_ports)])
        if cfg.service_detection:
            cmd.append("-sV")
        cmd.extend(["--", cfg.target])
        return cmd

    def parse_output(self, result: ExecutionResult, params: BaseModel) -> ParsedToolOutput:
        cfg = NmapInput.model_validate(params)
        raw = result.stdout.strip()
        if not raw or "<nmaprun" not in raw:
            return ParsedToolOutput(
                summary=f"nmap returned no XML output for {cfg.target}.",
                data={"target": cfg.target, "hosts": []},
                limitations=["No XML document found in stdout."],
            )
        # Reject XML DTD/entity declarations before stdlib parsing to avoid entity expansion.
        if _ENTITY_RE.search(raw):
            raw = re.sub(r"<!DOCTYPE[^>]*>", "", raw, flags=re.IGNORECASE)
            if _ENTITY_RE.search(raw):
                return ParsedToolOutput(
                    summary="Rejected unsafe XML containing entity declarations.",
                    data={"target": cfg.target, "hosts": []},
                    limitations=["XML contained disallowed ENTITY declaration."],
                )

        try:
            root = ET.fromstring(raw)  # noqa: S314  # nosec B314
        except ET.ParseError as exc:
            return ParsedToolOutput(
                summary=f"Failed to parse nmap XML: {exc}",
                data={"target": cfg.target, "hosts": []},
                limitations=["Malformed XML output from nmap."],
            )

        hosts: list[dict[str, object]] = []
        findings: list[Finding] = []

        for host_el in root.findall("host"):
            addr_el = host_el.find("address")
            addr = addr_el.attrib.get("addr", cfg.target) if addr_el is not None else cfg.target
            open_ports: list[dict[str, object]] = []
            for port_el in host_el.findall("./ports/port"):
                state_el = port_el.find("state")
                state = (
                    state_el.attrib.get("state", "unknown") if state_el is not None else "unknown"
                )
                if state != "open":
                    continue
                service_el = port_el.find("service")
                port_num = int(port_el.attrib.get("portid", "0"))
                proto = port_el.attrib.get("protocol", "tcp")
                service_name = service_el.attrib.get("name", "") if service_el is not None else ""
                product = service_el.attrib.get("product", "") if service_el is not None else ""
                version = service_el.attrib.get("version", "") if service_el is not None else ""
                entry: dict[str, object] = {
                    "port": port_num,
                    "protocol": proto,
                    "state": state,
                    "service": service_name,
                    "product": product,
                    "version": version,
                }
                open_ports.append(entry)
                findings.append(
                    Finding(
                        rule_id="nmap.open_port",
                        title=f"Open port {port_num}/{proto}",
                        severity=Severity.INFO,
                        target=f"{addr}:{port_num}",
                        description=(
                            f"Port {port_num}/{proto} is open"
                            + (
                                f" ({service_name} {product} {version})".rstrip()
                                if service_name
                                else ""
                            )
                            + "."
                        ),
                        evidence=entry,
                    )
                )
            hosts.append({"address": addr, "open_ports": open_ports})

        total_open = len(findings)
        return ParsedToolOutput(
            summary=f"nmap found {total_open} open port(s) across {len(hosts)} host(s).",
            data={"target": cfg.target, "hosts": hosts, "open_port_count": total_open},
            findings=findings,
        )
