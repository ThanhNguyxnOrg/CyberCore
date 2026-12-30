"""Abstract adapter interface separating tool definitions from execution and UI."""

from __future__ import annotations

import shutil
from abc import ABC, abstractmethod
from typing import Any

from pydantic import BaseModel, Field

from cybercore.domain.models import ExecutionResult, Finding, ProbeResult, ToolManifest
from cybercore.runtime.local import ExecutionBackend


class ParsedToolOutput(BaseModel):
    """Normalized structured output produced by an adapter parser."""

    summary: str
    data: dict[str, Any] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class ToolAdapter(ABC):
    """Base contract for every CyberCore tool adapter."""

    manifest: ToolManifest
    input_model: type[BaseModel]

    def resolve_binary(self) -> str | None:
        """Locate the declared external binary on PATH, if any."""
        if self.manifest.binary is None:
            return None
        return shutil.which(self.manifest.binary)

    def probe(self, backend: ExecutionBackend) -> ProbeResult:
        """Verify tool availability and binary identity."""
        if self.manifest.binary is None:
            return ProbeResult(
                tool=self.manifest.name,
                available=True,
                version=self.manifest.version,
                reason="Built-in Python adapter (no external binary required).",
            )
        path = self.resolve_binary()
        if path is None:
            return ProbeResult(
                tool=self.manifest.name,
                available=False,
                reason=f"Binary '{self.manifest.binary}' was not found on PATH.",
                remediation=self.install_hint(),
            )
        return ProbeResult(tool=self.manifest.name, available=True, binary_path=path)

    def install_hint(self) -> str:
        """Return a short cross-platform installation hint."""
        return f"Install '{self.manifest.binary}' and ensure it is available on PATH."

    def extract_target(self, params: BaseModel) -> str | None:
        """Extract the primary target string used for runtime scope enforcement."""
        value = getattr(params, "target", None)
        return str(value) if value is not None else None

    @abstractmethod
    def build_command(self, params: BaseModel, binary_path: str | None = None) -> list[str]:
        """Build a safe argv list (never a shell string) for external tools."""

    @abstractmethod
    def parse_output(self, result: ExecutionResult, params: BaseModel) -> ParsedToolOutput:
        """Parse raw stdout/stderr into normalized summary, data, and findings."""

    def execute_in_process(self, params: BaseModel) -> ExecutionResult | None:
        """Override for pure-Python built-in adapters that do not spawn a subprocess."""
        return None
