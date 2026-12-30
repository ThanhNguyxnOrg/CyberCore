"""Dynamic tool adapter registry."""

from __future__ import annotations

from typing import Any

from cybercore.domain.models import ProbeResult, ToolManifest
from cybercore.runtime.local import ExecutionBackend
from cybercore.sdk.adapter import ToolAdapter


class ToolRegistry:
    """Stores, lists, describes, and probes registered ToolAdapter instances."""

    def __init__(self) -> None:
        self._adapters: dict[str, ToolAdapter] = {}

    def register(self, adapter: ToolAdapter) -> None:
        name = adapter.manifest.name
        if name in self._adapters:
            raise ValueError(f"Tool adapter '{name}' is already registered.")
        self._adapters[name] = adapter

    def get(self, name: str) -> ToolAdapter | None:
        return self._adapters.get(name)

    def list_manifests(self, *, category: str | None = None) -> list[ToolManifest]:
        manifests = [adapter.manifest for adapter in self._adapters.values()]
        if category:
            cat = category.strip().lower()
            manifests = [m for m in manifests if m.category.lower() == cat]
        return sorted(manifests, key=lambda m: m.name)

    def describe(self, name: str) -> dict[str, Any] | None:
        adapter = self.get(name)
        if adapter is None:
            return None
        return {
            "manifest": adapter.manifest.model_dump(mode="json"),
            "input_schema": adapter.input_model.model_json_schema(),
            "install_hint": adapter.install_hint() if adapter.manifest.binary else None,
        }

    def probe_all(self, backend: ExecutionBackend) -> list[ProbeResult]:
        return [
            adapter.probe(backend)
            for _, adapter in sorted(self._adapters.items(), key=lambda kv: kv[0])
        ]
