"""Built-in and sample external tool adapters shipped with CyberCore Core."""

from __future__ import annotations

from typing import TYPE_CHECKING

from cybercore.adapters.http_probe import HttpProbeAdapter
from cybercore.adapters.nmap import NmapAdapter
from cybercore.adapters.pd_httpx import ProjectDiscoveryHttpxAdapter

if TYPE_CHECKING:
    from cybercore.core.registry import ToolRegistry


def register_default_adapters(registry: ToolRegistry) -> None:
    """Register the default Core v0.1 adapters."""
    registry.register(HttpProbeAdapter())
    registry.register(NmapAdapter())
    registry.register(ProjectDiscoveryHttpxAdapter())


__all__ = [
    "HttpProbeAdapter",
    "NmapAdapter",
    "ProjectDiscoveryHttpxAdapter",
    "register_default_adapters",
]
