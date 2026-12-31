"""Built-in and external tool adapters shipped with CyberCore."""

from __future__ import annotations

from typing import TYPE_CHECKING

from cybercore.adapters.gitleaks import GitleaksAdapter
from cybercore.adapters.http_probe import HttpProbeAdapter
from cybercore.adapters.nmap import NmapAdapter
from cybercore.adapters.nuclei import NucleiAdapter
from cybercore.adapters.pd_httpx import ProjectDiscoveryHttpxAdapter
from cybercore.adapters.subfinder import SubfinderAdapter
from cybercore.adapters.trivy import TrivyAdapter

if TYPE_CHECKING:
    from cybercore.core.registry import ToolRegistry


def register_default_adapters(registry: ToolRegistry) -> None:
    """Register the default CyberCore adapters."""
    registry.register(HttpProbeAdapter())
    registry.register(NmapAdapter())
    registry.register(ProjectDiscoveryHttpxAdapter())
    registry.register(SubfinderAdapter())
    registry.register(NucleiAdapter())
    registry.register(TrivyAdapter())
    registry.register(GitleaksAdapter())


__all__ = [
    "GitleaksAdapter",
    "HttpProbeAdapter",
    "NmapAdapter",
    "NucleiAdapter",
    "ProjectDiscoveryHttpxAdapter",
    "SubfinderAdapter",
    "TrivyAdapter",
    "register_default_adapters",
]
