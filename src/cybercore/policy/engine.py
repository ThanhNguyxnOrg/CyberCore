"""Runtime-enforced scope matching, risk gating, argument checks, and approvals."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from cybercore.domain.models import (
    RISK_ORDER,
    ApprovalRequest,
    ApprovalStatus,
    ErrorCode,
    PolicyDecision,
    RiskLevel,
    ScopePolicy,
    ToolManifest,
    utc_now,
)

_UNSAFE_ARG_RE = re.compile(r"[;&|`$\n\r\x00]|\$\(")
_HOST_LIKE_RE = re.compile(r"^[a-zA-Z0-9._:-]+$")


def canonical_args_sha256(arguments: dict[str, Any] | None) -> str:
    """Return a deterministic SHA-256 digest of canonicalized JSON arguments."""
    canonical = json.dumps(arguments or {}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def extract_host(target: str) -> str | None:
    """Normalize a URL, IP, IPv6 literal, or hostname into a bare lowercase host.

    Non-URL CIDR expressions (e.g. ``10.0.0.1/8``) are rejected here so callers cannot
    accidentally downgrade a network expression to a single-host check.
    """
    raw = target.strip()
    if not raw:
        return None
    if "://" in raw:
        parsed = urlparse(raw)
        if not parsed.hostname:
            return None
        return parsed.hostname.lower().rstrip(".")
    # Reject bare CIDR expressions — handle them explicitly in _check_network_target.
    if "/" in raw:
        return None
    # Handle bare IPv6 literals or host:port
    if raw.startswith("[") and "]" in raw:
        return raw[1 : raw.index("]")].lower()
    if raw.count(":") == 1:
        host_part, port_part = raw.rsplit(":", 1)
        if port_part.isdigit():
            raw = host_part
    raw = raw.lower().rstrip(".")
    if not raw or raw.startswith("-") or not _HOST_LIKE_RE.match(raw):
        return None
    return raw


def _parse_network(target: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    raw = target.strip()
    if "://" in raw or "/" not in raw:
        return None
    try:
        return ipaddress.ip_network(raw, strict=False)
    except ValueError:
        return None


def _is_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _host_matches_pattern(host: str, pattern: str) -> bool:
    pat = pattern.strip().lower().rstrip(".")
    if not pat:
        return False
    if pat.startswith("*."):
        suffix = pat[1:]  # ".example.com"
        return host.endswith(suffix) and host != suffix[1:]
    return host == pat


def _ip_matches_cidr(host: str, cidr: str) -> bool:
    addr = _is_ip(host)
    if addr is None:
        return False
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        return False
    return addr in net


class ApprovalStore:
    """Simple JSON-backed store for pending and decided approval tickets."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def _load(self) -> list[ApprovalRequest]:
        if not self._path.exists():
            return []
        data = json.loads(self._path.read_text(encoding="utf-8"))
        return [ApprovalRequest.model_validate(item) for item in data]

    def _save(self, items: list[ApprovalRequest]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".tmp")
        payload = [item.model_dump(mode="json") for item in items]
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(self._path)

    def create(
        self,
        *,
        tool: str,
        target: str | None,
        risk_level: RiskLevel,
        arguments: dict[str, Any],
        reason: str,
    ) -> ApprovalRequest:
        items = self._load()
        req = ApprovalRequest(
            tool=tool,
            target=target,
            risk_level=risk_level,
            arguments=arguments,
            arguments_sha256=canonical_args_sha256(arguments),
            reason=reason,
        )
        items.append(req)
        self._save(items)
        return req

    def list_all(self, status: ApprovalStatus | None = None) -> list[ApprovalRequest]:
        items = self._load()
        if status is None:
            return items
        return [item for item in items if item.status == status]

    def get(self, approval_id: str) -> ApprovalRequest | None:
        for item in self._load():
            if item.id == approval_id:
                return item
        return None

    def decide(self, approval_id: str, *, approve: bool) -> ApprovalRequest | None:
        items = self._load()
        for item in items:
            if item.id == approval_id:
                if item.status != ApprovalStatus.PENDING:
                    return None
                item.status = ApprovalStatus.APPROVED if approve else ApprovalStatus.DENIED
                item.decided_at = utc_now()
                self._save(items)
                return item
        return None

    def consume(self, approval_id: str) -> ApprovalRequest | None:
        """Atomically mark an approved ticket as consumed so it cannot be replayed."""
        items = self._load()
        for item in items:
            if item.id == approval_id:
                if item.status != ApprovalStatus.APPROVED:
                    return None
                item.status = ApprovalStatus.CONSUMED
                item.consumed_at = utc_now()
                self._save(items)
                return item
        return None


class PermissionEngine:
    """Enforces scope, risk tier, argument hygiene, and human approvals at runtime."""

    def __init__(self, policy: ScopePolicy, approval_store: ApprovalStore | None = None) -> None:
        self.policy = policy
        self._approvals = approval_store

    def evaluate(
        self,
        manifest: ToolManifest,
        *,
        target: str | None,
        arguments: list[str] | None = None,
        canonical_arguments: dict[str, Any] | None = None,
        approval_id: str | None = None,
    ) -> PolicyDecision:
        if manifest.risk_level in self.policy.blocked_risks:
            return PolicyDecision(
                allowed=False,
                code=ErrorCode.RISK_DENIED,
                reason=f"Risk level '{manifest.risk_level}' is blocked by active policy.",
                remediation="Update the session ScopePolicy if this risk tier is authorized.",
            )

        if arguments:
            for arg in arguments:
                if _UNSAFE_ARG_RE.search(arg):
                    return PolicyDecision(
                        allowed=False,
                        code=ErrorCode.UNSAFE_ARGUMENT,
                        reason=f"Argument rejected due to unsafe control characters: {arg!r}",
                        remediation="Pass plain flag/value tokens without shell metacharacters.",
                    )

        if manifest.requires_target:
            if not target:
                return PolicyDecision(
                    allowed=False,
                    code=ErrorCode.INVALID_INPUT,
                    reason=f"Tool '{manifest.name}' requires an explicit target.",
                    remediation="Provide a target hostname, IP, or URL within authorized scope.",
                )
            scope_decision = self._check_target(target)
            if not scope_decision.allowed:
                return scope_decision

        risk_rank = RISK_ORDER[manifest.risk_level]
        auto_rank = RISK_ORDER[self.policy.max_auto_risk]
        if risk_rank > auto_rank:
            if approval_id and self._approvals is not None:
                ticket = self._approvals.get(approval_id)
                expected_hash = canonical_args_sha256(canonical_arguments)
                if (
                    ticket is not None
                    and ticket.status == ApprovalStatus.APPROVED
                    and ticket.tool == manifest.name
                    and ticket.target == target
                    and bool(ticket.arguments_sha256)
                    and ticket.arguments_sha256 == expected_hash
                ):
                    return PolicyDecision(
                        allowed=True,
                        reason=f"Execution permitted via approved ticket '{approval_id}'.",
                    )
                return PolicyDecision(
                    allowed=False,
                    code=ErrorCode.APPROVAL_REQUIRED,
                    reason=(
                        f"Approval ticket '{approval_id}' is missing, not approved, "
                        "already consumed, or does not match exact tool/target/arguments."
                    ),
                    remediation="Request and approve a fresh ticket for these exact arguments.",
                )
            return PolicyDecision(
                allowed=False,
                requires_approval=True,
                code=ErrorCode.APPROVAL_REQUIRED,
                reason=(
                    f"Tool '{manifest.name}' has risk '{manifest.risk_level}', "
                    f"exceeding auto-run tier '{self.policy.max_auto_risk}'."
                ),
                remediation="Approve the generated approval ticket and re-run with approval_id.",
            )

        return PolicyDecision(allowed=True, reason="Allowed by active scope and risk policy.")

    def _check_network_target(
        self, net: ipaddress.IPv4Network | ipaddress.IPv6Network
    ) -> PolicyDecision:
        for denied in self.policy.denied_hosts:
            denied_ip = _is_ip(denied)
            if denied_ip is not None and denied_ip in net:
                return PolicyDecision(
                    allowed=False,
                    code=ErrorCode.SCOPE_DENIED,
                    reason=f"Network '{net}' includes denied host '{denied}'.",
                    remediation="Narrow the target network to exclude denied hosts.",
                )
        if not self.policy.allow_private_ips and net.is_private:
            return PolicyDecision(
                allowed=False,
                code=ErrorCode.SCOPE_DENIED,
                reason=f"Private network '{net}' is blocked by allow_private_ips=False.",
                remediation="Enable allow_private_ips or use an authorized public target.",
            )
        if self.policy.allow_all:
            return PolicyDecision(allowed=True, reason=f"Network '{net}' allowed (allow_all).")
        for cidr in self.policy.allowed_cidrs:
            try:
                allowed_net = ipaddress.ip_network(cidr.strip(), strict=False)
            except ValueError:
                continue
            if net.version == allowed_net.version and net.subnet_of(allowed_net):  # type: ignore[arg-type]
                return PolicyDecision(
                    allowed=True,
                    reason=f"Network '{net}' is within allowed_cidrs entry '{cidr}'.",
                )
        return PolicyDecision(
            allowed=False,
            code=ErrorCode.SCOPE_DENIED,
            reason=f"Network '{net}' is not contained within any allowed_cidrs entry.",
            remediation="Add a containing CIDR to allowed_cidrs or target a single allowed host.",
        )

    def _check_target(self, target: str) -> PolicyDecision:
        net = _parse_network(target)
        if net is not None:
            return self._check_network_target(net)

        host = extract_host(target)
        if host is None:
            return PolicyDecision(
                allowed=False,
                code=ErrorCode.SCOPE_DENIED,
                reason=f"Could not parse a valid host or CIDR from target '{target}'.",
                remediation="Provide a valid hostname, IP address, CIDR, or http(s) URL.",
            )

        for denied in self.policy.denied_hosts:
            if _host_matches_pattern(host, denied):
                return PolicyDecision(
                    allowed=False,
                    code=ErrorCode.SCOPE_DENIED,
                    reason=f"Target '{host}' matches deny rule '{denied}'.",
                    remediation="Remove the target from denied_hosts or choose an in-scope target.",
                )

        addr = _is_ip(host)
        if addr is not None and not self.policy.allow_private_ips and addr.is_private:
            return PolicyDecision(
                allowed=False,
                code=ErrorCode.SCOPE_DENIED,
                reason=f"Private IP '{host}' is blocked by allow_private_ips=False.",
                remediation="Enable allow_private_ips or use an authorized public target.",
            )

        if self.policy.allow_all:
            return PolicyDecision(allowed=True, reason=f"Target '{host}' allowed (allow_all).")

        for allowed in self.policy.allowed_hosts:
            if _host_matches_pattern(host, allowed):
                return PolicyDecision(
                    allowed=True,
                    reason=f"Target '{host}' matches allowed_hosts entry '{allowed}'.",
                )

        for cidr in self.policy.allowed_cidrs:
            if _ip_matches_cidr(host, cidr):
                return PolicyDecision(
                    allowed=True,
                    reason=f"Target '{host}' matches allowed_cidrs entry '{cidr}'.",
                )

        return PolicyDecision(
            allowed=False,
            code=ErrorCode.SCOPE_DENIED,
            reason=f"Target '{host}' is outside the authorized scope.",
            remediation=(
                "Add the host/domain or CIDR to scope (allowed_hosts / allowed_cidrs) "
                "or pass --allow-scope for authorized local testing."
            ),
        )
