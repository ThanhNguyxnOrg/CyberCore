"""Runtime-enforced scope matching, risk gating, argument checks, and atomic approvals."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import socket
import sqlite3
from datetime import UTC, datetime, timedelta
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

# Explicit non-public ranges so broad/mixed CIDRs (e.g. 128.0.0.0/1) cannot bypass
# allow_private_ips=False merely because network.is_private returns False.
_NON_PUBLIC_V4: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)
_NON_PUBLIC_V6: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("::ffff:0:0/96"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("ff00::/8"),
    ipaddress.IPv6Network("2001:db8::/32"),
)

DEFAULT_APPROVAL_TTL_SECONDS = 900  # 15 minutes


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
    if "/" in raw:
        return None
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


def _overlaps_non_public(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    if isinstance(net, ipaddress.IPv4Network):
        return any(net.overlaps(blocked) for blocked in _NON_PUBLIC_V4)
    return any(net.overlaps(blocked) for blocked in _NON_PUBLIC_V6)


def _is_non_public_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return _is_non_public_ip(addr.ipv4_mapped)
    if isinstance(addr, ipaddress.IPv4Address):
        return any(addr in blocked for blocked in _NON_PUBLIC_V4)
    return any(addr in blocked for blocked in _NON_PUBLIC_V6)


def resolve_host_ips(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Resolve a hostname to deduplicated IPv4/IPv6 addresses via system DNS."""
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        if raw_ip in seen:
            continue
        parsed = _is_ip(raw_ip)
        if parsed is not None:
            seen.add(raw_ip)
            ips.append(parsed)
    return ips


def _host_matches_pattern(host: str, pattern: str) -> bool:
    pat = pattern.strip().lower().rstrip(".")
    if not pat:
        return False
    if pat.startswith("*."):
        suffix = pat[1:]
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


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt


class ApprovalStore:
    """SQLite-backed approval store with transactional CAS consumption and ticket TTL."""

    def __init__(self, path: Path, *, ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS) -> None:
        self._path = path
        self._ttl_seconds = max(1, ttl_seconds)

    def _connect(self) -> sqlite3.Connection:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._path), timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS approvals (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                tool TEXT NOT NULL,
                target TEXT,
                risk_level TEXT NOT NULL,
                arguments_json TEXT NOT NULL,
                arguments_sha256 TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL,
                decided_at TEXT,
                consumed_at TEXT
            )
            """
        )
        return conn

    def _row_to_model(self, row: sqlite3.Row) -> ApprovalRequest:
        expires_at = _parse_dt(row["expires_at"])
        raw_status = ApprovalStatus(row["status"])
        if (
            raw_status in {ApprovalStatus.PENDING, ApprovalStatus.APPROVED}
            and expires_at is not None
            and expires_at <= utc_now()
        ):
            raw_status = ApprovalStatus.EXPIRED
        return ApprovalRequest(
            id=row["id"],
            created_at=_parse_dt(row["created_at"]) or utc_now(),
            expires_at=expires_at,
            tool=row["tool"],
            target=row["target"],
            risk_level=RiskLevel(row["risk_level"]),
            arguments=json.loads(row["arguments_json"]),
            arguments_sha256=row["arguments_sha256"],
            reason=row["reason"],
            status=raw_status,
            decided_at=_parse_dt(row["decided_at"]),
            consumed_at=_parse_dt(row["consumed_at"]),
        )

    def create(
        self,
        *,
        tool: str,
        target: str | None,
        risk_level: RiskLevel,
        arguments: dict[str, Any],
        reason: str,
        ttl_seconds: int | None = None,
    ) -> ApprovalRequest:
        now = utc_now()
        ttl = self._ttl_seconds if ttl_seconds is None else max(1, ttl_seconds)
        expires = now + timedelta(seconds=ttl)
        req = ApprovalRequest(
            created_at=now,
            expires_at=expires,
            tool=tool,
            target=target,
            risk_level=risk_level,
            arguments=arguments,
            arguments_sha256=canonical_args_sha256(arguments),
            reason=reason,
        )
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO approvals (
                    id, created_at, expires_at, tool, target, risk_level,
                    arguments_json, arguments_sha256, reason, status, decided_at, consumed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    req.id,
                    req.created_at.isoformat(),
                    expires.isoformat(),
                    req.tool,
                    req.target,
                    req.risk_level.value,
                    json.dumps(req.arguments, sort_keys=True),
                    req.arguments_sha256,
                    req.reason,
                    req.status.value,
                    None,
                    None,
                ),
            )
            conn.execute("COMMIT")
            return req
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def list_all(self, status: ApprovalStatus | None = None) -> list[ApprovalRequest]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM approvals ORDER BY created_at ASC").fetchall()
            items = [self._row_to_model(r) for r in rows]
        finally:
            conn.close()
        if status is None:
            return items
        return [item for item in items if item.status == status]

    def get(self, approval_id: str) -> ApprovalRequest | None:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            return self._row_to_model(row) if row is not None else None
        finally:
            conn.close()

    def decide(self, approval_id: str, *, approve: bool) -> ApprovalRequest | None:
        """Atomically decide a pending, non-expired ticket."""
        now_iso = utc_now().isoformat()
        new_status = ApprovalStatus.APPROVED.value if approve else ApprovalStatus.DENIED.value
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(
                """
                UPDATE approvals
                SET status = ?, decided_at = ?
                WHERE id = ? AND status = ? AND expires_at > ?
                """,
                (new_status, now_iso, approval_id, ApprovalStatus.PENDING.value, now_iso),
            )
            if cur.rowcount != 1:
                conn.execute("COMMIT")
                return None
            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            conn.execute("COMMIT")
            return self._row_to_model(row) if row is not None else None
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def consume(
        self,
        approval_id: str,
        *,
        tool: str | None = None,
        target: str | None = None,
        arguments_sha256: str | None = None,
    ) -> ApprovalRequest | None:
        """Atomically consume an approved, non-expired ticket exactly once (CAS)."""
        now_iso = utc_now().isoformat()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(
                """
                UPDATE approvals
                SET status = ?, consumed_at = ?
                WHERE id = ?
                  AND status = ?
                  AND expires_at > ?
                  AND (? IS NULL OR tool = ?)
                  AND (? IS NULL OR target = ?)
                  AND (? IS NULL OR arguments_sha256 = ?)
                """,
                (
                    ApprovalStatus.CONSUMED.value,
                    now_iso,
                    approval_id,
                    ApprovalStatus.APPROVED.value,
                    now_iso,
                    tool,
                    tool,
                    target,
                    target,
                    arguments_sha256,
                    arguments_sha256,
                ),
            )
            if cur.rowcount != 1:
                conn.execute("COMMIT")
                return None
            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            conn.execute("COMMIT")
            return self._row_to_model(row) if row is not None else None
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


class PermissionEngine:
    """Enforces scope, risk tier, argument hygiene, and single-use expiring approvals."""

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
                        f"Approval ticket '{approval_id}' is missing, expired, not approved, "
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
        if not self.policy.allow_private_ips and _overlaps_non_public(net):
            return PolicyDecision(
                allowed=False,
                code=ErrorCode.SCOPE_DENIED,
                reason=f"Network '{net}' overlaps non-public/private address ranges.",
                remediation="Enable allow_private_ips or use a strictly public target range.",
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
        if addr is not None:
            if not self.policy.allow_private_ips and _is_non_public_ip(addr):
                return PolicyDecision(
                    allowed=False,
                    code=ErrorCode.SCOPE_DENIED,
                    reason=f"Private/non-public IP '{host}' is blocked by allow_private_ips=False.",
                    remediation="Enable allow_private_ips or use an authorized public target.",
                )
        elif not self.policy.allow_private_ips:
            # Resolve hostnames and fail closed if any resolved address is non-public.
            try:
                resolved_ips = resolve_host_ips(host)
            except OSError as exc:
                return PolicyDecision(
                    allowed=False,
                    code=ErrorCode.SCOPE_DENIED,
                    reason=f"Could not resolve hostname '{host}' to verify IP policy: {exc}",
                    remediation="Verify DNS resolution or set allow_private_ips=True if intended.",
                )
            if not resolved_ips:
                return PolicyDecision(
                    allowed=False,
                    code=ErrorCode.SCOPE_DENIED,
                    reason=f"Hostname '{host}' resolved to no IP addresses.",
                    remediation="Verify DNS resolution or target an explicit IP.",
                )
            for ip in resolved_ips:
                if _is_non_public_ip(ip):
                    return PolicyDecision(
                        allowed=False,
                        code=ErrorCode.SCOPE_DENIED,
                        reason=(
                            f"Hostname '{host}' resolved to non-public address '{ip}', "
                            "which is blocked by allow_private_ips=False."
                        ),
                        remediation="Remove internal DNS record or enable allow_private_ips=True.",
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
