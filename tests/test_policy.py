from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from cybercore.domain.models import (
    ApprovalStatus,
    ErrorCode,
    RiskLevel,
    ScopePolicy,
    ToolManifest,
    utc_now,
)
from cybercore.policy.engine import (
    ApprovalStore,
    PermissionEngine,
    canonical_args_sha256,
    extract_host,
)


def _manifest(
    risk: RiskLevel = RiskLevel.READ_ONLY, *, requires_target: bool = True
) -> ToolManifest:
    return ToolManifest(
        name="sample",
        category="test",
        summary="Sample tool",
        risk_level=risk,
        requires_target=requires_target,
    )


def test_extract_host_variants() -> None:
    assert extract_host("https://Example.COM:8443/path?a=1") == "example.com"
    assert extract_host("127.0.0.1:8080") == "127.0.0.1"
    assert extract_host("[::1]:8080") == "::1"
    assert extract_host("api.example.org.") == "api.example.org"
    assert extract_host("10.0.0.1/8") is None
    assert extract_host("-list") is None
    assert extract_host("--config=/etc/passwd") is None
    assert extract_host("") is None


def test_cidr_target_cannot_bypass_single_host_or_narrow_cidr_scope() -> None:
    single_host = PermissionEngine(ScopePolicy(allowed_hosts=["10.0.0.1"], allow_private_ips=True))
    assert single_host.evaluate(_manifest(), target="10.0.0.1").allowed
    assert not single_host.evaluate(_manifest(), target="10.0.0.1/8").allowed
    assert not single_host.evaluate(_manifest(), target="10.0.0.0/24").allowed

    subnet_policy = PermissionEngine(
        ScopePolicy(
            allowed_cidrs=["10.0.0.0/24"],
            denied_hosts=["10.0.0.50"],
            allow_private_ips=True,
        )
    )
    assert subnet_policy.evaluate(_manifest(), target="10.0.0.128/26").allowed
    assert not subnet_policy.evaluate(_manifest(), target="10.0.0.0/26").allowed
    assert not subnet_policy.evaluate(_manifest(), target="10.0.0.0/23").allowed
    assert not subnet_policy.evaluate(_manifest(), target="10.0.0.0/24").allowed


def test_scope_default_denies_unknown_target() -> None:
    engine = PermissionEngine(ScopePolicy())
    decision = engine.evaluate(_manifest(), target="https://example.com")
    assert not decision.allowed
    assert decision.code == ErrorCode.SCOPE_DENIED


def test_scope_wildcard_and_cidr_and_deny_precedence() -> None:
    policy = ScopePolicy(
        allowed_hosts=["*.example.com"],
        allowed_cidrs=["10.0.0.0/8"],
        denied_hosts=["prod.example.com"],
        allow_private_ips=True,
    )
    engine = PermissionEngine(policy)
    assert engine.evaluate(_manifest(), target="https://api.example.com").allowed
    assert not engine.evaluate(_manifest(), target="https://example.com").allowed
    assert not engine.evaluate(_manifest(), target="https://prod.example.com").allowed
    assert engine.evaluate(_manifest(), target="10.12.34.56").allowed
    assert not engine.evaluate(_manifest(), target="192.168.1.1").allowed


def test_private_ip_block() -> None:
    policy = ScopePolicy(allow_all=True, allow_private_ips=False)
    engine = PermissionEngine(policy)
    assert not engine.evaluate(_manifest(), target="127.0.0.1").allowed
    assert engine.evaluate(_manifest(), target="93.184.216.34").allowed


def test_mixed_broad_cidr_cannot_bypass_private_ip_block() -> None:
    policy = ScopePolicy(allowed_cidrs=["128.0.0.0/1"], allow_private_ips=False)
    engine = PermissionEngine(policy)
    decision = engine.evaluate(_manifest(), target="128.0.0.0/1")
    assert not decision.allowed
    assert decision.code == ErrorCode.SCOPE_DENIED


def test_ipv4_mapped_ipv6_blocked_when_private_ips_disallowed() -> None:
    policy = ScopePolicy(allow_all=True, allow_private_ips=False)
    engine = PermissionEngine(policy)
    assert not engine.evaluate(_manifest(), target="::ffff:127.0.0.1").allowed
    assert not engine.evaluate(_manifest(), target="::ffff:192.168.1.1").allowed
    assert not engine.evaluate(_manifest(), target="::ffff:10.0.0.0/104").allowed


def test_allowlisted_hostname_resolving_to_private_ip_is_blocked(monkeypatch: object) -> None:
    import ipaddress

    from cybercore.policy import engine as policy_engine

    monkeypatch.setattr(  # type: ignore[attr-defined]
        policy_engine,
        "resolve_host_ips",
        lambda host: [ipaddress.IPv4Address("127.0.0.1")],
    )
    policy = ScopePolicy(allowed_hosts=["rebind.example.com"], allow_private_ips=False)
    engine = PermissionEngine(policy)
    decision = engine.evaluate(_manifest(), target="https://rebind.example.com/")
    assert not decision.allowed
    assert decision.code == ErrorCode.SCOPE_DENIED
    assert "non-public" in decision.reason


def test_approval_store_concurrent_consume_allows_exactly_one_winner(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.db")
    args = {"target": "example.com", "timeout_seconds": 30}
    ticket = store.create(
        tool="sample",
        target="example.com",
        risk_level=RiskLevel.INTRUSIVE,
        arguments=args,
        reason="test concurrency",
    )
    assert store.decide(ticket.id, approve=True) is not None
    digest = canonical_args_sha256(args)

    def try_consume(_: int) -> bool:
        return (
            store.consume(
                ticket.id,
                tool="sample",
                target="example.com",
                arguments_sha256=digest,
            )
            is not None
        )

    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(try_consume, range(10)))
    assert sum(results) == 1
    assert store.get(ticket.id) is not None
    assert store.get(ticket.id).status == ApprovalStatus.CONSUMED  # type: ignore[union-attr]


def test_expired_approval_ticket_fails_closed(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.db", ttl_seconds=1)
    args = {"target": "example.com", "timeout_seconds": 30}
    created_at = utc_now()

    with patch("cybercore.policy.engine.utc_now", return_value=created_at):
        ticket = store.create(
            tool="sample",
            target="example.com",
            risk_level=RiskLevel.INTRUSIVE,
            arguments=args,
            reason="test ttl",
            ttl_seconds=1,
        )
        assert store.decide(ticket.id, approve=True) is not None

    expired_at = created_at + timedelta(seconds=2)
    with patch("cybercore.policy.engine.utc_now", return_value=expired_at):
        fetched = store.get(ticket.id)
        assert fetched is not None
        assert fetched.status == ApprovalStatus.EXPIRED
        engine = PermissionEngine(
            ScopePolicy(
                allow_all=True,
                allow_private_ips=True,
                max_auto_risk=RiskLevel.ACTIVE_RECON,
            ),
            store,
        )
        dec = engine.evaluate(
            _manifest(RiskLevel.INTRUSIVE),
            target="example.com",
            canonical_arguments=args,
            approval_id=ticket.id,
        )
        assert not dec.allowed
        assert store.consume(ticket.id) is None


def test_unsafe_argument_rejected() -> None:
    engine = PermissionEngine(ScopePolicy(allow_all=True))
    decision = engine.evaluate(_manifest(), target="example.com", arguments=["-p", "80;whoami"])
    assert not decision.allowed
    assert decision.code == ErrorCode.UNSAFE_ARGUMENT


def test_risk_blocking_and_approval_ticket_flow(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.db")
    # Use an IP literal so these approval-flow tests don't depend on live DNS.
    policy = ScopePolicy(
        allow_all=True,
        allow_private_ips=True,
        max_auto_risk=RiskLevel.ACTIVE_RECON,
        blocked_risks=[RiskLevel.EXPLOIT],
    )
    engine = PermissionEngine(policy, store)

    exploit_dec = engine.evaluate(_manifest(RiskLevel.EXPLOIT), target="example.com")
    assert not exploit_dec.allowed
    assert exploit_dec.code == ErrorCode.RISK_DENIED

    intrusive_manifest = _manifest(RiskLevel.INTRUSIVE)
    pending_dec = engine.evaluate(intrusive_manifest, target="example.com")
    assert not pending_dec.allowed
    assert pending_dec.requires_approval

    approved_args = {"target": "example.com", "ports": "80"}
    tampered_args = {"target": "example.com", "ports": "1-65535"}
    ticket = store.create(
        tool=intrusive_manifest.name,
        target="example.com",
        risk_level=RiskLevel.INTRUSIVE,
        arguments=approved_args,
        reason=pending_dec.reason,
    )
    assert not engine.evaluate(
        intrusive_manifest,
        target="example.com",
        canonical_arguments=approved_args,
        approval_id=ticket.id,
    ).allowed
    assert store.decide(ticket.id, approve=True) is not None
    # Cannot re-decide an already decided ticket.
    assert store.decide(ticket.id, approve=False) is None
    # Tampered arguments must be rejected.
    assert not engine.evaluate(
        intrusive_manifest,
        target="example.com",
        canonical_arguments=tampered_args,
        approval_id=ticket.id,
    ).allowed
    # Exact canonical arguments match.
    assert engine.evaluate(
        intrusive_manifest,
        target="example.com",
        canonical_arguments=approved_args,
        approval_id=ticket.id,
    ).allowed
    # Other target rejected.
    assert not engine.evaluate(
        intrusive_manifest,
        target="other.com",
        canonical_arguments=approved_args,
        approval_id=ticket.id,
    ).allowed
    # Consumed ticket cannot be replayed.
    assert store.consume(ticket.id) is not None
    assert store.consume(ticket.id) is None
    assert not engine.evaluate(
        intrusive_manifest,
        target="example.com",
        canonical_arguments=approved_args,
        approval_id=ticket.id,
    ).allowed
