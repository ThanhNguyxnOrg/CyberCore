from pathlib import Path

from cybercore.domain.models import ErrorCode, RiskLevel, ScopePolicy, ToolManifest
from cybercore.policy.engine import ApprovalStore, PermissionEngine, extract_host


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
    assert extract_host("-list") is None
    assert extract_host("--config=/etc/passwd") is None
    assert extract_host("") is None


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


def test_unsafe_argument_rejected() -> None:
    engine = PermissionEngine(ScopePolicy(allow_all=True))
    decision = engine.evaluate(_manifest(), target="example.com", arguments=["-p", "80;whoami"])
    assert not decision.allowed
    assert decision.code == ErrorCode.UNSAFE_ARGUMENT


def test_risk_blocking_and_approval_ticket_flow(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.json")
    policy = ScopePolicy(
        allow_all=True,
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

    ticket = store.create(
        tool=intrusive_manifest.name,
        target="example.com",
        risk_level=RiskLevel.INTRUSIVE,
        arguments={},
        reason=pending_dec.reason,
    )
    assert not engine.evaluate(
        intrusive_manifest, target="example.com", approval_id=ticket.id
    ).allowed
    store.decide(ticket.id, approve=True)
    assert engine.evaluate(intrusive_manifest, target="example.com", approval_id=ticket.id).allowed
    assert not engine.evaluate(
        intrusive_manifest, target="other.com", approval_id=ticket.id
    ).allowed
