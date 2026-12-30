from pathlib import Path

import pytest

from cybercore.domain.models import EvidenceRecord, Finding, RiskLevel, Severity
from cybercore.evidence.store import EvidenceStore, OutputStore, export_sarif, write_sarif


def test_output_store_paging_and_traversal_guard(tmp_path: Path) -> None:
    store = OutputStore(tmp_path / "outputs")
    meta = store.put("abcdefghij")
    assert len(meta.sha256) == 64
    assert meta.byte_length == 10

    page1 = store.read_page(meta.ref, offset=0, limit=4)
    assert page1["content"] == "abcd"
    assert page1["has_more"] is True
    assert page1["next_offset"] == 4

    page2 = store.read_page(meta.ref, offset=4, limit=10)
    assert page2["content"] == "efghij"
    assert page2["has_more"] is False
    assert page2["next_offset"] is None

    with pytest.raises(ValueError):
        store.read_page("../secret.txt")


def test_evidence_store_and_sarif_export(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "evidence.jsonl")
    rec = EvidenceRecord(
        session_id="sess1",
        tool="http_probe",
        tool_version="0.1.0",
        target="https://example.com",
        risk_level=RiskLevel.READ_ONLY,
        summary="HTTP 200",
        findings=[
            Finding(
                rule_id="http.missing_security_headers",
                title="Missing headers",
                severity=Severity.LOW,
                target="https://example.com",
                description="Missing CSP",
            )
        ],
    )
    store.append(rec)
    listed = store.list_records(limit=10)
    assert len(listed) == 1
    assert store.get(rec.id) is not None
    assert store.get("does-not-exist") is None

    sarif = export_sarif(listed)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 1
    assert sarif["runs"][0]["results"][0]["ruleId"] == "http.missing_security_headers"

    out_path = write_sarif(listed, tmp_path / "out.sarif")
    assert out_path.exists()
