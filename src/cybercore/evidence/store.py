"""Append-only JSONL evidence store, SHA-256 output paging, and SARIF 2.1.0 exporter."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

from cybercore.domain.models import EvidenceRecord, Severity

_SAFE_REF_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


@dataclass(frozen=True)
class StoredOutput:
    """Metadata describing a persisted stdout/stderr artifact."""

    ref: str
    sha256: str
    byte_length: int


class OutputStore:
    """Stores raw command output on disk and serves paged reads to protect LLM context."""

    def __init__(self, root: Path) -> None:
        self._root = root

    def put(self, content: str, *, suffix: str = "txt") -> StoredOutput:
        self._root.mkdir(parents=True, exist_ok=True)
        raw = content.encode("utf-8", errors="replace")
        digest = hashlib.sha256(raw).hexdigest()
        ref = f"{uuid4().hex[:12]}.{suffix}"
        target = self._root / ref
        target.write_bytes(raw)
        return StoredOutput(ref=ref, sha256=digest, byte_length=len(raw))

    def read_page(
        self,
        ref: str,
        *,
        offset: int = 0,
        limit: int = 4000,
        transform: Any | None = None,
    ) -> dict[str, Any]:
        if not _SAFE_REF_RE.match(ref):
            raise ValueError(f"Invalid output reference: {ref!r}")
        path = (self._root / ref).resolve()
        if path.parent != self._root.resolve() or not path.exists():
            raise FileNotFoundError(f"Output reference not found: {ref}")
        text = path.read_text(encoding="utf-8", errors="replace")
        # Apply optional privacy transform BEFORE slicing so secrets split across pages are caught.
        if transform is not None:
            text = transform(text)
        safe_offset = max(0, offset)
        safe_limit = max(1, min(limit, 32000))
        chunk = text[safe_offset : safe_offset + safe_limit]
        next_offset = safe_offset + len(chunk)
        return {
            "ref": ref,
            "offset": safe_offset,
            "total_chars": len(text),
            "content": chunk,
            "has_more": next_offset < len(text),
            "next_offset": next_offset if next_offset < len(text) else None,
        }


class EvidenceStore:
    """Append-only JSONL store for structured EvidenceRecord entries."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def append(self, record: EvidenceRecord) -> EvidenceRecord:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        line = record.model_dump_json() + "\n"
        with self._path.open("a", encoding="utf-8") as fh:
            fh.write(line)
        return record

    def list_records(
        self,
        *,
        limit: int = 50,
        tool: str | None = None,
        session_id: str | None = None,
    ) -> list[EvidenceRecord]:
        if not self._path.exists():
            return []
        records: list[EvidenceRecord] = []
        with self._path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                rec = EvidenceRecord.model_validate_json(line)
                if tool and rec.tool != tool:
                    continue
                if session_id and rec.session_id != session_id:
                    continue
                records.append(rec)
        return records[-max(1, limit) :]

    def get(self, evidence_id: str) -> EvidenceRecord | None:
        for rec in self.list_records(limit=10000):
            if rec.id == evidence_id:
                return rec
        return None


def export_sarif(records: list[EvidenceRecord], *, tool_version: str = "0.1.0") -> dict[str, Any]:
    """Convert CyberCore evidence findings into a SARIF 2.1.0 document."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for rec in records:
        for finding in rec.findings:
            if finding.rule_id not in rules:
                rules[finding.rule_id] = {
                    "id": finding.rule_id,
                    "shortDescription": {"text": finding.title},
                    "defaultConfiguration": {"level": _SARIF_LEVEL[finding.severity]},
                }
            target_uri = finding.target or rec.target or "unknown"
            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": _SARIF_LEVEL[finding.severity],
                    "message": {"text": finding.description or finding.title},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": target_uri},
                            }
                        }
                    ],
                    "properties": {
                        "cybercore_evidence_id": rec.id,
                        "cybercore_tool": rec.tool,
                        "severity": finding.severity.value,
                        "provenance": rec.provenance.value,
                    },
                }
            )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CyberCore",
                        "version": tool_version,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif(
    records: list[EvidenceRecord], output_path: Path, *, version: str = "0.1.0"
) -> Path:
    """Serialize SARIF 2.1.0 output to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = export_sarif(records, tool_version=version)
    output_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return output_path
