"""Pydantic schemas for declarative CyberCore YAML workflows."""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9._-]+$")


class StepStatus(StrEnum):
    """Execution outcome of a single workflow step."""

    OK = "ok"
    FAILED = "failed"
    SKIPPED = "skipped"
    BLOCKED = "blocked"


class WorkflowStep(BaseModel):
    """Single tool invocation inside a declarative YAML workflow."""

    model_config = ConfigDict(extra="forbid")

    id: str
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    for_each: str | None = None
    max_items: int = Field(default=25, ge=1, le=500)
    when: Literal["always", "on_success", "on_failure"] = "on_success"
    continue_on_error: bool = False
    timeout_seconds: int | None = Field(default=None, ge=1, le=3600)

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or not _SAFE_ID_RE.match(cleaned):
            raise ValueError(f"Invalid step id {value!r}; use [a-zA-Z0-9._-]+.")
        return cleaned


class WorkflowDefinition(BaseModel):
    """Top-level schema for a CyberCore YAML workflow."""

    model_config = ConfigDict(extra="forbid")

    name: str
    version: str = "0.1.0"
    description: str = ""
    inputs: dict[str, Any] = Field(default_factory=dict)
    steps: list[WorkflowStep] = Field(min_length=1)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or not _SAFE_ID_RE.match(cleaned):
            raise ValueError(f"Invalid workflow name {value!r}; use [a-zA-Z0-9._-]+.")
        return cleaned

    @model_validator(mode="after")
    def _validate_unique_step_ids(self) -> WorkflowDefinition:
        seen: set[str] = set()
        for step in self.steps:
            if step.id in seen:
                raise ValueError(f"Duplicate workflow step id: {step.id!r}")
            seen.add(step.id)
        return self


class StepResult(BaseModel):
    """Normalized result captured for each workflow step."""

    step_id: str
    tool: str
    status: StepStatus
    evidence_id: str | None = None
    approval_id: str | None = None
    summary: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)
    findings_count: int = 0
    error_code: str | None = None
    error_message: str | None = None


class WorkflowRunResult(BaseModel):
    """Aggregate result returned by ``WorkflowRunner.run()``."""

    workflow: str
    ok: bool
    completed_steps: int = 0
    skipped_steps: int = 0
    failed_steps: int = 0
    blocked_steps: int = 0
    evidence_ids: list[str] = Field(default_factory=list)
    steps: list[StepResult] = Field(default_factory=list)
