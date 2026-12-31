"""Safe YAML loader, SSTI-free template renderer, registry, and sequential runner."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

from cybercore.domain.models import ErrorCode
from cybercore.workflows.models import (
    StepResult,
    StepStatus,
    WorkflowDefinition,
    WorkflowRunResult,
)

if TYPE_CHECKING:
    from cybercore.core.service import CyberCoreService

_PLACEHOLDER_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}")
_FULL_PLACEHOLDER_RE = re.compile(r"^\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}$")
_POLICY_BLOCK_CODES = {
    ErrorCode.SCOPE_DENIED.value,
    ErrorCode.RISK_DENIED.value,
    ErrorCode.APPROVAL_REQUIRED.value,
    ErrorCode.UNSAFE_ARGUMENT.value,
}
_BUILTIN_DIR = Path(__file__).parent / "builtin"


def _lookup_path(context: dict[str, Any], dotted: str) -> Any:
    current: Any = context
    for part in dotted.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            raise KeyError(f"Unknown template variable: '{dotted}'")
    return current


def render_value(value: Any, context: dict[str, Any]) -> Any:
    """Safely substitute ``{{ dotted.path }}`` placeholders without ``eval`` or Jinja2."""
    if isinstance(value, str):
        full_match = _FULL_PLACEHOLDER_RE.match(value.strip())
        if full_match:
            return _lookup_path(context, full_match.group(1))
        return _PLACEHOLDER_RE.sub(lambda m: str(_lookup_path(context, m.group(1))), value)
    if isinstance(value, list):
        return [render_value(item, context) for item in value]
    if isinstance(value, dict):
        return {k: render_value(v, context) for k, v in value.items()}
    return value


def load_workflow_yaml(path: Path) -> WorkflowDefinition:
    """Load and validate a YAML workflow using ``yaml.safe_load`` only."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Workflow file '{path}' must contain a YAML mapping at top level.")
    return WorkflowDefinition.model_validate(raw)


class WorkflowRegistry:
    """Discovers declarative YAML workflows from built-in and optional custom directories."""

    def __init__(self, search_dirs: list[Path] | None = None) -> None:
        self._dirs: list[Path] = [_BUILTIN_DIR]
        if search_dirs:
            self._dirs.extend(search_dirs)

    def _discover(self) -> dict[str, WorkflowDefinition]:
        found: dict[str, WorkflowDefinition] = {}
        for directory in self._dirs:
            if not directory.is_dir():
                continue
            for path in sorted(directory.iterdir()):
                if path.suffix.lower() not in {".yaml", ".yml"} or not path.is_file():
                    continue
                wf = load_workflow_yaml(path)
                found[wf.name] = wf
        return found

    def list_workflows(self) -> list[dict[str, Any]]:
        return [
            {
                "name": wf.name,
                "version": wf.version,
                "description": wf.description,
                "inputs": wf.inputs,
                "step_count": len(wf.steps),
            }
            for _, wf in sorted(self._discover().items(), key=lambda kv: kv[0])
        ]

    def get(self, name: str) -> WorkflowDefinition | None:
        return self._discover().get(name)


class WorkflowRunner:
    """Executes workflow steps sequentially via ``CyberCoreService.run_tool()``."""

    def __init__(self, service: CyberCoreService) -> None:
        self._service = service

    def run(
        self,
        workflow: WorkflowDefinition,
        *,
        inputs: dict[str, Any] | None = None,
        allow_scope: bool = False,
    ) -> WorkflowRunResult:
        merged_inputs = {**workflow.inputs, **(inputs or {})}
        context: dict[str, Any] = {"inputs": merged_inputs, "steps": {}}

        results: list[StepResult] = []
        evidence_ids: list[str] = []
        has_failure = False
        completed = 0
        skipped = 0
        failed = 0
        blocked = 0

        for step in workflow.steps:
            should_run = (
                step.when == "always"
                or (step.when == "on_success" and not has_failure)
                or (step.when == "on_failure" and has_failure)
            )
            if not should_run:
                skipped += 1
                results.append(
                    StepResult(
                        step_id=step.id,
                        tool=step.tool,
                        status=StepStatus.SKIPPED,
                        summary=f"Skipped (when={step.when}).",
                    )
                )
                continue

            # Expand optional for_each list while preserving full policy checks per item.
            if step.for_each is not None:
                try:
                    raw_items = render_value(step.for_each, context)
                except KeyError as exc:
                    failed += 1
                    if not step.continue_on_error:
                        has_failure = True
                    results.append(
                        StepResult(
                            step_id=step.id,
                            tool=step.tool,
                            status=StepStatus.FAILED,
                            error_code=ErrorCode.INVALID_INPUT.value,
                            error_message=str(exc),
                        )
                    )
                    continue
                if not isinstance(raw_items, list):
                    failed += 1
                    if not step.continue_on_error:
                        has_failure = True
                    results.append(
                        StepResult(
                            step_id=step.id,
                            tool=step.tool,
                            status=StepStatus.FAILED,
                            error_code=ErrorCode.INVALID_INPUT.value,
                            error_message=(
                                f"for_each expression '{step.for_each}' must resolve to a list."
                            ),
                        )
                    )
                    continue
                if not raw_items:
                    skipped += 1
                    results.append(
                        StepResult(
                            step_id=step.id,
                            tool=step.tool,
                            status=StepStatus.SKIPPED,
                            summary="Skipped (for_each resolved to empty list).",
                        )
                    )
                    continue
                if len(raw_items) > step.max_items:
                    failed += 1
                    if not step.continue_on_error:
                        has_failure = True
                    results.append(
                        StepResult(
                            step_id=step.id,
                            tool=step.tool,
                            status=StepStatus.FAILED,
                            error_code=ErrorCode.INVALID_INPUT.value,
                            error_message=(
                                f"for_each produced {len(raw_items)} item(s), "
                                f"exceeding max_items={step.max_items}."
                            ),
                        )
                    )
                    continue
                for idx, item in enumerate(raw_items):
                    item_ctx = {**context, "item": item}
                    item_step_id = f"{step.id}[{idx}]"
                    try:
                        rendered_item_args = render_value(step.arguments, item_ctx)
                    except KeyError as exc:
                        failed += 1
                        if not step.continue_on_error:
                            has_failure = True
                        results.append(
                            StepResult(
                                step_id=item_step_id,
                                tool=step.tool,
                                status=StepStatus.FAILED,
                                error_code=ErrorCode.INVALID_INPUT.value,
                                error_message=str(exc),
                            )
                        )
                        continue
                    resp = self._service.run_tool(
                        step.tool,
                        arguments=rendered_item_args,
                        allow_scope=allow_scope,
                        timeout_seconds=step.timeout_seconds,
                    )
                    if resp.evidence_id:
                        evidence_ids.append(resp.evidence_id)
                    if resp.ok:
                        completed += 1
                        results.append(
                            StepResult(
                                step_id=item_step_id,
                                tool=step.tool,
                                status=StepStatus.OK,
                                evidence_id=resp.evidence_id,
                                summary=resp.summary,
                                data=resp.data,
                                findings_count=len(resp.findings),
                            )
                        )
                    else:
                        err_code = (
                            resp.error.code.value
                            if resp.error
                            else ErrorCode.EXECUTION_FAILED.value
                        )
                        err_msg = resp.error.message if resp.error else "Step execution failed."
                        is_blocked = err_code in _POLICY_BLOCK_CODES
                        if is_blocked:
                            blocked += 1
                            status = StepStatus.BLOCKED
                        else:
                            failed += 1
                            status = StepStatus.FAILED
                        if not step.continue_on_error:
                            has_failure = True
                        results.append(
                            StepResult(
                                step_id=item_step_id,
                                tool=step.tool,
                                status=status,
                                evidence_id=resp.evidence_id,
                                approval_id=resp.approval_id,
                                summary=resp.summary,
                                data=resp.data,
                                findings_count=len(resp.findings),
                                error_code=err_code,
                                error_message=err_msg,
                            )
                        )
                continue

            try:
                rendered_args = render_value(step.arguments, context)
            except KeyError as exc:
                failed += 1
                if not step.continue_on_error:
                    has_failure = True
                results.append(
                    StepResult(
                        step_id=step.id,
                        tool=step.tool,
                        status=StepStatus.FAILED,
                        error_code=ErrorCode.INVALID_INPUT.value,
                        error_message=str(exc),
                    )
                )
                continue

            resp = self._service.run_tool(
                step.tool,
                arguments=rendered_args,
                allow_scope=allow_scope,
                timeout_seconds=step.timeout_seconds,
            )
            if resp.evidence_id:
                evidence_ids.append(resp.evidence_id)

            if resp.ok:
                completed += 1
                step_result = StepResult(
                    step_id=step.id,
                    tool=step.tool,
                    status=StepStatus.OK,
                    evidence_id=resp.evidence_id,
                    summary=resp.summary,
                    data=resp.data,
                    findings_count=len(resp.findings),
                )
                raw_data = getattr(
                    getattr(self._service, "_internal", None),
                    "last_raw_data",
                    resp.data,
                )
                context["steps"][step.id] = {
                    "ok": True,
                    "summary": resp.summary,
                    "data": raw_data if isinstance(raw_data, dict) else resp.data,
                    "evidence_id": resp.evidence_id,
                }
            else:
                err_code = resp.error.code.value if resp.error else ErrorCode.EXECUTION_FAILED.value
                err_msg = resp.error.message if resp.error else "Step execution failed."
                is_blocked = err_code in _POLICY_BLOCK_CODES
                if is_blocked:
                    blocked += 1
                    status = StepStatus.BLOCKED
                else:
                    failed += 1
                    status = StepStatus.FAILED
                if not step.continue_on_error:
                    has_failure = True
                step_result = StepResult(
                    step_id=step.id,
                    tool=step.tool,
                    status=status,
                    evidence_id=resp.evidence_id,
                    approval_id=resp.approval_id,
                    summary=resp.summary,
                    data=resp.data,
                    findings_count=len(resp.findings),
                    error_code=err_code,
                    error_message=err_msg,
                )
                context["steps"][step.id] = {
                    "ok": False,
                    "summary": resp.summary,
                    "data": resp.data,
                    "error_code": err_code,
                }
            results.append(step_result)

        return WorkflowRunResult(
            workflow=workflow.name,
            ok=failed == 0 and blocked == 0,
            completed_steps=completed,
            skipped_steps=skipped,
            failed_steps=failed,
            blocked_steps=blocked,
            evidence_ids=evidence_ids,
            steps=results,
        )
