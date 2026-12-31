"""Shared application service invoked by both Typer CLI and FastMCP server."""

from __future__ import annotations

import hashlib
import platform
import shutil
import tempfile
import threading
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from cybercore import __version__
from cybercore.adapters import register_default_adapters
from cybercore.adapters.gitleaks import redact_gitleaks_secrets
from cybercore.adapters.trivy import redact_trivy_secrets
from cybercore.core.config import CyberCoreSettings
from cybercore.core.registry import ToolRegistry
from cybercore.domain.models import (
    ApprovalRequest,
    ApprovalStatus,
    ErrorCode,
    EvidenceRecord,
    Finding,
    ProbeResult,
    Provenance,
    ScopePolicy,
    ToolError,
    ToolManifest,
    ToolRunResponse,
)
from cybercore.evidence.store import EvidenceStore, OutputStore, export_sarif
from cybercore.policy.engine import ApprovalStore, PermissionEngine, canonical_args_sha256
from cybercore.policy.privacy import PrivacyVault
from cybercore.runtime.docker import DockerSandboxBackend, SandboxConfig
from cybercore.runtime.local import ExecutionBackend, LocalProcessBackend
from cybercore.workflows.engine import WorkflowRegistry, WorkflowRunner
from cybercore.workflows.models import WorkflowDefinition, WorkflowRunResult


def _extract_image_registry_host(image_ref: str) -> str:
    """Extract registry hostname from an image reference, defaulting to Docker Hub."""
    ref = image_ref.strip().split("@", 1)[0]
    first_segment = ref.split("/", 1)[0]
    if "/" in ref and (
        "." in first_segment or ":" in first_segment or first_segment == "localhost"
    ):
        return first_segment
    return "index.docker.io"


def _hash_local_nuclei_templates(templates: list[str]) -> dict[str, str]:
    """Require and SHA-256 hash every declared local Nuclei YAML template file/directory."""
    if not templates:
        raise ValueError("Nuclei requires at least one explicit local template path.")
    digests: dict[str, str] = {}
    for tpl in templates:
        try:
            path = Path(tpl).resolve()
            if not path.exists():
                raise ValueError(f"Nuclei template path does not exist: '{tpl}'.")
            if path.is_file():
                if path.suffix.lower() not in {".yaml", ".yml"}:
                    raise ValueError(
                        "Nuclei template must be a .yaml/.yml file "
                        f"(list indirection disallowed): '{tpl}'."
                    )
                digests[tpl] = hashlib.sha256(path.read_bytes()).hexdigest()
            elif path.is_dir():
                files = sorted(
                    p
                    for p in path.rglob("*")
                    if p.is_file() and p.suffix.lower() in {".yaml", ".yml"}
                )
                if not files:
                    raise ValueError(f"Nuclei template directory has no YAML files: '{tpl}'.")
                h = hashlib.sha256()
                for child in files:
                    h.update(child.relative_to(path).as_posix().encode("utf-8"))
                    h.update(child.read_bytes())
                digests[tpl] = h.hexdigest()
            else:
                raise ValueError(
                    f"Nuclei template path is not a regular file or directory: '{tpl}'."
                )
        except OSError as exc:
            raise ValueError(f"Failed to read Nuclei template '{tpl}': {exc}") from exc
    return digests


def _snapshot_nuclei_templates(
    templates: list[str],
    expected_digests: dict[str, str],
    snapshot_root: Path,
) -> list[str]:
    """Copy approved local templates into an immutable temp snapshot and verify exact hashes."""
    snapshot_paths: list[str] = []
    for idx, tpl in enumerate(templates):
        try:
            src = Path(tpl).resolve()
            if not src.exists():
                raise ValueError(f"Nuclei template vanished before snapshot: '{tpl}'.")
            dest_base = snapshot_root / f"tpl_{idx}"
            if src.is_file():
                if src.suffix.lower() not in {".yaml", ".yml"}:
                    raise ValueError(f"Disallowed non-YAML Nuclei template: '{tpl}'.")
                dest_base.mkdir(parents=True, exist_ok=True)
                dest_file = dest_base / src.name
                shutil.copyfile(src, dest_file)
                actual = hashlib.sha256(dest_file.read_bytes()).hexdigest()
                snapshot_paths.append(str(dest_file))
            elif src.is_dir():
                files = sorted(
                    p
                    for p in src.rglob("*")
                    if p.is_file() and p.suffix.lower() in {".yaml", ".yml"}
                )
                if not files:
                    raise ValueError(f"Nuclei template directory has no YAML files: '{tpl}'.")
                h = hashlib.sha256()
                for child in files:
                    rel = child.relative_to(src)
                    dest_file = dest_base / rel
                    dest_file.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(child, dest_file)
                    h.update(rel.as_posix().encode("utf-8"))
                    h.update(dest_file.read_bytes())
                actual = h.hexdigest()
                snapshot_paths.append(str(dest_base))
            else:
                raise ValueError(f"Nuclei template path is not a file or directory: '{tpl}'.")
        except OSError as exc:
            raise ValueError(f"Failed to snapshot Nuclei template '{tpl}': {exc}") from exc

        if actual != expected_digests.get(tpl):
            raise ValueError(
                f"Nuclei template '{tpl}' changed between approval and execution snapshot."
            )
    return snapshot_paths


def _replace_nuclei_template_args(command: list[str], snapshot_paths: list[str]) -> list[str]:
    """Replace each ``-t <path>`` pair with its verified immutable snapshot path."""
    out: list[str] = []
    idx = 0
    tpl_idx = 0
    while idx < len(command):
        arg = command[idx]
        if arg == "-t" and idx + 1 < len(command) and tpl_idx < len(snapshot_paths):
            out.extend(["-t", snapshot_paths[tpl_idx]])
            tpl_idx += 1
            idx += 2
            continue
        out.append(arg)
        idx += 1
    return out


class CyberCoreService:
    """Single orchestration boundary ensuring CLI and MCP share identical governance."""

    def __init__(
        self,
        settings: CyberCoreSettings | None = None,
        *,
        registry: ToolRegistry | None = None,
        backend: ExecutionBackend | None = None,
        policy: ScopePolicy | None = None,
    ) -> None:
        self.settings = settings or CyberCoreSettings()
        if backend is not None:
            self.backend: ExecutionBackend = backend
        elif self.settings.backend == "docker":
            self.backend = DockerSandboxBackend(
                SandboxConfig(
                    image=self.settings.docker_image,
                    network_mode=self.settings.docker_network_mode,
                    internal_network=self.settings.docker_internal_network,
                    memory_limit=self.settings.docker_memory_limit,
                    cpus=self.settings.docker_cpus,
                    pids_limit=self.settings.docker_pids_limit,
                )
            )
        else:
            self.backend = LocalProcessBackend()
        self.approvals = ApprovalStore(self.settings.approvals_path)
        self.outputs = OutputStore(self.settings.outputs_dir)
        self.evidence = EvidenceStore(self.settings.evidence_path)
        self.policy = policy or self.settings.build_scope_policy()
        self.permissions = PermissionEngine(self.policy, self.approvals)
        self.privacy = PrivacyVault(session_prefix=self.settings.session_id)
        self._internal = threading.local()
        if registry is None:
            self.registry = ToolRegistry()
            register_default_adapters(self.registry)
        else:
            self.registry = registry
        self.workflows = WorkflowRegistry()

    def health_check(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "session_id": self.settings.session_id,
            "backend": self.settings.backend,
            "platform": platform.system(),
            "platform_release": platform.release(),
            "python": platform.python_version(),
            "tool_count": len(self.registry.list_manifests()),
            "state_dir": str(self.settings.state_dir),
        }

    def doctor(self) -> dict[str, Any]:
        probes: list[ProbeResult] = self.registry.probe_all(self.backend)
        available = [p.tool for p in probes if p.available]
        missing = [p.tool for p in probes if not p.available]
        docker_status = DockerSandboxBackend().probe_daemon()
        return {
            "status": "ok" if available else "degraded",
            "backend": self.settings.backend,
            "platform": platform.system(),
            "docker": docker_status,
            "available_tools": available,
            "unavailable_tools": missing,
            "probes": [p.model_dump(mode="json") for p in probes],
        }

    def list_tools(self, *, category: str | None = None) -> list[ToolManifest]:
        return self.registry.list_manifests(category=category)

    def describe_tool(self, name: str) -> dict[str, Any] | None:
        return self.registry.describe(name)

    def run_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        approval_id: str | None = None,
        allow_scope: bool = False,
        timeout_seconds: int | None = None,
    ) -> ToolRunResponse:
        adapter = self.registry.get(name)
        if adapter is None:
            return ToolRunResponse(
                ok=False,
                tool=name,
                error=ToolError(
                    code=ErrorCode.TOOL_NOT_FOUND,
                    message=f"Tool '{name}' is not registered.",
                    remediation="Call list_tools to inspect available adapters.",
                ),
            )

        try:
            params = adapter.input_model.model_validate(arguments or {})
        except ValidationError as exc:
            return self._safe_error_response(
                tool=name,
                error=ToolError(
                    code=ErrorCode.INVALID_INPUT,
                    message=f"Invalid arguments for '{name}'.",
                    remediation="Call describe_tool to check the required input schema.",
                    details={"validation_errors": exc.errors()},
                ),
            )

        target = adapter.extract_target(params)
        active_policy = (
            self.policy.model_copy(update={"allow_all": True}) if allow_scope else self.policy
        )
        engine = PermissionEngine(active_policy, self.approvals)

        # Fail closed: never silently run host in-process adapters when Docker isolation is active.
        is_docker = isinstance(self.backend, DockerSandboxBackend)
        if is_docker and adapter.manifest.binary is None:
            return ToolRunResponse(
                ok=False,
                tool=name,
                error=ToolError(
                    code=ErrorCode.RISK_DENIED,
                    message=(
                        f"In-process adapter '{name}' executes on the host and cannot run "
                        "under DockerSandboxBackend without breaking container isolation."
                    ),
                    remediation="Switch to CYBERCORE_BACKEND=local or use a containerized adapter.",
                ),
            )

        # Fail closed when host files/templates are not automatically bind-mounted into Docker.
        if is_docker and name == "trivy" and getattr(params, "scan_type", None) == "fs":
            return ToolRunResponse(
                ok=False,
                tool=name,
                error=ToolError(
                    code=ErrorCode.RISK_DENIED,
                    message=(
                        "Trivy filesystem scans cannot run automatically in DockerSandboxBackend "
                        "because host repository paths are not bind-mounted into the worker."
                    ),
                    remediation="Run trivy fs with CYBERCORE_BACKEND=local.",
                ),
            )
        if (
            is_docker
            and name == "trivy"
            and getattr(params, "scan_type", None) == "image"
            and self.settings.docker_network_mode == "none"
        ):
            return ToolRunResponse(
                ok=False,
                tool=name,
                error=ToolError(
                    code=ErrorCode.RISK_DENIED,
                    message=(
                        "Trivy image scans cannot run in DockerSandboxBackend with "
                        "network_mode='none' because registry access and vulnerability DB "
                        "downloads are disabled."
                    ),
                    remediation="Run trivy image with CYBERCORE_BACKEND=local.",
                ),
            )
        if is_docker and name == "gitleaks":
            return ToolRunResponse(
                ok=False,
                tool=name,
                error=ToolError(
                    code=ErrorCode.RISK_DENIED,
                    message=(
                        "Gitleaks scans cannot run automatically in DockerSandboxBackend "
                        "because host repository paths are not bind-mounted into the worker."
                    ),
                    remediation="Run gitleaks with CYBERCORE_BACKEND=local.",
                ),
            )
        if is_docker and name == "nuclei":
            return ToolRunResponse(
                ok=False,
                tool=name,
                error=ToolError(
                    code=ErrorCode.RISK_DENIED,
                    message=(
                        "Nuclei local template scans cannot run automatically in "
                        "DockerSandboxBackend because approved host templates are not "
                        "bind-mounted into the worker container."
                    ),
                    remediation="Run nuclei with CYBERCORE_BACKEND=local.",
                ),
            )

        # Under Docker, resolve external binaries by container-side name (never Windows host path).
        if is_docker:
            command_binary: str | None = adapter.manifest.binary
            probe = ProbeResult(
                tool=name,
                available=True,
                binary_path=command_binary,
                version=adapter.manifest.version,
                reason="Containerized adapter (executed inside DockerSandboxBackend).",
            )
        else:
            probe = adapter.probe(self.backend)
            if not probe.available:
                code = (
                    ErrorCode.BINARY_MISMATCH
                    if probe.reason and "not ProjectDiscovery" in probe.reason
                    else ErrorCode.BINARY_MISSING
                )
                return ToolRunResponse(
                    ok=False,
                    tool=name,
                    error=ToolError(
                        code=code,
                        message=probe.reason or f"Tool '{name}' is not available.",
                        remediation=probe.remediation,
                    ),
                )
            command_binary = probe.binary_path

        command: list[str] = []
        if adapter.manifest.binary is not None:
            try:
                command = adapter.build_command(params, binary_path=command_binary)
            except ValueError as exc:
                return ToolRunResponse(
                    ok=False,
                    tool=name,
                    error=ToolError(
                        code=ErrorCode.INVALID_INPUT,
                        message=str(exc),
                        remediation="Call describe_tool to check valid parameter constraints.",
                    ),
                )

        timeout = (
            timeout_seconds
            if timeout_seconds is not None
            else self.settings.default_timeout_seconds
        )
        if timeout < 1 or timeout > 3600:
            return ToolRunResponse(
                ok=False,
                tool=name,
                error=ToolError(
                    code=ErrorCode.INVALID_INPUT,
                    message=f"timeout_seconds={timeout} is out of bounds (must be 1..3600).",
                    remediation="Pass timeout_seconds between 1 and 3600.",
                ),
            )
        canonical_args: dict[str, Any] = {
            "arguments": params.model_dump(mode="json"),
            "timeout_seconds": timeout,
        }
        if name == "nuclei":
            try:
                template_digests = _hash_local_nuclei_templates(getattr(params, "templates", []))
            except ValueError as exc:
                return ToolRunResponse(
                    ok=False,
                    tool=name,
                    error=ToolError(
                        code=ErrorCode.INVALID_INPUT,
                        message=str(exc),
                        remediation="Provide existing local template file/directory paths.",
                    ),
                )
            canonical_args["template_digests"] = template_digests
        if (name == "trivy" and getattr(params, "scan_type", None) == "fs") or name == "gitleaks":
            raw_target = str(getattr(params, "target", ""))
            resolved_target = Path(raw_target).resolve()
            allowed_roots = (
                [Path(p).resolve() for p in active_policy.allowed_paths]
                if active_policy.allowed_paths
                else [Path.cwd().resolve()]
            )
            in_allowed_root = any(
                resolved_target == root or resolved_target.is_relative_to(root)
                for root in allowed_roots
            )
            if not active_policy.allow_all and not in_allowed_root:
                return self._safe_error_response(
                    tool=name,
                    error=ToolError(
                        code=ErrorCode.SCOPE_DENIED,
                        message=(
                            f"Filesystem path '{raw_target}' is outside authorized allowed_paths."
                        ),
                        remediation="Configure CYBERCORE_ALLOWED_PATHS or scan within cwd.",
                    ),
                )
            if (
                name == "gitleaks"
                and not getattr(params, "no_git", True)
                and not (resolved_target / ".git").exists()
            ):
                return self._safe_error_response(
                    tool=name,
                    error=ToolError(
                        code=ErrorCode.SCOPE_DENIED,
                        message=(
                            "Gitleaks git-history mode (no_git=False) requires scanning the "
                            "repository root containing .git to avoid reading history outside "
                            "allowed_paths."
                        ),
                        remediation="Set no_git=True or target the repository root.",
                    ),
                )

        if name == "trivy" and getattr(params, "scan_type", None) == "image":
            registry_host = _extract_image_registry_host(str(getattr(params, "target", "")))
            registry_decision = engine.evaluate(
                adapter.manifest.model_copy(update={"requires_target": True}),
                target=registry_host,
                arguments=command[1:] if len(command) > 1 else None,
            )
            if not registry_decision.allowed:
                return ToolRunResponse(
                    ok=False,
                    tool=name,
                    error=ToolError(
                        code=registry_decision.code or ErrorCode.SCOPE_DENIED,
                        message=(
                            f"Container registry host '{registry_host}' denied by ScopePolicy: "
                            f"{registry_decision.reason}"
                        ),
                        remediation=registry_decision.remediation,
                    ),
                )

        # External redirect following cannot be re-checked against ScopePolicy per hop.
        if (
            not active_policy.allow_all
            and getattr(params, "follow_redirects", False) is True
            and adapter.manifest.binary is not None
        ):
            return ToolRunResponse(
                ok=False,
                tool=name,
                error=ToolError(
                    code=ErrorCode.SCOPE_DENIED,
                    message=(
                        f"Tool '{name}' cannot use follow_redirects=True under scoped policy "
                        "because redirect hops cannot be verified against ScopePolicy."
                    ),
                    remediation="Set follow_redirects=False or explicitly authorize allow_scope.",
                ),
            )

        decision = engine.evaluate(
            adapter.manifest,
            target=target,
            arguments=command[1:] if len(command) > 1 else None,
            canonical_arguments=canonical_args,
            approval_id=approval_id,
        )
        if not decision.allowed:
            created_approval_id: str | None = None
            if decision.requires_approval:
                ticket = self.approvals.create(
                    tool=name,
                    target=target,
                    risk_level=adapter.manifest.risk_level,
                    arguments=canonical_args,
                    reason=decision.reason,
                )
                created_approval_id = ticket.id
            return self._safe_error_response(
                tool=name,
                approval_id=created_approval_id,
                error=ToolError(
                    code=decision.code or ErrorCode.SCOPE_DENIED,
                    message=decision.reason,
                    remediation=decision.remediation,
                ),
            )

        if approval_id:
            consumed = self.approvals.consume(
                approval_id,
                tool=name,
                target=target,
                arguments_sha256=canonical_args_sha256(canonical_args),
            )
            if consumed is None:
                return ToolRunResponse(
                    ok=False,
                    tool=name,
                    error=ToolError(
                        code=ErrorCode.APPROVAL_REQUIRED,
                        message=(
                            f"Approval ticket '{approval_id}' was already consumed, expired, "
                            "or does not match exact execution parameters."
                        ),
                        remediation="Request and approve a fresh ticket for this execution.",
                    ),
                )

        if name == "nuclei":
            expected_digests = canonical_args.get("template_digests")
            if not isinstance(expected_digests, dict):
                return ToolRunResponse(
                    ok=False,
                    tool=name,
                    error=ToolError(
                        code=ErrorCode.APPROVAL_REQUIRED,
                        message="Missing approved Nuclei template digests.",
                        remediation="Request and approve a fresh ticket for the template.",
                    ),
                )
            with tempfile.TemporaryDirectory(prefix="cybercore-nuclei-tpl-") as tmp_dir:
                try:
                    snap_paths = _snapshot_nuclei_templates(
                        getattr(params, "templates", []),
                        expected_digests,
                        Path(tmp_dir),
                    )
                except ValueError as exc:
                    return ToolRunResponse(
                        ok=False,
                        tool=name,
                        error=ToolError(
                            code=ErrorCode.APPROVAL_REQUIRED,
                            message=str(exc),
                            remediation="Request and approve a fresh ticket for the template.",
                        ),
                    )
                snap_command = _replace_nuclei_template_args(command, snap_paths)
                exec_result = self.backend.execute(snap_command, timeout_seconds=timeout)
        else:
            in_process = adapter.execute_in_process(params)
            if in_process is not None:
                exec_result = in_process
            else:
                exec_result = self.backend.execute(command, timeout_seconds=timeout)

        if name == "trivy":
            persisted_stdout = redact_trivy_secrets(exec_result.stdout)
        elif name == "gitleaks":
            persisted_stdout = redact_gitleaks_secrets(exec_result.stdout)
        else:
            persisted_stdout = exec_result.stdout
        persisted_stderr = exec_result.stderr
        if self.settings.privacy_mode == "tokenize":
            persisted_stdout = self.privacy.tokenize_text(persisted_stdout)
            persisted_stderr = self.privacy.tokenize_text(persisted_stderr)
        stdout_meta = self.outputs.put(persisted_stdout, suffix="out.txt")
        stderr_meta = (
            self.outputs.put(persisted_stderr, suffix="err.txt") if persisted_stderr else None
        )
        truncated = len(exec_result.stdout) > self.settings.inline_output_chars

        if exec_result.timed_out:
            timeout_target = target
            timeout_args = params.model_dump(mode="json")
            timeout_summary = f"{name} timed out after {timeout}s"
            timeout_limitations = [f"Timed out after {timeout} seconds."]
            if self.settings.privacy_mode == "tokenize":
                timeout_target = (
                    self.privacy.tokenize_text(timeout_target)
                    if timeout_target is not None
                    else None
                )
                timeout_args = self.privacy.tokenize_value(timeout_args)
                timeout_summary = self.privacy.tokenize_text(timeout_summary)
                timeout_limitations = [self.privacy.tokenize_text(x) for x in timeout_limitations]
            rec = self.evidence.append(
                EvidenceRecord(
                    session_id=self.settings.session_id,
                    tool=name,
                    tool_version=probe.version or adapter.manifest.version,
                    target=timeout_target,
                    risk_level=adapter.manifest.risk_level,
                    provenance=Provenance.OBSERVATION,
                    summary=timeout_summary,
                    arguments=timeout_args,
                    exit_code=exec_result.exit_code,
                    duration_ms=exec_result.duration_ms,
                    stdout_ref=stdout_meta.ref,
                    stderr_ref=stderr_meta.ref if stderr_meta else None,
                    stdout_sha256=stdout_meta.sha256,
                    stderr_sha256=stderr_meta.sha256 if stderr_meta else None,
                    stdout_bytes=stdout_meta.byte_length,
                    stderr_bytes=stderr_meta.byte_length if stderr_meta else 0,
                    truncated=truncated,
                    limitations=timeout_limitations,
                )
            )
            return ToolRunResponse(
                ok=False,
                tool=name,
                evidence_id=rec.id,
                stdout_ref=stdout_meta.ref,
                stderr_ref=stderr_meta.ref if stderr_meta else None,
                truncated=truncated,
                limitations=timeout_limitations,
                error=ToolError(
                    code=ErrorCode.EXECUTION_TIMEOUT,
                    message=f"Tool '{name}' timed out after {timeout} seconds.",
                    remediation="Increase timeout_seconds or narrow the target/port range.",
                ),
            )

        parsed = adapter.parse_output(exec_result, params)
        # Preserve raw parsed data for internal workflow chaining without leaking it in responses.
        self._internal.last_raw_data = parsed.data
        resp_summary = parsed.summary
        resp_data = parsed.data
        resp_findings = parsed.findings
        resp_limitations = parsed.limitations
        resp_target = target
        resp_args = params.model_dump(mode="json")
        if self.settings.privacy_mode == "tokenize":
            resp_summary = self.privacy.tokenize_text(resp_summary)
            resp_data = self.privacy.tokenize_value(resp_data)
            resp_findings = [self._tokenize_finding(f) for f in resp_findings]
            resp_limitations = [self.privacy.tokenize_text(x) for x in resp_limitations]
            resp_target = (
                self.privacy.tokenize_text(resp_target) if resp_target is not None else None
            )
            resp_args = self.privacy.tokenize_value(resp_args)
        rec = self.evidence.append(
            EvidenceRecord(
                session_id=self.settings.session_id,
                tool=name,
                tool_version=probe.version or adapter.manifest.version,
                target=resp_target,
                risk_level=adapter.manifest.risk_level,
                provenance=Provenance.OBSERVATION,
                summary=resp_summary,
                arguments=resp_args,
                exit_code=exec_result.exit_code,
                duration_ms=exec_result.duration_ms,
                stdout_ref=stdout_meta.ref,
                stderr_ref=stderr_meta.ref if stderr_meta else None,
                stdout_sha256=stdout_meta.sha256,
                stderr_sha256=stderr_meta.sha256 if stderr_meta else None,
                stdout_bytes=stdout_meta.byte_length,
                stderr_bytes=stderr_meta.byte_length if stderr_meta else 0,
                truncated=truncated,
                data=resp_data,
                findings=resp_findings,
                limitations=resp_limitations,
            )
        )

        err: ToolError | None
        if name == "gitleaks" and parsed.data.get("parse_error"):
            ok = False
            err = ToolError(
                code=ErrorCode.EXECUTION_FAILED,
                message=parsed.summary,
                remediation="Verify gitleaks >= 8.21.3 produced a valid JSON array report.",
            )
        else:
            ok = exec_result.exit_code == 0
            err = (
                None
                if ok
                else ToolError(
                    code=ErrorCode.EXECUTION_FAILED,
                    message=f"Tool '{name}' exited with code {exec_result.exit_code}.",
                    remediation=f"Inspect stderr with read_output(ref='{stderr_meta.ref}')."
                    if stderr_meta
                    else None,
                )
            )
        return ToolRunResponse(
            ok=ok,
            tool=name,
            evidence_id=rec.id,
            summary=resp_summary,
            data=resp_data,
            findings=resp_findings,
            stdout_ref=stdout_meta.ref,
            stderr_ref=stderr_meta.ref if stderr_meta else None,
            truncated=truncated,
            limitations=resp_limitations,
            error=self._tokenize_error(err)
            if err is not None and self.settings.privacy_mode == "tokenize"
            else err,
        )

    def _tokenize_finding(self, finding: Finding) -> Finding:
        return finding.model_copy(
            update={
                "rule_id": self.privacy.tokenize_text(finding.rule_id),
                "title": self.privacy.tokenize_text(finding.title),
                "target": (
                    self.privacy.tokenize_text(finding.target)
                    if finding.target is not None
                    else None
                ),
                "description": self.privacy.tokenize_text(finding.description),
                "evidence": self.privacy.tokenize_value(finding.evidence),
            }
        )

    def _tokenize_error(self, error: ToolError) -> ToolError:
        return error.model_copy(
            update={
                "message": self.privacy.tokenize_text(error.message),
                "remediation": (
                    self.privacy.tokenize_text(error.remediation)
                    if error.remediation is not None
                    else None
                ),
                "details": self.privacy.tokenize_value(error.details),
            }
        )

    def _safe_error_response(
        self,
        *,
        tool: str,
        error: ToolError,
        approval_id: str | None = None,
    ) -> ToolRunResponse:
        final_error = (
            self._tokenize_error(error) if self.settings.privacy_mode == "tokenize" else error
        )
        return ToolRunResponse(ok=False, tool=tool, approval_id=approval_id, error=final_error)

    def _tokenize_record(self, rec: EvidenceRecord) -> EvidenceRecord:
        return rec.model_copy(
            update={
                "target": (
                    self.privacy.tokenize_text(rec.target) if rec.target is not None else None
                ),
                "summary": self.privacy.tokenize_text(rec.summary),
                "arguments": self.privacy.tokenize_value(rec.arguments),
                "data": self.privacy.tokenize_value(rec.data),
                "findings": [self._tokenize_finding(f) for f in rec.findings],
                "limitations": [self.privacy.tokenize_text(x) for x in rec.limitations],
            }
        )

    def list_evidence(self, *, limit: int = 50, tool: str | None = None) -> list[EvidenceRecord]:
        records = self.evidence.list_records(limit=limit, tool=tool)
        if self.settings.privacy_mode == "tokenize":
            return [self._tokenize_record(r) for r in records]
        return records

    def get_evidence(self, evidence_id: str) -> EvidenceRecord | None:
        rec = self.evidence.get(evidence_id)
        if rec is None:
            return None
        return self._tokenize_record(rec) if self.settings.privacy_mode == "tokenize" else rec

    def read_output(self, ref: str, *, offset: int = 0, limit: int = 4000) -> dict[str, Any]:
        transform = self.privacy.tokenize_text if self.settings.privacy_mode == "tokenize" else None
        return self.outputs.read_page(ref, offset=offset, limit=limit, transform=transform)

    def export_sarif(self, *, tool: str | None = None) -> dict[str, Any]:
        records = self.list_evidence(limit=10000, tool=tool)
        return export_sarif(records, tool_version=__version__)

    def list_approvals(self, status: ApprovalStatus | None = None) -> list[ApprovalRequest]:
        return self.approvals.list_all(status=status)

    def decide_approval(self, approval_id: str, *, approve: bool) -> ApprovalRequest | None:
        return self.approvals.decide(approval_id, approve=approve)

    def list_workflows(self) -> list[dict[str, Any]]:
        return self.workflows.list_workflows()

    def get_workflow(self, name: str) -> WorkflowDefinition | None:
        return self.workflows.get(name)

    def run_workflow(
        self,
        name: str,
        *,
        inputs: dict[str, Any] | None = None,
        allow_scope: bool = False,
    ) -> WorkflowRunResult | None:
        wf = self.workflows.get(name)
        if wf is None:
            return None
        return WorkflowRunner(self).run(wf, inputs=inputs, allow_scope=allow_scope)
