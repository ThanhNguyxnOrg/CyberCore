"""Built-in pure-Python HTTP/HTTPS probe adapter (zero external binary required)."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from cybercore.domain.models import (
    ExecutionResult,
    Finding,
    RiskLevel,
    Severity,
    ToolManifest,
)
from cybercore.sdk.adapter import ParsedToolOutput, ToolAdapter

_SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
)


class HttpProbeInput(BaseModel):
    """Input schema for the built-in HTTP probe."""

    target: str = Field(description="Target http(s) URL to probe.")
    method: str = Field(default="HEAD", pattern="^(HEAD|GET)$")
    timeout_seconds: int = Field(default=10, ge=1, le=60)
    verify_tls: bool = Field(default=True)
    follow_redirects: bool = Field(default=True)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow only bounded same-host http(s) redirects so ScopePolicy cannot be bypassed."""

    def __init__(self, allowed_host: str, max_redirects: int = 5) -> None:
        super().__init__()
        self._allowed_host = allowed_host.lower().rstrip(".")
        self._max_redirects = max_redirects
        self._count = 0

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        parsed = urlparse(newurl)
        if parsed.scheme not in {"http", "https"}:
            return None
        target_host = (parsed.hostname or "").lower().rstrip(".")
        if target_host != self._allowed_host:
            return None
        self._count += 1
        if self._count > self._max_redirects:
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class HttpProbeAdapter(ToolAdapter):
    """Read-only HTTP/HTTPS probe using Python stdlib so Core works out of the box."""

    manifest = ToolManifest(
        name="http_probe",
        version="0.1.0",
        category="web",
        summary="Built-in HTTP/HTTPS probe inspecting status, headers, and security headers.",
        risk_level=RiskLevel.READ_ONLY,
        binary=None,
        requires_target=True,
        tags=["builtin", "http", "headers", "read-only"],
    )
    input_model = HttpProbeInput

    def build_command(self, params: BaseModel, binary_path: str | None = None) -> list[str]:
        return []

    def execute_in_process(self, params: BaseModel) -> ExecutionResult:
        cfg = HttpProbeInput.model_validate(params)
        parsed = urlparse(cfg.target)
        if parsed.scheme not in {"http", "https"}:
            return ExecutionResult(
                exit_code=1,
                stdout="",
                stderr=f"Unsupported URL scheme '{parsed.scheme}'. Use http:// or https://.",
                duration_ms=0,
                command=["http_probe", cfg.method, cfg.target],
            )

        start = time.monotonic()
        ctx = ssl.create_default_context()
        if not cfg.verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

        handlers: list[Any] = [urllib.request.HTTPSHandler(context=ctx)]
        if cfg.follow_redirects and parsed.hostname:
            handlers.append(_SafeRedirectHandler(parsed.hostname))
        else:
            handlers.append(_NoRedirectHandler())
        opener = urllib.request.build_opener(*handlers)
        req = urllib.request.Request(  # noqa: S310
            cfg.target,
            method=cfg.method,
            headers={"User-Agent": "CyberCore-HttpProbe/0.1"},
        )

        status_code: int | None = None
        final_url = cfg.target
        headers: dict[str, str] = {}
        error_text = ""
        exit_code = 0

        try:
            with opener.open(req, timeout=cfg.timeout_seconds) as resp:  # noqa: S310
                status_code = int(resp.status)
                final_url = str(resp.geturl())
                headers = {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as exc:
            status_code = int(exc.code)
            final_url = str(exc.geturl() or cfg.target)
            headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        except Exception as exc:  # noqa: BLE001
            exit_code = 1
            error_text = str(exc)

        duration_ms = int((time.monotonic() - start) * 1000)
        payload = {
            "url": cfg.target,
            "final_url": final_url,
            "method": cfg.method,
            "status_code": status_code,
            "headers": headers,
        }
        return ExecutionResult(
            exit_code=exit_code,
            stdout=json.dumps(payload, indent=2) if exit_code == 0 else "",
            stderr=error_text,
            duration_ms=duration_ms,
            command=["http_probe", cfg.method, cfg.target],
        )

    def parse_output(self, result: ExecutionResult, params: BaseModel) -> ParsedToolOutput:
        cfg = HttpProbeInput.model_validate(params)
        if result.exit_code != 0 or not result.stdout.strip():
            return ParsedToolOutput(
                summary=f"http_probe failed for {cfg.target}: {result.stderr or 'no output'}",
                data={"url": cfg.target},
                limitations=["Target request did not return an HTTP response."],
            )

        data = json.loads(result.stdout)
        headers: dict[str, str] = data.get("headers", {})
        status = data.get("status_code")
        missing = [h for h in _SECURITY_HEADERS if h not in headers]
        # Only flag HSTS on HTTPS responses to avoid noisy false positives on plain HTTP.
        is_https = str(data.get("final_url", cfg.target)).startswith("https://")
        if not is_https and "strict-transport-security" in missing:
            missing.remove("strict-transport-security")

        findings: list[Finding] = []
        if missing:
            findings.append(
                Finding(
                    rule_id="http.missing_security_headers",
                    title="Missing HTTP security headers",
                    severity=Severity.LOW,
                    target=str(data.get("final_url", cfg.target)),
                    description="Missing recommended headers: " + ", ".join(missing),
                    evidence={"missing_headers": missing, "status_code": status},
                )
            )

        final_target = data.get("final_url", cfg.target)
        summary = f"HTTP {status} from {final_target} ({len(missing)} missing headers)"
        return ParsedToolOutput(
            summary=summary,
            data={
                "url": data.get("url"),
                "final_url": data.get("final_url"),
                "status_code": status,
                "server": headers.get("server"),
                "content_type": headers.get("content-type"),
                "missing_security_headers": missing,
                "headers": headers,
            },
            findings=findings,
            limitations=[] if is_https else ["HSTS check skipped for non-HTTPS URL."],
        )
