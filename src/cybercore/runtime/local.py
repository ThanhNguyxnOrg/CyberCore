"""Cross-platform local subprocess backend (Windows, Linux, Kali, macOS)."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Protocol

from cybercore.domain.models import ExecutionResult


class ExecutionBackend(Protocol):
    """Protocol implemented by local and future container/sandbox backends."""

    def execute(
        self,
        command: list[str],
        *,
        timeout_seconds: int = 120,
        cwd: Path | None = None,
    ) -> ExecutionResult:
        """Execute an argv list without invoking a shell."""
        ...


def _kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    if sys.platform == "win32":
        # Safe static executable with validated integer PID.
        subprocess.run(  # noqa: S603
            ["taskkill", "/PID", str(proc.pid), "/T", "/F"],  # noqa: S607
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except ProcessLookupError:
            return
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


class LocalProcessBackend:
    """Runs commands directly with shell=False, UTF-8 decoding, and tree timeout cleanup."""

    def execute(
        self,
        command: list[str],
        *,
        timeout_seconds: int = 120,
        cwd: Path | None = None,
    ) -> ExecutionResult:
        if not command:
            raise ValueError("command must be a non-empty list of strings")

        start = time.monotonic()
        popen_kwargs: dict[str, object] = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "stdin": subprocess.DEVNULL,
            "shell": False,
            "cwd": str(cwd) if cwd else None,
        }
        if os.name == "nt":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            popen_kwargs["start_new_session"] = True

        proc = subprocess.Popen(command, **popen_kwargs)  # type: ignore[call-overload]  # noqa: S603
        timed_out = False
        try:
            raw_out, raw_err = proc.communicate(timeout=timeout_seconds)
            exit_code = int(proc.returncode or 0)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_tree(proc)
            raw_out, raw_err = proc.communicate()
            exit_code = -1

        duration_ms = int((time.monotonic() - start) * 1000)
        return ExecutionResult(
            exit_code=exit_code,
            stdout=raw_out.decode("utf-8", errors="replace"),
            stderr=raw_err.decode("utf-8", errors="replace"),
            duration_ms=duration_ms,
            timed_out=timed_out,
            command=list(command),
        )
