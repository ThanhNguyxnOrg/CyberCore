"""Opt-in Privacy Gateway tokenizing sensitive values before returning data to LLMs."""

from __future__ import annotations

import re
import threading
from typing import Any

# Patterns ordered from highest specificity (secrets/tokens) to broader identifiers.
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("CRED", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("CRED", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("CRED", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("TOKEN", re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-]{16,}")),
    ("EMAIL", re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")),
    (
        "IP_PRIV",
        re.compile(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
            r"192\.168\.\d{1,3}\.\d{1,3}|"
            r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
            r"127\.\d{1,3}\.\d{1,3}\.\d{1,3})\b"
        ),
    ),
)


class PrivacyVault:
    """Thread-safe session-scoped tokenizer replacing sensitive values with placeholders."""

    def __init__(self, *, session_prefix: str | None = None) -> None:
        self._lock = threading.Lock()
        self._forward: dict[tuple[str, str], str] = {}
        self._counters: dict[str, int] = {}
        cleaned = re.sub(r"[^A-Za-z0-9]", "", session_prefix or "")[:8].upper()
        self._prefix = f"{cleaned}_" if cleaned else ""

    def _token_for(self, category: str, raw: str) -> str:
        key = (category, raw)
        with self._lock:
            existing = self._forward.get(key)
            if existing is not None:
                return existing
            idx = self._counters.get(category, 0) + 1
            self._counters[category] = idx
            token = f"{category}_{self._prefix}{idx:03d}"
            self._forward[key] = token
            return token

    def tokenize_text(self, text: str) -> str:
        """Replace matching sensitive values with deterministic session placeholders."""
        out = text
        for category, pattern in _SECRET_PATTERNS:
            if pattern.groups == 1:

                def _replace_group(match: re.Match[str], cat: str = category) -> str:
                    return f"{match.group(1)}{self._token_for(cat, match.group(0))}"

                out = pattern.sub(_replace_group, out)
            else:

                def _replace_full(match: re.Match[str], cat: str = category) -> str:
                    return self._token_for(cat, match.group(0))

                out = pattern.sub(_replace_full, out)
        return out

    def tokenize_value(self, value: Any) -> Any:
        """Recursively tokenize strings inside dicts (keys and values), lists, and tuples."""
        if isinstance(value, str):
            return self.tokenize_text(value)
        if isinstance(value, list):
            return [self.tokenize_value(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self.tokenize_value(item) for item in value)
        if isinstance(value, dict):
            return {
                (self.tokenize_text(k) if isinstance(k, str) else k): self.tokenize_value(v)
                for k, v in value.items()
            }
        return value
