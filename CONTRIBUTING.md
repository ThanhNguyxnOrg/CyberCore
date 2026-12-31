# Contributing to CyberCore

CyberCore is built as a small, auditable, model-agnostic core with strict runtime governance.

## Development Setup

Requires Python `>=3.12` and [`uv`](https://docs.astral.sh/uv/):

```bash
uv sync --dev
```

## Quality Gates

Every pull request must pass all five checks on both Ubuntu and Windows:

```bash
uv run ruff format --check src tests
uv run ruff check src tests
uv run mypy src/cybercore
uv run bandit -r src/cybercore -ll
uv run pytest
```

## Adding a Tool Adapter

1. Subclass `ToolAdapter` in `src/cybercore/adapters/<tool>.py`.
2. Define a strict Pydantic `input_model` (`ConfigDict(extra="forbid")` for security-sensitive tools).
3. Declare an accurate `RiskLevel` (`read_only`, `active_recon`, `intrusive`, `exploit`).
4. Implement `probe()` (verify binary identity — do not trust filename alone), `build_command()` (always an argv list, never `shell=True`), and `parse_output()` (normalize findings + redact any secrets).
5. Register the adapter in `src/cybercore/adapters/__init__.py`.
6. Add unit and policy-boundary tests under `tests/`.

## Rules

- Never bypass `CyberCoreService`, `ScopePolicy`, single-use approvals, or `EvidenceStore`.
- Open a branch and PR — do not commit directly to `main`.
- Keep PRs small, focused, and honestly documented.
