## Summary

<!-- What changed and why? -->

## Verification

- [ ] `uv sync --locked --dev`
- [ ] `uv run ruff check src tests`
- [ ] `uv run ruff format --check src tests`
- [ ] `uv run mypy src/cybercore`
- [ ] `uv run bandit -r src/cybercore -ll`
- [ ] `uv run pytest`

## Security and compatibility

- [ ] Scope, risk, and approval boundaries are unchanged or explicitly tested.
- [ ] Sensitive output is redacted before persistence and in every caller-visible response.
- [ ] Windows and Linux behavior has been considered.
- [ ] Documentation, release notes, and examples are updated where needed.

## Release impact

- [ ] No release impact.
- [ ] Requires a version, migration, or release-note update (explain below).

<!-- Add screenshots, logs, or follow-up notes when useful. -->
