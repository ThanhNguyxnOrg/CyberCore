# CyberCore Release Process

This repository publishes GitHub Release assets and the Docker worker image to GHCR. The workflow does not publish to PyPI; configure PyPI Trusted Publishing separately before adding a PyPI publish job.

## One-time repository setup

Before treating CI as merge protection, create a ruleset for the `main` branch in **Settings → Rules → Rulesets**:

- Require a pull request before merging and at least one approval.
- Require all eight `CI / verify (...)` matrix checks (Ubuntu/Windows × Python 3.12/3.13/3.14/3.15).
- Require `CI / Build and smoke-test Python distributions`.
- Require `Dependency Review / Review dependency changes`.
- Require conversation resolution and block force pushes/deletion.
- Keep `Worker Image` as a path-specific check; it intentionally does not run for unrelated changes.
- Add the repository's existing CodeQL default-setup check as a required check when GitHub exposes it in the ruleset picker.

The repository already has GitHub CodeQL default setup enabled. Do not add an advanced CodeQL workflow unless default setup is first disabled in repository security settings.

## Prepare a release

1. Update the version consistently in:
   - `[project].version` in `pyproject.toml`;
   - `__version__` in `src/cybercore/__init__.py`;
   - the default worker image tag in `src/cybercore/core/config.py`.
2. Update release-facing documentation and open a PR to `main`.
3. Merge only after the required CI, package, dependency, and applicable worker-image checks are green.
4. Pull the updated `main` and create an annotated version tag on that merged commit.

For the first release:

```bash
git switch main
git pull --ff-only origin main
git tag -a v0.1.0 -m "CyberCore v0.1.0"
git push origin v0.1.0
```

Use the exact version in `pyproject.toml`; the workflow rejects tags that do not match it or that point to commits not reachable from `main`.

## What the tag workflow does

The `Release` workflow runs on `v*` tags. It:

- repeats ruff, format, mypy, Bandit, and pytest on Ubuntu + Windows and Python 3.12, 3.13, 3.14, and 3.15;
- checks that the tag, package version, runtime `__version__`, and default GHCR worker image tag agree;
- builds a wheel and source distribution and verifies that built-in YAML workflows are packaged;
- installs the wheel and checks that the installed package can discover its built-in workflows;
- publishes SHA-256 checksums and GitHub artifact provenance attestations;
- builds and pushes the worker image for `linux/amd64` and `linux/arm64`, tagged with the release version and commit SHA;
- moves the Docker `latest` tag only for stable (non-prerelease) versions;
- creates a GitHub Release with generated notes, wheel, source distribution, and checksums.

A tag workflow failure is not a completed release. Fix the cause and publish a new, correctly versioned tag rather than moving an existing release tag.

## Main-branch worker image updates

Changes to `Dockerfile.worker` or `.github/workflows/docker-worker.yml` trigger a build and multi-platform push from `main`. These images receive `main` and immutable short-SHA tags. Versioned tags and stable `latest` are reserved for the release workflow.

## Publishing to PyPI

PyPI publishing is intentionally not enabled here. Before adding it, create/configure the `cybercore` project on PyPI and set up a Trusted Publisher for this repository and the release workflow. Do not introduce a long-lived PyPI API token when Trusted Publishing is available.
