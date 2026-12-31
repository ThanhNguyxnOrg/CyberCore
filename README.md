<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/cybercore-logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/cybercore-logo-light.png">
    <img alt="CyberCore" src="assets/cybercore-logo-light.png" width="140">
  </picture>
</p>

<h1 align="center">CyberCore</h1>

Open-source, self-hosted, model-agnostic cybersecurity execution and governance core for CLI and MCP agents.

CyberCore separates **reasoning** (Claude, Codex, OpenCode, or any MCP client) from **execution** (local process or opt-in hardened Docker sandbox) behind a small, auditable core:

- **Shared Core Service:** Both the `cybercore` CLI (Typer) and the FastMCP server call the same `CyberCoreService`.
- **Focused MCP Surface (12 tools):** Avoids dumping 100+ raw tool schemas into LLM context windows and keeps approval decisions CLI-only so agents cannot self-approve risky actions.
- **Runtime Policy & Scope Engine:** Enforces host/wildcard/CIDR allowlists, deny rules, risk tiers, shell-metacharacter rejection, and persisted approval tickets.
- **Evidence Provenance & Output Paging:** Stores raw stdout/stderr with SHA-256 digests on disk, returns bounded summaries, supports paged reads, and exports SARIF 2.1.0.
- **Cross-Platform First:** Built and tested on Windows and Linux/Kali (`shell=False`, UTF-8 decoding, process-tree timeout cleanup).

## Quickstart

Requires Python `>=3.12` and [`uv`](https://docs.astral.sh/uv/).

Install from source:

```bash
uv sync --dev
uv run cybercore doctor
uv run cybercore tools
```

Or install the packaged wheel from [GitHub Releases](https://github.com/ThanhNguyxnOrg/CyberCore/releases/latest):

```bash
uv tool install ./cybercore-0.1.0-py3-none-any.whl
cybercore doctor
```

Run the built-in read-only HTTP probe (no external binaries required):

```bash
uv run cybercore run http_probe --target https://example.com --allow-scope
uv run cybercore evidence list
uv run cybercore evidence sarif -o findings.sarif
```

## Approvals & Configuration

High-risk tools (such as `nuclei`) require a single-use, expiring approval ticket bound to the exact tool, target, canonical arguments, and template digests. Approvals are **CLI-only** so MCP agents cannot self-approve:

```bash
uv run cybercore approvals list
uv run cybercore approvals decide <approval-id> --approve   # or --deny
```

Key environment variables (`CYBERCORE_` prefix):

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `CYBERCORE_PRIVACY_MODE` | `off` | Set to `tokenize` to replace IPs, emails, and credentials with stable session tokens across outputs, evidence, and errors |
| `CYBERCORE_ALLOWED_PATHS` | `[]` | JSON list of authorized filesystem roots for `trivy` (`fs`) and `gitleaks` (defaults to current working directory) |
| `CYBERCORE_ALLOW_PRIVATE_IPS` | `false` | Allow RFC1918/loopback/private CIDR targets when explicitly authorized |
| `CYBERCORE_ALLOW_ALL_TARGETS` | `false` | Disable target scope allowlist checks (use only in controlled test environments) |
| `CYBERCORE_BACKEND` | `local` | Execution backend: `local` or opt-in `docker` |
| `CYBERCORE_DOCKER_IMAGE` | `ghcr.io/thanhnguyxnorg/cybercore-worker:0.1.0` | Worker image used when `CYBERCORE_BACKEND=docker` |
| `CYBERCORE_DOCKER_NETWORK_MODE` | `none` | Docker network mode: `none` or `internal_proxy` |

## MCP Server

Start the stdio MCP server:

```bash
uv run cybercore mcp serve
```

Generate client configuration for Claude, Codex, or OpenCode:

```bash
uv run cybercore mcp setup claude
uv run cybercore mcp setup codex
uv run cybercore mcp setup opencode
```

Add `--output <path>` to safely merge into an existing JSON config file (creates a `.bak` backup first).

HTTP/SSE transport refuses non-loopback binds (`0.0.0.0`) by default and runs on `127.0.0.1` only.

## Included Adapters

| Tool | Risk Tier | Binary | Notes |
| :--- | :--- | :--- | :--- |
| `http_probe` | `read_only` | built-in | Pure-Python HTTP/HTTPS header & security-header probe |
| `nmap` | `active_recon` | `nmap` | Safe argv (`-oX -`), XML parsing into structured port findings |
| `pd_httpx` | `active_recon` | `httpx` | Verifies ProjectDiscovery binary identity (rejects Python's `httpx` CLI) |
| `subfinder` | `read_only` | `subfinder` | Passive subdomain discovery (JSONL, explicit source controls) |
| `nuclei` | `intrusive` | `nuclei` | Single-use approval bound to target/templates/config; JSONL + SARIF |
| `trivy` | `read_only` | `trivy` | Filesystem/image scan (JSON); `fs` scans restricted to `allowed_paths` |
| `gitleaks` | `read_only` | `gitleaks` | Secret detection (JSON); restricted to `allowed_paths` with redaction |

## Workflows

Declarative YAML workflows run every step through `CyberCoreService.run_tool()` with full scope, risk, approval, sandbox, and evidence enforcement:

```bash
uv run cybercore workflows list
uv run cybercore workflows show web_quick_check
uv run cybercore workflows run web_quick_check --inputs '{"target":"https://example.com"}' --allow-scope
```

Workflow schemas are strict (`extra="forbid"`), use `yaml.safe_load()` only, and substitute `{{ dotted.path }}` templates without `eval` or Jinja2.

Built-in workflows: `web_quick_check`, `recon_basic`, `subdomain_enum`, `local_code_audit`, `secret_audit`.

## Docker Sandbox (Opt-in)

`LocalProcessBackend` remains the default backend. Pull the published GHCR image (or build locally from `Dockerfile.worker`) and opt in:

```bash
docker pull ghcr.io/thanhnguyxnorg/cybercore-worker:0.1.0
# Or build locally:
# docker build -f Dockerfile.worker -t cybercore-worker:local .
export CYBERCORE_BACKEND=docker
export CYBERCORE_DOCKER_IMAGE=ghcr.io/thanhnguyxnorg/cybercore-worker:0.1.0
```

Hardened defaults enforced by `SandboxConfig`:
- Non-root user (`65532:65532` — `root` / `0` rejected)
- Read-only root filesystem (`--read-only`) + `tmpfs /tmp` (`noexec,nosuid,nodev`)
- `--cap-drop ALL` and `--security-opt no-new-privileges:true`
- CPU, memory, and PID limits (`--cpus`, `--memory`, `--pids-limit`)
- Refuses any mount referencing `docker.sock`, `docker.pipe`, `docker_engine`, or `/var/run/docker`
- Defaults to `--network none` (no network access inside the worker)
- Optional `internal_proxy` mode verifies `Internal=true` at runtime before launching `docker run` (failing closed if the network is missing or unrestricted) and forwards `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` to an operator-managed or `EgressProxyServer` pinned-IP proxy (automatic sidecar lifecycle spawning is deferred to a follow-up slice)
- Host in-process adapters (like `http_probe`) are **refused** under `CYBERCORE_BACKEND=docker` rather than silently executing on the host
- External adapters use container-side binary names (never host paths) when running in Docker; `Dockerfile.worker` ships `nmap`, ProjectDiscovery `httpx`, `subfinder`, `nuclei`, `trivy`, and `ca-certificates` as non-root `65532:65532` (published to GHCR by `.github/workflows/docker-worker.yml`)

## Development

```bash
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy src/cybercore
uv run bandit -r src/cybercore -ll
uv run pytest
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
