# Security Policy

## Reporting a Vulnerability

Please do **not** open a public issue for security vulnerabilities in CyberCore.
Instead, report vulnerabilities privately through GitHub Security Advisories on `ThanhNguyxnOrg/CyberCore`.

## Security Boundaries & Design

- **No LLM self-approval:** `approve_action` is intentionally excluded from the MCP server. High-risk actions (`RiskLevel.INTRUSIVE`+) require a human CLI decision (`cybercore approvals decide <id> --approve|--deny`).
- **Single-use, expiring approvals:** Tickets are stored in SQLite (`BEGIN IMMEDIATE` CAS) with a 15-minute TTL and bound to exact canonical tool, target, arguments, effective timeout, and (for Nuclei) SHA-256 digests of an immutable template snapshot.
- **No shell invocation:** Process execution uses `shell=False` with argv lists and process-tree timeout cleanup.
- **Loopback-only HTTP MCP:** HTTP/SSE transport refuses non-loopback binds (`0.0.0.0`) by default.
- **Fail-closed defaults:** `CYBERCORE_ALLOW_PRIVATE_IPS=false`, `pd_httpx` redirects disabled, Nuclei `-disable-redirects` unconditional, Trivy ambient config/ignore/secret files disabled, secret/source redaction before `OutputStore`.
- **Docker sandbox hardening:** Non-root (`65532:65532`), `--read-only`, `--cap-drop ALL`, `no-new-privileges:true`, CPU/RAM/PID limits, zero `docker.sock`/`docker_engine` mounts, and runtime `Internal=true` verification for `internal_proxy`.

## Known Limitations (v0.1)

- External subprocesses running on `LocalProcessBackend` perform their own DNS resolution after preflight validation; full OS-level DNS pinning requires network-isolated execution.
- Automatic sidecar spawning for `EgressProxyServer` inside `internal_proxy` mode is not yet automated.
- `trivy fs`, `trivy image` (when `docker_network_mode='none'`), `nuclei`, and `gitleaks` fail closed under `CYBERCORE_BACKEND=docker` until controlled read-only bind-mounts are added.
- CyberCore is intended **strictly for authorized security testing**.
