---
name: cybercore-security-audit
description: Use CyberCore safely via MCP or CLI to discover tools, inspect schemas, run scoped scans or YAML workflows, read paged evidence, and export SARIF 2.1.0.
---

# CyberCore Agent Workflow

Always operate through CyberCore's governance boundary:

1. **Preflight:** Call `health_check` and `doctor` to inspect platform, active backend (`local` or `docker`), and which external binaries are actually verified.
2. **Discover:** Call `list_tools` or `list_workflows`, then `describe_tool(name)` before constructing arguments.
3. **Execute safely:** Call `run_tool` or `run_workflow` only for targets authorized in the operator's `ScopePolicy`.
   - Never attempt to bypass `SCOPE_DENIED`, `RISK_DENIED`, or `APPROVAL_REQUIRED`.
   - When `run_tool` returns `approval_id`, pause and show the operator the ticket ID, target, tool, and arguments. Only a human can approve via CLI:
     ```bash
     cybercore approvals decide <approval_id> --approve
     ```
4. **Inspect evidence efficiently:** Use the returned `summary` and `findings` first. Fetch raw output only in bounded slices via `read_output(ref, offset, limit)`.
5. **Report:** Call `export_sarif` when machine-readable CI/CD findings are needed.
