# Security Policy & Threat Model

RetroTAS is a local research and TAS engineering toolkit that executes untrusted game ROM bytecode inside an emulator and evaluates agent-written controller scripts over stdio MCP or CLI.

## 1. Execution & Trust Boundaries

| Boundary | Enforcement Mechanism | Source |
|---|---|---|
| **Agent Controller Scripts (`AutoPILOT`)** | Strict Python AST allowlist (`_ControllerAstValidator`) + restricted `_SAFE_BUILTINS` dictionary: blocks `import` / `import from`, `try`/`with`/async constructs, dunder attribute access, `open()`, `eval()`, `exec()`, `__import__()`, `globals()`, `locals()`, `getattr()`, and `setattr()`. | [`retrotas/fuzz/autopilot.py`](retrotas/fuzz/autopilot.py) |
| **MCP File System Access** | `_resolve_workspace_or_allowed()` constrains ROM and movie file arguments exposed via `retrotas-mcp` to the workspace root and `~/Downloads`, rejecting traversal (e.g., `/etc/passwd`) with an error. | [`retrotas/mcp_server.py`](retrotas/mcp_server.py) |
| **Emulator Isolation (`Chimera`)** | Headless `chimera-run` runs locally via named FIFOs under `$XDG_RUNTIME_DIR` / `/tmp/chimera-mcp-<uid>` with no inbound network listener. ROM memory corruption primitives (NES RAM/WRAM/OAM/PRG) stay inside the emulated 6502 / `quickerNES` core. | [`retrotas/adapters/chimera_client.py`](retrotas/adapters/chimera_client.py) |
| **Zero Network / Zero Paid APIs** | RetroTAS runs 100% locally offline during analysis, fuzzing, MCP serving, and cold replay verification. No telemetry, remote code fetch, or third-party LLM API keys are used. | — |

## 2. Hardening Notes for MCP Deployments

- Treat untrusted ROM files carefully: always run headless emulator workers as unprivileged local processes inside bounded workspaces, especially if evaluating third-party community builds of emulator cores.
- `run_nes_controller` enforces a hard step ceiling (`max_frames`) and AST validation before compilation; it is designed for local single-user coding agents and should **not** be exposed raw on a multi-tenant public network endpoint without OS container isolation.

## 3. Reporting a Vulnerability

If you discover a sandbox escape in `_ControllerAstValidator`, path-traversal bypass in `retrotas-mcp`, or native runner safety issue:

1. **Do not** open a public issue with a working exploit against host paths or CI runners.
2. Contact the maintainer privately via GitHub Security Advisories (once published) or directly via [@vostr_dev](https://t.me/vostr_dev).
3. Include minimal reproduction code and affected RetroTAS version (`pyproject.toml`).
