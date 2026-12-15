# mcp-preflight

[![CI](https://github.com/adit-excelsior/mcp-preflight/actions/workflows/ci.yml/badge.svg)](https://github.com/adit-excelsior/mcp-preflight/actions/workflows/ci.yml)

A fast, **zero-dependency Python CLI** that audits **Model Context Protocol (MCP)** configuration files (`mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`) for plaintext secrets, unpinned packages, overly broad filesystem access, and unsafe auto-approvals before they hit Git or production.

Outputs clean terminal reports, JSON, and **SARIF 2.1.0** for native GitHub Code Scanning alerts.

## Why mcp-preflight?

Teams adopting MCP servers across Cursor, VS Code, Claude Desktop, and coding agents routinely commit hardcoded tokens, run unpinned `npx -y` commands (supply-chain risk), or grant filesystem servers access to `/` or `~`. `mcp-preflight` catches those issues in milliseconds in local pre-commit hooks or CI/CD pipelines with zero external dependencies.

## Built-in Rules

| Rule ID | Severity | Description |
| :--- | :--- | :--- |
| `MCP001` | Error | Hardcoded API keys, tokens, or credentials in `env`, `headers`, or `args` |
| `MCP002` | Error | Overly broad filesystem scope (`/`, `~`, `$HOME`, `C:\`) passed in `args` |
| `MCP003` | Error | Unencrypted `http://` remote MCP endpoint (non-localhost) |
| `MCP004` | Error | Wildcard (`*`) or high-risk tool names in `alwaysAllow` / `autoApprove` |
| `MCP005` | Warning | Unpinned `npx` package (missing explicit `@x.y.z` version) |
| `MCP006` | Warning | Unpinned `uvx` package or Docker image (`:latest` or untagged) |
| `MCP007` | Warning | Shell wrapper execution (`bash -c`, `sh -c`, `cmd /c`, `powershell -c`) |
| `MCP008` | Error | Invalid JSON or server entry missing both `command` and `url` |

## Quick Start

```bash
git clone https://github.com/adit-excelsior/mcp-preflight.git
cd mcp-preflight

# Audit the bundled sample config
python mcp_preflight.py examples/mcp.json

# Scan an entire repository for MCP configs and fail CI on errors
python mcp_preflight.py . --fail-on-error

# Export SARIF 2.1.0 for GitHub Code Scanning
python mcp_preflight.py . --format sarif > mcp-results.sarif
```

Or install locally via `pip`:

```bash
pip install .
mcp-preflight examples/mcp.json
```

## Run Tests

```bash
python -m unittest discover -s tests -v
```

## Contributing

New rules, editor config schemas, and edge-case fixes are welcome. Open an issue or pull request to contribute.

## License

MIT
