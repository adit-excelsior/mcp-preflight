# mcp-preflight

[![CI](https://github.com/adit-excelsior/mcp-preflight/actions/workflows/ci.yml/badge.svg)](https://github.com/adit-excelsior/mcp-preflight/actions/workflows/ci.yml)

A fast, **zero-dependency Python CLI** that audits **Model Context Protocol (MCP)** configuration files (`mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`) for plaintext secrets, unpinned packages, privileged flags, overly broad filesystem access, and unsafe auto-approvals before they hit Git or production.

Outputs clean terminal reports, JSON, and **SARIF 2.1.0** for native GitHub Code Scanning alerts.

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
| `MCP009` | Error | Elevated privileges (`sudo`, Docker `--privileged`, `--network host`, or Docker socket mount) |
| `MCP010` | Warning | Wildcard network bind (`0.0.0.0`) exposing local MCP server to the LAN |

## Quick Start

```bash
git clone https://github.com/adit-excelsior/mcp-preflight.git
cd mcp-preflight

# Audit the bundled sample config
python mcp_preflight.py examples/mcp.json

# Scan an entire repo, suppress specific warnings, and fail CI on errors
python mcp_preflight.py . --ignore MCP005 --fail-on-error

# Export SARIF 2.1.0 for GitHub Code Scanning
python mcp_preflight.py . --format sarif > mcp-results.sarif
```

Or install locally via `pip`:

```bash
pip install .
mcp-preflight examples/mcp.json
```

## Use as a GitHub Action

```yaml
- uses: adit-excelsior/mcp-preflight@v0.2.0
  with:
    path: "."
    fail-on-error: "true"
```

## Use with pre-commit

```yaml
repos:
  - repo: https://github.com/adit-excelsior/mcp-preflight
    rev: v0.2.0
    hooks:
      - id: mcp-preflight
```

## Run Tests

```bash
python -m unittest discover -s tests -v
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Issues, new rules, and pull requests are welcome.

## License

MIT
