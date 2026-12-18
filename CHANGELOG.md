# Changelog

All notable changes to `mcp-preflight` will be documented in this file.

## [0.2.0] - 2026-12-16
### Added
- `MCP009`: Flags elevated privileges (`sudo`, `doas`, `runas`, Docker `--privileged`, `--network host`, and Docker socket/root mounts).
- `MCP010`: Flags wildcard network bindings (`0.0.0.0`) exposing local MCP servers over the LAN.
- `--ignore` CLI flag for suppressing specific rule IDs (e.g., `--ignore MCP005,MCP006`).
- Reusable GitHub Action (`action.yml`) and `pre-commit` hook definition (`.pre-commit-hooks.yaml`).
- Expanded unit test coverage and `CONTRIBUTING.md`.

## [0.1.0] - 2026-12-15
### Added
- Initial release with rules `MCP001`–`MCP008`, Text/JSON/SARIF 2.1.0 output, unit tests, and CI workflow.
