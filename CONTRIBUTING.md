# Contributing to mcp-preflight

Contributions for new security checks, editor config formats, and edge-case fixes are welcome.

## Running Tests Locally

```bash
python -m unittest discover -s tests -v
```

## Adding a Rule

1. Open an issue explaining the security risk and an example vulnerable MCP JSON snippet (use synthetic non-secret placeholders).
2. Implement the check in `mcp_preflight.py` and register it in `RULE_METADATA`.
3. Add unit tests in `tests/test_mcp_preflight.py` and submit a pull request.
