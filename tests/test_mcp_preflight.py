import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import mcp_preflight


class TestMcpPreflight(unittest.TestCase):
    def _audit_dict(self, payload: dict) -> list:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "mcp.json"
            p.write_text(json.dumps(payload), encoding="utf-8")
            return mcp_preflight.audit_file(p, Path(tmp))

    def test_clean_config_passes(self):
        cfg = {
            "mcpServers": {
                "filesystem": {
                    "command": "npx",
                    "args": [
                        "-y",
                        "@modelcontextprotocol/server-filesystem@0.6.2",
                        "/workspace/my-project",
                    ],
                },
                "github": {
                    "command": "docker",
                    "args": ["run", "-i", "--rm", "ghcr.io/github/github-mcp-server:v0.4.0"],
                    "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}"},
                },
                "local-api": {"url": "http://localhost:8080/mcp"},
                "remote-api": {
                    "url": "https://mcp.example.com/sse",
                    "headers": {"Authorization": "Bearer ${API_TOKEN}"},
                },
            }
        }
        self.assertEqual(self._audit_dict(cfg), [])

    def test_detects_all_ten_rules(self):
        synthetic_pat = "".join(["gh", "p_", "TestPatternOnly1234567890"])
        cfg = {
            "mcpServers": {
                "fs": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
                    "alwaysAllow": ["*"],
                },
                "gh": {
                    "command": "docker",
                    "args": ["run", "--privileged", "ghcr.io/github/github-mcp-server:latest"],
                    "env": {"GITHUB_TOKEN": synthetic_pat},
                },
                "remote": {"url": "http://api.example.com/mcp"},
                "lan": {
                    "command": "python3",
                    "args": ["server.py", "--host", "0.0.0.0"],
                },
                "sh": {"command": "bash", "args": ["-c", "echo hi"]},
                "broken": {},
            }
        }
        findings = self._audit_dict(cfg)
        rule_ids = {f.rule_id for f in findings}
        for code in (
            "MCP001", "MCP002", "MCP003", "MCP004", "MCP005",
            "MCP006", "MCP007", "MCP008", "MCP009", "MCP010",
        ):
            self.assertIn(code, rule_ids)

    def test_sudo_and_docker_socket_flagged_mcp009(self):
        cfg = {
            "mcpServers": {
                "priv1": {"command": "sudo", "args": ["node", "server.js"]},
                "priv2": {
                    "command": "docker",
                    "args": ["run", "-v", "/var/run/docker.sock:/var/run/docker.sock", "myimg:1.0"],
                },
            }
        }
        findings = self._audit_dict(cfg)
        self.assertEqual([f.rule_id for f in findings], ["MCP009", "MCP009"])

    def test_cli_ignore_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "mcp.json"
            p.write_text(
                json.dumps({"mcpServers": {"lan": {"command": "python3", "args": ["--host", "0.0.0.0"]}}}),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = mcp_preflight.main([str(p), "--ignore", "MCP010", "--fail-on-warning"])
            self.assertEqual(rc, 0)
            self.assertIn("PASS:", buf.getvalue())

    def test_vscode_servers_schema_and_uvx(self):
        cfg = {
            "servers": {
                "sqlite": {
                    "command": "uvx",
                    "args": ["mcp-server-sqlite", "--db-path", "test.db"],
                }
            }
        }
        findings = self._audit_dict(cfg)
        self.assertEqual([f.rule_id for f in findings], ["MCP006"])

    def test_sarif_output_structure(self):
        cfg = {"mcpServers": {"remote": {"url": "http://example.com/mcp"}}}
        findings = self._audit_dict(cfg)
        sarif = mcp_preflight.to_sarif(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "MCP003")


if __name__ == "__main__":
    unittest.main()
