#!/usr/bin/env python3
"""
mcp-preflight: Zero-dependency security and hygiene linter for
Model Context Protocol (MCP) configuration files.

Supports Claude Desktop, Cursor, VS Code, Windsurf, Cline, and standard
mcp.json / servers schemas with Text, JSON, and SARIF 2.1.0 outputs.
"""

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

__version__ = "0.2.0"

DEFAULT_FILENAMES = {
    "mcp.json",
    ".mcp.json",
    "claude_desktop_config.json",
    "cline_mcp_settings.json",
    "mcp_config.json",
}

SECRET_PATTERNS = [
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "OpenAI-style API key"),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"), "Anthropic API key"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "GitHub classic PAT"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "GitHub fine-grained PAT"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS Access Key ID"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "Google API key"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "Slack token"),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"), "GitLab PAT"),
    (re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"), "Hugging Face token"),
]

SENSITIVE_KEY_RE = re.compile(
    r"(API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|AUTH|PRIVATE[_-]?KEY)",
    re.IGNORECASE,
)

PLACEHOLDER_RE = re.compile(
    r"^(\s*|\$\{[^}]+\}|\$[A-Z0-9_]+|%[A-Z0-9_]+%|<[^>]+>|YOUR[_-].*|REPLACE[_-].*|CHANGEME|PLACEHOLDER|EXAMPLE|DUMMY|TEST|NONE|NULL|TODO|\*{3,}|x{4,})$",
    re.IGNORECASE,
)

BROAD_PATHS = {
    "/",
    "/*",
    "~",
    "~/",
    "$HOME",
    "${HOME}",
    "%USERPROFILE%",
    "C:\\",
    "C:/",
    "/Users",
    "/home",
    "/etc",
    "/var",
}

SHELL_COMMANDS = {"sh", "bash", "zsh", "fish", "cmd", "cmd.exe", "powershell", "pwsh"}
PRIVILEGE_COMMANDS = {"sudo", "doas", "runas"}
DANGEROUS_AUTO_ALLOW_RE = re.compile(
    r"(^\*$|shell|exec|command|bash|delete|remove|rm_|write_file|eval)",
    re.IGNORECASE,
)

RULE_METADATA = {
    "MCP001": {
        "name": "PlaintextSecretInConfig",
        "short": "Plaintext secret or credential detected in MCP config",
        "severity": "error",
    },
    "MCP002": {
        "name": "BroadFilesystemScope",
        "short": "MCP server granted overly broad filesystem access",
        "severity": "error",
    },
    "MCP003": {
        "name": "InsecureRemoteTransport",
        "short": "Remote MCP server uses unencrypted HTTP",
        "severity": "error",
    },
    "MCP004": {
        "name": "DangerousAutoApprove",
        "short": "Wildcard or high-risk tool auto-approval enabled",
        "severity": "error",
    },
    "MCP005": {
        "name": "UnpinnedNpxPackage",
        "short": "npx MCP package is not pinned to an explicit version",
        "severity": "warning",
    },
    "MCP006": {
        "name": "UnpinnedUvxOrDocker",
        "short": "uvx package or Docker image lacks an explicit version pin",
        "severity": "warning",
    },
    "MCP007": {
        "name": "ShellWrapperCommand",
        "short": "MCP server invokes an interactive or inline shell wrapper",
        "severity": "warning",
    },
    "MCP008": {
        "name": "InvalidServerDefinition",
        "short": "MCP server entry is missing required command or URL",
        "severity": "error",
    },
    "MCP009": {
        "name": "ElevatedPrivileges",
        "short": "MCP server runs with sudo or privileged Docker flags",
        "severity": "error",
    },
    "MCP010": {
        "name": "WildcardNetworkBind",
        "short": "MCP server binds to 0.0.0.0 exposing it beyond localhost",
        "severity": "warning",
    },
}


@dataclass
class Finding:
    rule_id: str
    severity: str  # "error" | "warning" | "info"
    file: str
    server: str
    message: str


def strip_jsonc(raw: str) -> str:
    """Strip // line comments, /* block comments */, and trailing commas safely."""
    out: List[str] = []
    i = 0
    n = len(raw)
    in_str = False
    escape = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "/":
            i += 2
            while i < n and raw[i] not in "\r\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    cleaned = "".join(out)
    cleaned = re.sub(r",\s*([}\]])", r"\1", cleaned)
    return cleaned


def is_placeholder(val: str) -> bool:
    v = val.strip()
    if PLACEHOLDER_RE.match(v):
        return True
    if "${env:" in v or "${input:" in v:
        return True
    return False


def check_secret_value(key: str, value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    val = value.strip()
    if not val or is_placeholder(val):
        return None
    token_part = val
    if val.lower().startswith("bearer "):
        token_part = val[7:].strip()
        if is_placeholder(token_part):
            return None
    for pattern, label in SECRET_PATTERNS:
        if pattern.search(token_part):
            return f"Detected {label} in '{key}'. Move secret to an environment variable reference."
    if SENSITIVE_KEY_RE.search(key) and len(token_part) >= 8:
        return (
            f"Hardcoded literal value for sensitive field '{key}'. "
            "Use an environment variable reference (e.g., ${ENV_VAR}) instead."
        )
    return None


def has_npm_version_pin(pkg: str) -> bool:
    if pkg.startswith("@"):
        parts = pkg.split("@")
        if len(parts) < 3:
            return False
        ver = parts[-1].strip().lower()
        return bool(ver) and ver not in {"latest", "next", "canary"}
    if "@" not in pkg:
        return False
    ver = pkg.rsplit("@", 1)[-1].strip().lower()
    return bool(ver) and ver not in {"latest", "next", "canary"}


def extract_servers(data: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(data, dict):
        return None
    for key in ("mcpServers", "servers"):
        if isinstance(data.get(key), dict):
            return data[key]
    if isinstance(data.get("mcp"), dict) and isinstance(data["mcp"].get("servers"), dict):
        return data["mcp"]["servers"]
    return None


def audit_server(rel_path: str, server_name: str, cfg: Any) -> List[Finding]:
    findings: List[Finding] = []
    if not isinstance(cfg, dict):
        findings.append(
            Finding(
                rule_id="MCP008",
                severity="error",
                file=rel_path,
                server=server_name,
                message="Server configuration must be a JSON object.",
            )
        )
        return findings

    command = cfg.get("command")
    args = cfg.get("args", [])
    url = cfg.get("url") or cfg.get("serverUrl")
    env = cfg.get("env", {})
    headers = cfg.get("headers", {})

    if not command and not url:
        findings.append(
            Finding(
                rule_id="MCP008",
                severity="error",
                file=rel_path,
                server=server_name,
                message="Server entry defines neither 'command' (stdio) nor 'url'/'serverUrl' (remote).",
            )
        )

    # MCP001: Secrets in env, headers, and args
    if isinstance(env, dict):
        for k, v in env.items():
            msg = check_secret_value(str(k), v)
            if msg:
                findings.append(
                    Finding(
                        rule_id="MCP001",
                        severity="error",
                        file=rel_path,
                        server=server_name,
                        message=msg,
                    )
                )

    if isinstance(headers, dict):
        for k, v in headers.items():
            msg = check_secret_value(str(k), v)
            if msg:
                findings.append(
                    Finding(
                        rule_id="MCP001",
                        severity="error",
                        file=rel_path,
                        server=server_name,
                        message=msg,
                    )
                )

    str_args = [a for a in args if isinstance(a, str)] if isinstance(args, list) else []

    for arg in str_args:
        for pattern, label in SECRET_PATTERNS:
            if pattern.search(arg):
                findings.append(
                    Finding(
                        rule_id="MCP001",
                        severity="error",
                        file=rel_path,
                        server=server_name,
                        message=f"Detected {label} in server arguments. Pass secrets via environment variables instead.",
                    )
                )
                break

    # MCP002: Broad filesystem paths in args
    for arg in str_args:
        norm = arg.strip()
        if norm in BROAD_PATHS or re.match(r"^[A-Za-z]:[\\/]$", norm):
            findings.append(
                Finding(
                    rule_id="MCP002",
                    severity="error",
                    file=rel_path,
                    server=server_name,
                    message=f"Overly broad filesystem path '{norm}' passed in args. Restrict to a dedicated project directory.",
                )
            )

    # MCP003: Insecure remote HTTP URL & MCP010: 0.0.0.0 bind
    if isinstance(url, str) and url.strip():
        parsed = urlparse(url.strip())
        host = (parsed.hostname or "").lower()
        if host == "0.0.0.0":
            findings.append(
                Finding(
                    rule_id="MCP010",
                    severity="warning",
                    file=rel_path,
                    server=server_name,
                    message=f"Endpoint '{url}' targets 0.0.0.0. Bind to 127.0.0.1/localhost unless network exposure is intended.",
                )
            )
        if parsed.scheme.lower() == "http" and host not in {"localhost", "127.0.0.1", "::1"}:
            findings.append(
                Finding(
                    rule_id="MCP003",
                    severity="error",
                    file=rel_path,
                    server=server_name,
                    message=f"Remote MCP endpoint '{url}' uses unencrypted HTTP. Use HTTPS for non-localhost endpoints.",
                )
            )

    # MCP010: 0.0.0.0 bind in args or env
    if any("0.0.0.0" in a for a in str_args):
        findings.append(
            Finding(
                rule_id="MCP010",
                severity="warning",
                file=rel_path,
                server=server_name,
                message="Server arguments bind to 0.0.0.0 (all interfaces). Prefer 127.0.0.1 to avoid exposing local MCP tools over the LAN.",
            )
        )
    elif isinstance(env, dict) and any(isinstance(v, str) and v.strip() == "0.0.0.0" for v in env.values()):
        findings.append(
            Finding(
                rule_id="MCP010",
                severity="warning",
                file=rel_path,
                server=server_name,
                message="Environment variable sets bind address to 0.0.0.0. Prefer 127.0.0.1 unless remote access is required.",
            )
        )

    # MCP004: Dangerous auto-approve / alwaysAllow
    for allow_key in ("alwaysAllow", "autoApprove"):
        allow_list = cfg.get(allow_key)
        if isinstance(allow_list, list):
            for entry in allow_list:
                if isinstance(entry, str) and DANGEROUS_AUTO_ALLOW_RE.search(entry.strip()):
                    findings.append(
                        Finding(
                            rule_id="MCP004",
                            severity="error",
                            file=rel_path,
                            server=server_name,
                            message=f"'{allow_key}' permits high-risk or wildcard tool '{entry}'. Require manual approval.",
                        )
                    )

    # Command-specific checks
    if isinstance(command, str) and command.strip():
        cmd_base = Path(command.strip()).name.lower()

        # MCP009: Elevated privileges (sudo / doas / runas)
        if cmd_base in PRIVILEGE_COMMANDS:
            findings.append(
                Finding(
                    rule_id="MCP009",
                    severity="error",
                    file=rel_path,
                    server=server_name,
                    message=f"Server runs with elevated privilege command '{cmd_base}'. Run MCP servers with least privilege.",
                )
            )

        # MCP005: Unpinned npx package
        if cmd_base in {"npx", "npx.cmd"}:
            pkg_arg = None
            skip_next = False
            for a in str_args:
                if skip_next:
                    skip_next = False
                    continue
                if a in {"-p", "--package"}:
                    skip_next = True
                    continue
                if a.startswith("-"):
                    continue
                pkg_arg = a
                break
            if pkg_arg and not has_npm_version_pin(pkg_arg):
                findings.append(
                    Finding(
                        rule_id="MCP005",
                        severity="warning",
                        file=rel_path,
                        server=server_name,
                        message=f"Unpinned npx package '{pkg_arg}'. Pin an explicit version (e.g., '{pkg_arg}@1.0.0') to mitigate supply-chain drift.",
                    )
                )

        # MCP006: Unpinned uvx package
        if cmd_base in {"uvx", "uvx.exe"}:
            pkg_arg = None
            skip_next = False
            for a in str_args:
                if skip_next:
                    skip_next = False
                    continue
                if a in {"--from", "--with", "--python"}:
                    skip_next = True
                    continue
                if a.startswith("-"):
                    continue
                pkg_arg = a
                break
            if pkg_arg and "==" not in pkg_arg and "@" not in pkg_arg:
                findings.append(
                    Finding(
                        rule_id="MCP006",
                        severity="warning",
                        file=rel_path,
                        server=server_name,
                        message=f"Unpinned uvx package '{pkg_arg}'. Pin with '==' (e.g., '{pkg_arg}==1.0.0').",
                    )
                )

        # Docker checks: MCP006 (unpinned image) & MCP009 (--privileged / --network=host / root mount)
        if cmd_base in {"docker", "docker.exe"} and "run" in str_args:
            run_idx = str_args.index("run")
            after_run = str_args[run_idx + 1 :]
            if "--privileged" in after_run:
                findings.append(
                    Finding(
                        rule_id="MCP009",
                        severity="error",
                        file=rel_path,
                        server=server_name,
                        message="Docker MCP server runs with '--privileged'. Drop privileged mode and grant only minimal capabilities.",
                    )
                )
            for idx_a, tok in enumerate(after_run):
                if tok in {"--network=host", "--net=host"} or (
                    tok in {"--network", "--net"}
                    and idx_a + 1 < len(after_run)
                    and after_run[idx_a + 1] == "host"
                ):
                    findings.append(
                        Finding(
                            rule_id="MCP009",
                            severity="error",
                            file=rel_path,
                            server=server_name,
                            message="Docker MCP server uses host networking ('--network host'). Isolate container networking.",
                        )
                    )
                if tok in {"-v", "--volume"} and idx_a + 1 < len(after_run):
                    vol = after_run[idx_a + 1]
                    if vol.startswith("/:") or vol.startswith("/var/run/docker.sock"):
                        findings.append(
                            Finding(
                                rule_id="MCP009",
                                severity="error",
                                file=rel_path,
                                server=server_name,
                                message=f"Docker volume mount '{vol}' exposes host root or Docker socket.",
                            )
                        )

            image = None
            i = run_idx + 1
            flags_with_value = {
                "-e", "--env", "-v", "--volume", "-p", "--publish",
                "--name", "--network", "--net", "-w", "--workdir", "--env-file", "-u", "--user",
            }
            while i < len(str_args):
                tok = str_args[i]
                if tok in flags_with_value:
                    i += 2
                    continue
                if tok.startswith("-"):
                    i += 1
                    continue
                image = tok
                break
            if image and "@sha256:" not in image:
                if ":" not in image or image.lower().endswith(":latest"):
                    findings.append(
                        Finding(
                            rule_id="MCP006",
                            severity="warning",
                            file=rel_path,
                            server=server_name,
                            message=f"Unpinned Docker image '{image}'. Pin an immutable tag or @sha256 digest instead of ':latest'.",
                        )
                    )

        # MCP007: Shell wrapper execution
        if cmd_base in SHELL_COMMANDS:
            lower_args = {a.lower() for a in str_args}
            if lower_args & {"-c", "/c", "-command", "-encodedcommand"}:
                findings.append(
                    Finding(
                        rule_id="MCP007",
                        severity="warning",
                        file=rel_path,
                        server=server_name,
                        message=f"Server executes via shell wrapper '{cmd_base}'. Invoke the target binary directly to reduce command-injection surface.",
                    )
                )

    return findings


def audit_file(path: Path, root: Path) -> List[Finding]:
    rel_path = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
    raw = path.read_text(encoding="utf-8", errors="replace")
    try:
        data = json.loads(strip_jsonc(raw))
    except json.JSONDecodeError as exc:
        return [
            Finding(
                rule_id="MCP008",
                severity="error",
                file=rel_path,
                server="<file>",
                message=f"Invalid JSON syntax: {exc.msg} (line {exc.lineno}, col {exc.colno}).",
            )
        ]

    servers = extract_servers(data)
    if servers is None:
        return []

    findings: List[Finding] = []
    for name, cfg in servers.items():
        findings.extend(audit_server(rel_path, str(name), cfg))
    return findings


def to_sarif(findings: List[Finding]) -> Dict[str, Any]:
    rules = []
    for rule_id, meta in RULE_METADATA.items():
        rules.append(
            {
                "id": rule_id,
                "name": meta["name"],
                "shortDescription": {"text": meta["short"]},
                "defaultConfiguration": {"level": meta["severity"]},
            }
        )

    results = []
    for f in findings:
        level = "error" if f.severity == "error" else ("warning" if f.severity == "warning" else "note")
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level,
                "message": {"text": f"[{f.server}] {f.message}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file.replace("\\", "/")}
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-preflight",
                        "version": __version__,
                        "informationUri": "https://github.com/adit-excelsior/mcp-preflight",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def discover_files(target: Path) -> List[Path]:
    if target.is_file():
        return [target]
    found: List[Path] = []
    for p in sorted(target.rglob("*.json")):
        if any(part in {"node_modules", ".git", ".venv", "__pycache__"} for part in p.parts):
            continue
        if p.name in DEFAULT_FILENAMES or p.parent.name in {".cursor", ".vscode"}:
            found.append(p)
    return found


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-preflight",
        description="Zero-dependency security & hygiene linter for MCP configuration files.",
    )
    parser.add_argument(
        "path",
        help="Path to an MCP JSON config file or directory to scan",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "--ignore",
        default="",
        help="Comma-separated list of rule IDs to suppress (e.g., MCP005,MCP006)",
    )
    parser.add_argument(
        "--fail-on-error",
        action="store_true",
        help="Exit with code 1 if any 'error' findings exist",
    )
    parser.add_argument(
        "--fail-on-warning",
        action="store_true",
        help="Exit with code 1 if any 'error' or 'warning' findings exist",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    args = parser.parse_args(argv)

    target = Path(args.path).resolve()
    if not target.exists():
        print(f"Error: path not found: {target}", file=sys.stderr)
        return 2

    ignored: Set[str] = {r.strip().upper() for r in args.ignore.split(",") if r.strip()}
    root = target.parent if target.is_file() else target
    files = discover_files(target)
    all_findings: List[Finding] = []
    for f in files:
        all_findings.extend(audit_file(f, root))

    all_findings = [f for f in all_findings if f.rule_id.upper() not in ignored]

    if args.format == "json":
        print(json.dumps([asdict(f) for f in all_findings], indent=2))
    elif args.format == "sarif":
        print(json.dumps(to_sarif(all_findings), indent=2))
    else:
        if not all_findings:
            print(f"PASS: No MCP security issues found across {len(files)} file(s).")
        else:
            for item in all_findings:
                print(
                    f"[{item.severity.upper()}] {item.rule_id} | {item.server} ({item.file})\n"
                    f"  -> {item.message}"
                )
            err_c = sum(1 for x in all_findings if x.severity == "error")
            warn_c = sum(1 for x in all_findings if x.severity == "warning")
            print(f"\nSummary: {err_c} error(s), {warn_c} warning(s) across {len(files)} file(s).")

    if args.fail_on_warning and any(f.severity in {"error", "warning"} for f in all_findings):
        return 1
    if args.fail_on_error and any(f.severity == "error" for f in all_findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
