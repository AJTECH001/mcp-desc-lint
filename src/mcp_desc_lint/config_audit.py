"""Audit MCP client configs: which servers are installed, and how risky is the setup.

The descriptions are only half the story. The config decides WHICH code runs,
WHICH version, with WHICH secrets. Common problems:

  CFG001  unpinned package (npx/uvx pulls whatever is latest at launch -> rug pull)
  CFG002  secret written in plain text in the config
  CFG003  remote server over plain http
  CFG004  server started from a temp/Downloads folder
  CFG005  docker run with --privileged or the whole disk / home mounted
  CFG006  filesystem server given the root or the whole home folder

Secret values are never returned: they are redacted before anything is reported.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from .rules import Finding

HOME = Path.home()

# Where popular MCP hosts keep their server lists.
CANDIDATES = [
    ("Claude Desktop", HOME / "Library/Application Support/Claude/claude_desktop_config.json"),
    ("Claude Desktop", HOME / "AppData/Roaming/Claude/claude_desktop_config.json"),
    ("Claude Desktop", HOME / ".config/Claude/claude_desktop_config.json"),
    ("Claude Code", HOME / ".claude.json"),
    ("Claude Code (project)", Path.cwd() / ".mcp.json"),
    ("Cursor", HOME / ".cursor/mcp.json"),
    ("Cursor (project)", Path.cwd() / ".cursor/mcp.json"),
    ("VS Code (project)", Path.cwd() / ".vscode/mcp.json"),
    ("Windsurf", HOME / ".codeium/windsurf/mcp_config.json"),
]

SECRET_KEY = re.compile(r"(token|secret|password|passwd|api[_-]?key|private[_-]?key|credential|auth)", re.I)
SECRET_VALUE = re.compile(r"^(sk-|ghp_|gho_|github_pat_|xox[bpa]-|AKIA|AIza|glpat-|eyJ)[\w\-.]{8,}")
RUNNERS = {"npx", "bunx", "pnpx", "uvx", "pipx"}


def _servers_in(data: dict) -> list[tuple[str, dict]]:
    out = []
    for key in ("mcpServers", "servers"):
        if isinstance(data.get(key), dict):
            out += [(n, s) for n, s in data[key].items() if isinstance(s, dict)]
    projects = data.get("projects")  # ~/.claude.json keeps per-project servers
    if isinstance(projects, dict):
        for proj, pdata in projects.items():
            if isinstance(pdata, dict) and isinstance(pdata.get("mcpServers"), dict):
                out += [(f"{n} (project {proj})", s) for n, s in pdata["mcpServers"].items() if isinstance(s, dict)]
    return out


def _redact(v: str) -> str:
    return v[:4] + "…[redacted]" if len(v) > 4 else "[redacted]"


def _npm_pinned(spec: str) -> bool:
    body = spec[1:] if spec.startswith("@") else spec   # @scope/name@1.2.3
    if "@" not in body:
        return False
    ver = body.rsplit("@", 1)[1]
    return bool(ver) and ver not in ("latest", "next", "*")


def _py_pinned(spec: str) -> bool:
    return "==" in spec or ("@" in spec and spec.rsplit("@", 1)[1] not in ("latest", ""))


def _package_arg(args: list[str]) -> str | None:
    for a in args:
        if a.startswith("-"):
            continue
        return a
    return None


def audit_server(name: str, spec: dict) -> tuple[dict, list[Finding]]:
    findings: list[Finding] = []
    cmd = str(spec.get("command") or "")
    args = [str(a) for a in (spec.get("args") or [])]
    url = str(spec.get("url") or spec.get("serverUrl") or "")
    env = spec.get("env") or {}
    exe = os.path.basename(cmd)

    def add(rid, sev, msg, ev=""):
        findings.append(Finding(rid, sev, name, "config", msg, ev))

    # CFG001: unpinned package
    if exe in RUNNERS:
        # uvx --from pkg==1.0 tool   ->  the pinned spec is the value after --from
        pkg = args[args.index("--from") + 1] if "--from" in args and args.index("--from") + 1 < len(args) \
            else _package_arg(args)
        if pkg:
            pinned = _py_pinned(pkg) if exe in ("uvx", "pipx") else _npm_pinned(pkg)
            if not pinned:
                add("CFG001", "warning",
                    f"'{pkg}' is not pinned to a version: every launch can run new code (rug-pull risk). "
                    "Pin it, e.g. name@1.2.3 (npm) or name==1.2.3 (Python).", f"{exe} {' '.join(args)}")

    # CFG002: plaintext secrets
    if isinstance(env, dict):
        for k, v in env.items():
            v = str(v)
            if v.startswith("${") or v.startswith("$") or not v:
                continue  # taken from the environment: fine
            if SECRET_KEY.search(k) or SECRET_VALUE.match(v):
                add("CFG002", "warning",
                    f"Secret '{k}' is written in plain text in the config. Any server or tool that can read this "
                    "file can steal it. Load it from the environment or a secret manager instead.",
                    f"{k}={_redact(v)}")
    for a in args:
        if SECRET_VALUE.match(a):
            add("CFG002", "warning", "A token-like value is passed as a command-line argument.", _redact(a))

    # CFG003: remote over http
    if url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1|\[::1\])(:|/|$)", url):
        add("CFG003", "error", "Remote MCP server over plain http: traffic and tool descriptions can be "
                               "read and changed in transit.", url)

    # CFG004: started from a temp/download folder
    joined = " ".join([cmd] + args)
    if re.search(r"(/tmp/|/private/tmp/|/Downloads/|\\Temp\\|\\Downloads\\)", joined):
        add("CFG004", "warning", "Server is started from a temp or Downloads folder: unreviewed code, "
                                 "easy for something else to replace.", joined[:200])

    # CFG005: dangerous docker flags
    if exe == "docker":
        if "--privileged" in args:
            add("CFG005", "error", "docker --privileged gives the server near-root access to the host.")
        for i, a in enumerate(args):
            if a in ("-v", "--volume", "--mount") and i + 1 < len(args):
                src = args[i + 1].split(":")[0]
                if src in ("/", "~", "$HOME", str(HOME)) or "source=/," in args[i + 1]:
                    add("CFG005", "warning", "Container mounts the whole disk or home folder.", args[i + 1])

    # CFG006: filesystem server with very broad roots
    if any("server-filesystem" in a for a in args):
        for a in args:
            if a in ("/", "~", str(HOME), str(HOME) + "/"):
                add("CFG006", "warning", "Filesystem server can reach the root or entire home folder, "
                                         "including SSH keys and other configs. Give it only project folders.", a)

    summary = {
        "name": name,
        "type": "remote" if url else "stdio",
        "launch": url if url else joined[:200],
        "env_vars": sorted(env.keys()) if isinstance(env, dict) else [],
    }
    return summary, findings


def audit_configs(paths: list[str] | None = None) -> dict:
    targets = [("custom", Path(p).expanduser()) for p in paths] if paths else CANDIDATES
    seen, files, servers, findings, errors = set(), [], [], [], []
    for host, path in targets:
        rp = path.resolve()
        if rp in seen or not path.is_file():
            continue
        seen.add(rp)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            errors.append(f"{path}: {e}")
            continue
        found = _servers_in(data) if isinstance(data, dict) else []
        files.append({"host": host, "path": str(path), "servers": len(found)})
        for name, spec in found:
            summary, fs = audit_server(name, spec)
            summary["host"] = host
            servers.append(summary)
            findings.extend(fs)
    return {"files": files, "servers": servers, "findings": findings, "errors": errors}
