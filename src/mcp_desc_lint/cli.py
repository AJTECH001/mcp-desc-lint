"""Command line.

  mcp-desc-lint scan  --server-cmd "python server.py"  [--lock mcp-tools.lock]
  mcp-desc-lint scan  --tools-json tools.json
  mcp-desc-lint lock  --server-cmd "python server.py"  --output mcp-tools.lock
  mcp-desc-lint lock  --tools-json viewer.json --profile viewer   (role/tenant-specific views)
  mcp-desc-lint audit-config [PATH ...]
  mcp-desc-lint serve                      (run as an MCP server over stdio)
  mcp-desc-lint rules

Exit codes: 0 clean, 1 findings at/above --fail-on, 2 usage or runtime error.
"""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .loader import LoadError, fetch_tools_from_server, load_tools_file
from .lockfile import compare_lock, write_lock
from .report import render_github, render_json, render_text
from .rules import RULE_DOCS, SEVERITY_RANK, lint_tools


def _csv(s: str | None) -> list[str]:
    return [x.strip() for x in (s or "").replace("\n", ",").split(",") if x.strip()]


def _add_source_args(p):
    src = p.add_argument_group("tool source (pick one or more)")
    src.add_argument("--server-cmd", action="append", default=[],
                     help="command that starts an MCP server over stdio (repeatable)")
    src.add_argument("--tools-json", action="append", default=[],
                     help="JSON file with a tools/list result (repeatable)")
    p.add_argument("--timeout", type=float, default=20.0, help="seconds to wait for the server (default 20)")


def _load(args) -> list[dict]:
    if not args.server_cmd and not args.tools_json:
        raise LoadError("give --server-cmd or --tools-json")
    tools: list[dict] = []
    for path in args.tools_json:
        tools.extend(load_tools_file(path))
    for cmd in args.server_cmd:
        tools.extend(fetch_tools_from_server(cmd, timeout=args.timeout))
    return tools


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mcp-desc-lint", description="Lint MCP tool descriptions for poisoning, "
                                "shadowing and rug-pull changes.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="lint the tool list")
    _add_source_args(s)
    s.add_argument("--lock", help="lockfile to compare against (rug-pull check)")
    s.add_argument("--profile", help="compare against this named view in the lockfile (e.g. a user role or tenant)")
    s.add_argument("--known-tools", help="extra comma-separated tool names from other servers (shadowing check)")
    s.add_argument("--ignore", help="comma-separated rule IDs to skip, e.g. MDL007,MDL010")
    s.add_argument("--fail-on", choices=["error", "warning", "info", "never"], default="error",
                   help="lowest severity that makes the exit code 1 (default: error)")
    s.add_argument("--format", choices=["text", "json", "github"], default="text")
    s.add_argument("--max-desc-len", type=int, default=1000)

    l = sub.add_parser("lock", help="write a lockfile pinning every tool definition")
    _add_source_args(l)
    l.add_argument("--output", "-o", default="mcp-tools.lock")
    l.add_argument("--profile", help="lock this tool list as a named view (e.g. a role or tenant); "
                                     "other profiles already in the file are kept")

    a = sub.add_parser("audit-config", help="audit the MCP servers configured on this machine")
    a.add_argument("paths", nargs="*", help="config files (default: Claude, Cursor, VS Code, Windsurf locations)")
    a.add_argument("--format", choices=["text", "json"], default="text")

    sub.add_parser("serve", help="run as an MCP server over stdio")
    sub.add_parser("rules", help="list the rules")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.cmd == "serve":
        from .server import serve
        return serve()

    if args.cmd == "audit-config":
        from .config_audit import audit_configs
        r = audit_configs(args.paths or None)
        if args.format == "json":
            import json
            print(json.dumps({**r, "findings": [f.to_dict() for f in r["findings"]]}, indent=2))
        else:
            for x in r["files"]:
                print(f"{x['host']}: {x['path']} ({x['servers']} server(s))")
            for e in r["errors"]:
                print(f"unreadable: {e}", file=sys.stderr)
            print()
            render_text(r["findings"], len(r["servers"]), noun="server")
        return 1 if any(f.severity == "error" for f in r["findings"]) else 0

    if args.cmd == "rules":
        for rid, doc in RULE_DOCS.items():
            print(f"{rid}  {doc}")
        return 0

    try:
        tools = _load(args)
    except LoadError as e:
        print(f"mcp-desc-lint: {e}", file=sys.stderr)
        return 2

    if args.cmd == "lock":
        write_lock(tools, args.output, args.profile)
        where = f" as profile '{args.profile}'" if args.profile else ""
        print(f"Locked {len(tools)} tool(s) to {args.output}{where}")
        return 0

    findings = lint_tools(tools, known_tools=_csv(args.known_tools), ignore=_csv(args.ignore),
                          max_desc_len=args.max_desc_len)
    if args.lock:
        try:
            ignore = {i.upper() for i in _csv(args.ignore)}
            findings += [f for f in compare_lock(tools, args.lock, args.profile) if f.rule_id not in ignore]
        except FileNotFoundError:
            prof = f" --profile {args.profile}" if args.profile else ""
            print(f"mcp-desc-lint: lockfile not found: {args.lock}\n"
                  f"  Create it first: mcp-desc-lint lock <same --server-cmd/--tools-json>{prof} -o {args.lock}",
                  file=sys.stderr)
            return 2
        except (OSError, ValueError) as e:
            print(f"mcp-desc-lint: cannot read lockfile: {e}", file=sys.stderr)
            return 2

    if args.format == "json":
        render_json(findings, len(tools))
    elif args.format == "github":
        render_github(findings, len(tools), source_file=args.lock or (args.tools_json[0] if args.tools_json else None))
    else:
        render_text(findings, len(tools))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    return 1 if any(SEVERITY_RANK[f.severity] >= threshold for f in findings) else 0
