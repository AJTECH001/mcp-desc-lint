"""Output formats: text (humans), json (machines), github (CI annotations + job summary)."""
from __future__ import annotations

import json
import os
import sys
from collections import Counter

from .rules import Finding, RULE_DOCS, SEVERITY_RANK

ICON = {"error": "✖", "warning": "▲", "info": "·"}


def _sorted(findings):
    return sorted(findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.tool, f.rule_id))


def summary_line(findings, n_tools, noun: str = "tool") -> str:
    c = Counter(f.severity for f in findings)
    return f"{n_tools} {noun}(s) scanned: {c['error']} error(s), {c['warning']} warning(s), {c['info']} info"


def render_text(findings: list[Finding], n_tools: int, out=None, noun: str = "tool") -> None:
    out = out or sys.stdout
    for f in _sorted(findings):
        print(f"{ICON[f.severity]} {f.severity.upper():7} {f.rule_id}  [{f.tool}] {f.location}", file=out)
        print(f"    {f.message}", file=out)
        if f.evidence:
            print(f"    evidence: {f.evidence}", file=out)
    print(("\n" if findings else "") + summary_line(findings, n_tools, noun), file=out)


def render_json(findings: list[Finding], n_tools: int, out=None) -> None:
    out = out or sys.stdout
    json.dump({"tools_scanned": n_tools, "findings": [f.to_dict() for f in _sorted(findings)]}, out, indent=2,
              ensure_ascii=False)
    out.write("\n")


def _esc(s: str) -> str:
    # GitHub workflow-command escaping, so evidence text cannot inject commands.
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def render_github(findings: list[Finding], n_tools: int, source_file: str | None = None, out=None) -> None:
    out = out or sys.stdout
    level = {"error": "error", "warning": "warning", "info": "notice"}
    for f in _sorted(findings):
        props = f"title={_esc(f.rule_id + ' ' + f.tool).replace(',', '%2C').replace(':', '%3A')}"
        if source_file:
            props = f"file={_esc(source_file).replace(',', '%2C').replace(':', '%3A')}," + props
        msg = f"[{f.tool}] {f.location}: {f.message}" + (f" Evidence: {f.evidence}" if f.evidence else "")
        print(f"::{level[f.severity]} {props}::{_esc(msg)}", file=out)
    render_text(findings, n_tools, out=out)

    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as s:
            s.write("## MCP description lint\n\n" + summary_line(findings, n_tools) + "\n\n")
            if findings:
                s.write("| Severity | Rule | Tool | Where | Finding |\n|---|---|---|---|---|\n")
                for f in _sorted(findings):
                    cell = f.message.replace("|", "\\|")
                    s.write(f"| {f.severity} | {f.rule_id} {RULE_DOCS.get(f.rule_id, '')} | `{f.tool}` | "
                            f"`{f.location}` | {cell} |\n")
            s.write("\n")
