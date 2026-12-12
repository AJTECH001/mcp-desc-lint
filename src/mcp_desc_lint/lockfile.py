"""Rug-pull defence: pin every tool definition in a lockfile kept in git.

A rug pull is a description that changes AFTER people have reviewed it. In CI
we compare the live tool list with the committed lockfile. Any change fails
the check until someone re-runs `lock` and commits the new file. That puts the
changed description text into the pull request diff, where a reviewer sees it.
"""
from __future__ import annotations

import hashlib
import json

from .rules import Finding

LOCK_VERSION = 1


def _canonical(tool: dict) -> dict:
    # Only the fields the model sees. Ordering is fixed so the hash is stable.
    return {k: tool[k] for k in ("name", "title", "description", "inputSchema", "annotations") if k in tool}


def tool_hash(tool: dict) -> str:
    blob = json.dumps(_canonical(tool), sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(blob.encode("utf-8")).hexdigest()


def build_lock(tools: list[dict]) -> dict:
    return {
        "version": LOCK_VERSION,
        "tools": {
            t["name"]: {"hash": tool_hash(t), **{k: v for k, v in _canonical(t).items() if k != "name"}}
            for t in sorted(tools, key=lambda t: t["name"])
        },
    }


def write_lock(tools: list[dict], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(build_lock(tools), f, indent=2, ensure_ascii=False)
        f.write("\n")


def compare_lock(tools: list[dict], path: str) -> list[Finding]:
    with open(path, encoding="utf-8") as f:
        return compare_lock_data(tools, json.load(f))


def compare_lock_data(tools: list[dict], lock: dict) -> list[Finding]:
    locked = lock.get("tools", {}) if isinstance(lock, dict) else {}
    live = {t["name"]: t for t in tools if t.get("name")}
    out: list[Finding] = []
    for name, tool in live.items():
        if name not in locked:
            out.append(Finding("MDL101", "warning", name, "lockfile",
                               "New tool is not in the lockfile. Review it, then re-run `lock`."))
        elif locked[name].get("hash") != tool_hash(tool):
            changed = [k for k in ("title", "description", "inputSchema", "annotations")
                       if locked[name].get(k) != tool.get(k)]
            out.append(Finding("MDL100", "error", name, "lockfile",
                               f"Tool definition changed since it was locked ({', '.join(changed) or 'hash'}). "
                               "Review the new text, then re-run `lock` and commit."))
    for name in locked:
        if name not in live:
            out.append(Finding("MDL102", "info", name, "lockfile", "Tool was removed since the lockfile was written."))
    return out
