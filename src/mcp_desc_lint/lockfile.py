"""Rug-pull defence: pin every tool definition in a lockfile kept in git.

A rug pull is a description that changes AFTER people have reviewed it. In CI
we compare the live tool list with the committed lockfile. Any change fails
the check until someone re-runs `lock` and commits the new file. That puts the
changed description text into the pull request diff, where a reviewer sees it.

Profiles (lockfile v2): some servers legitimately return a different tools/list
per user role or tenant. Lock each view under its own name with
`lock --profile admin`, `lock --profile viewer`, ... into the SAME file, then
check with `scan --lock F --profile viewer`. A tool may differ between profiles;
it may not change within one.
"""
from __future__ import annotations

import hashlib
import json
import os

from .rules import Finding

LOCK_VERSION = 2  # v2 adds optional "profiles"; v1 files (no profiles) still load


def _canonical(tool: dict) -> dict:
    # Only the fields the model sees. Ordering is fixed so the hash is stable.
    return {k: tool[k] for k in ("name", "title", "description", "inputSchema", "annotations") if k in tool}


def tool_hash(tool: dict) -> str:
    blob = json.dumps(_canonical(tool), sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _lock_tools(tools: list[dict]) -> dict:
    return {
        t["name"]: {"hash": tool_hash(t), **{k: v for k, v in _canonical(t).items() if k != "name"}}
        for t in sorted(tools, key=lambda t: t["name"])
    }


def build_lock(tools: list[dict], profile: str | None = None, existing: dict | None = None) -> dict:
    """Lock `tools` as the default view, or as `profile`, keeping everything else in `existing`."""
    lock = {"version": LOCK_VERSION, "tools": {}}
    if isinstance(existing, dict):
        lock["tools"] = existing.get("tools", {}) or {}
        if existing.get("profiles"):
            lock["profiles"] = dict(existing["profiles"])
    if profile:
        lock.setdefault("profiles", {})[profile] = {"tools": _lock_tools(tools)}
        lock["profiles"] = dict(sorted(lock["profiles"].items()))
    else:
        lock["tools"] = _lock_tools(tools)
    return lock


def write_lock(tools: list[dict], path: str, profile: str | None = None) -> None:
    existing = None
    if os.path.exists(path):  # keep other profiles (and the default view) already in the file
        try:
            with open(path, encoding="utf-8") as f:
                existing = json.load(f)
        except (OSError, ValueError):
            existing = None
    with open(path, "w", encoding="utf-8") as f:
        json.dump(build_lock(tools, profile, existing), f, indent=2, ensure_ascii=False)
        f.write("\n")


def compare_lock(tools: list[dict], path: str, profile: str | None = None) -> list[Finding]:
    with open(path, encoding="utf-8") as f:
        return compare_lock_data(tools, json.load(f), profile)


def _select(lock: dict, profile: str | None) -> dict:
    if not isinstance(lock, dict):
        return {}
    profiles = lock.get("profiles") or {}
    if profile:
        if profile not in profiles:
            raise ValueError(f"profile '{profile}' is not in the lockfile "
                             f"(available: {', '.join(profiles) or 'none'}). Create it with `lock --profile {profile}`.")
        return profiles[profile].get("tools", {}) or {}
    if not lock.get("tools") and profiles:
        raise ValueError(f"this lockfile only has profiles ({', '.join(profiles)}): pass --profile")
    return lock.get("tools", {}) or {}


def compare_lock_data(tools: list[dict], lock: dict, profile: str | None = None) -> list[Finding]:
    locked = _select(lock, profile)
    relock = f"`lock --profile {profile}`" if profile else "`lock`"
    live = {t["name"]: t for t in tools if t.get("name")}
    out: list[Finding] = []
    for name, tool in live.items():
        if name not in locked:
            if profile:
                # inside a role/tenant view, a tool that view never had is a privilege change, not just "new"
                out.append(Finding("MDL101", "error", name, "lockfile",
                                   f"Tool is not approved for profile '{profile}': this view gained a tool it "
                                   f"did not have (possible privilege escalation). Review it, then re-run {relock}."))
            else:
                out.append(Finding("MDL101", "warning", name, "lockfile",
                                   f"New tool is not in the lockfile. Review it, then re-run {relock}."))
        elif locked[name].get("hash") != tool_hash(tool):
            changed = [k for k in ("title", "description", "inputSchema", "annotations")
                       if locked[name].get(k) != tool.get(k)]
            out.append(Finding("MDL100", "error", name, "lockfile",
                               f"Tool definition changed since it was locked{_in(profile)} ({', '.join(changed) or 'hash'}). "
                               f"Review the new text, then re-run {relock} and commit."))
    for name in locked:
        if name not in live:
            out.append(Finding("MDL102", "info", name, "lockfile", f"Tool was removed since the lockfile was written{_in(profile)}."))
    return out


def _in(profile: str | None) -> str:
    return f" (profile '{profile}')" if profile else ""
