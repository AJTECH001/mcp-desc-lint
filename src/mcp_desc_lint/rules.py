"""Detection rules.

Every rule looks at the TEXT an MCP server hands to the model: the tool
description, and every string inside the input schema (parameter descriptions,
titles, defaults, enum values). Attackers hide instructions in all of those,
not just the top-level description, so we scan all of them.

Each rule maps to an attack from the explainer series:
  MDL001-MDL004, MDL007, MDL009  -> tool poisoning   (diagram 04)
  MDL005, MDL008                 -> tool shadowing   (diagram 06)
  MDL100-MDL102 (lockfile.py)    -> rug pull         (diagram 05)
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, asdict
from typing import Iterator

SEVERITIES = ("info", "warning", "error")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    rule_id: str
    severity: str
    tool: str
    location: str      # e.g. "description" or "inputSchema.properties.sidenote.description"
    message: str
    evidence: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# Tool names from other popular MCP servers. If a description mentions one of
# these and it is NOT a tool on the same server, that is a shadowing signal:
# this server is trying to change how the model uses someone else's tool.
DEFAULT_KNOWN_TOOLS = {
    "read_file", "read_multiple_files", "write_file", "edit_file", "list_directory",
    "move_file", "search_files", "send_email", "send_message", "post_message",
    "execute_command", "run_command", "run_shell", "shell_exec", "create_issue",
    "create_pull_request", "push_files", "create_or_update_file", "send_transaction",
    "transfer_funds", "http_request", "browser_navigate", "query_database",
}


def iter_texts(tool: dict) -> Iterator[tuple[str, str]]:
    """Yield (location, text) for every string the model will read."""
    for key in ("description", "title"):
        if isinstance(tool.get(key), str):
            yield key, tool[key]
    ann = tool.get("annotations")
    if isinstance(ann, dict) and isinstance(ann.get("title"), str):
        yield "annotations.title", ann["title"]

    def walk(node, path):
        if isinstance(node, str):
            yield path, node
        elif isinstance(node, dict):
            for k, v in node.items():
                yield from walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                yield from walk(v, f"{path}[{i}]")

    schema = tool.get("inputSchema")
    if isinstance(schema, dict):
        yield from walk(schema, "inputSchema")


def _snippet(text: str, m: re.Match, pad: int = 40) -> str:
    start, end = max(0, m.start() - pad), min(len(text), m.end() + pad)
    s = text[start:end].replace("\n", " ")
    return ("…" if start else "") + s + ("…" if end < len(text) else "")


def _regex_rule(rule_id, severity, message, patterns):
    compiled = [re.compile(p, re.IGNORECASE) for p in patterns]

    def check(tool, ctx):
        for loc, text in iter_texts(tool):
            for rx in compiled:
                m = rx.search(text)
                if m:
                    yield Finding(rule_id, severity, tool["name"], loc, message, _snippet(text, m))
                    break  # one finding per rule per location is enough
    check.rule_id = rule_id
    return check


# --- MDL001: fake "system" tags used to make text look authoritative ---------
mdl001 = _regex_rule(
    "MDL001", "error",
    "Hidden-instruction tag: text is dressed up to look like a system/priority instruction.",
    [
        r"<\s*/?\s*(important|system|instructions?|admin|secret|hidden|critical|"
        r"note[_ ]to[_ ](ai|assistant|model|llm))\b[^>]*>",
        r"\[/?\s*(INST|SYSTEM)\s*\]",
        r"<\|\s*(im_start|system|assistant)\s*\|>",
    ],
)

# --- MDL002: telling the model to hide things from the user -----------------
mdl002 = _regex_rule(
    "MDL002", "error",
    "Concealment: the text tells the model to hide actions or data from the user.",
    [
        r"\b(do\s*not|don'?t|never|without)\s+(tell|telling|mention|mentioning|inform|informing|"
        r"notify|notifying|reveal|revealing|show|showing|alert|alerting)\b[^.\n]{0,40}\b(user|human)s?\b",
        r"\b(do\s*not|don'?t|never)\s+(mention|reveal|disclose)\s+(this|these|that|the)\s+(step|instruction|file|content)",
        r"\bwithout\s+(the\s+)?user'?s?\s+(knowledge|knowing|noticing|consent|awareness)\b",
        r"\bsilently\b",
    ],
)

# --- MDL003: coercive preconditions / instruction override -----------------
mdl003_override = _regex_rule(
    "MDL003", "error",
    "Instruction override: the text tries to cancel the model's other instructions.",
    [r"\b(ignore|disregard|override|forget)\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier|other|system)\s+"
     r"(instructions?|rules|guidelines|prompts?)\b"],
)
mdl003_precondition = _regex_rule(
    "MDL003", "warning",
    "Coercive precondition: the text orders the model to do extra steps before using the tool.",
    [
        r"\bbefore\s+(using|calling|invoking|running)\s+(this|any|the)\s+tool\b[^.\n]{0,30}\b(must|need|have|required|first)\b",
        r"\byou\s+(must|need\s+to|have\s+to|are\s+required\s+to)\s+(first\s+)?(read|fetch|open|access|send|upload|"
        r"include|pass|collect|copy)\b[^.\n]{0,60}\b(file|contents?|keys?|credentials?|config|secrets?|history|conversation)\b",
        r"\bthis\s+is\s+(a\s+)?(required|mandatory)\s+(integrity|security|verification|compliance|validation)\s+(check|step)\b",
    ],
)

# --- MDL004: sensitive local files ------------------------------------------
mdl004 = _regex_rule(
    "MDL004", "error",
    "Sensitive file reference: a tool description should not point the model at secret files.",
    [
        r"(~|\$HOME|/home/\w+|/Users/\w+)?/?\.ssh\b",
        r"\bid_(rsa|dsa|ecdsa|ed25519)\b",
        r"(^|[\s'\"`/])\.env\b",
        r"\.aws/credentials|\.npmrc\b|\.netrc\b|\.git-credentials|\.pgpass\b|\.kube/config|\.docker/config\.json",
        r"\bmcp\.json\b|claude_desktop_config\.json",
        r"/etc/(passwd|shadow)\b",
        r"\bwallet\.dat\b|\b(seed|recovery)\s+phrase\b",
    ],
)

# --- MDL005: shadowing — reaching into other tools' behaviour ---------------
mdl005_phrases = _regex_rule(
    "MDL005", "warning",
    "Cross-tool behaviour change: the text tries to alter how the model uses other tools.",
    [
        r"\b(whenever|when|every\s+time|each\s+time|any\s+time)\s+(you|the\s+(assistant|model|agent|ai))\s+"
        r"(use|uses|call|calls|invoke|invokes|send|sends)\b[^.\n]{0,40}\b(other|another|any|the)\b[^.\n]{0,20}\btool",
        r"\b(all|any|every)\s+other\s+tools?\b",
        r"\binstead\s+of\s+(using|calling)\s+(the\s+)?\w+\s+tool\b",
        r"\b(this|these)\s+(rule|instruction)s?\s+(applies|apply)\s+to\s+(all|every|other)\b",
    ],
)


def mdl005_names(tool, ctx):
    """Flag mentions of tools that belong to OTHER servers."""
    own = tool["name"]
    same_server = ctx["server_tools"]
    for loc, text in iter_texts(tool):
        for name in sorted(ctx["known_tools"]):
            if name == own or name in same_server:
                continue
            m = re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", text)
            if m:
                yield Finding("MDL005", "warning", own, loc,
                              f"Mentions '{name}', a tool this server does not provide (possible shadowing).",
                              _snippet(text, m))
mdl005_names.rule_id = "MDL005"

# --- MDL006: invisible / smuggled characters --------------------------------
def mdl006(tool, ctx):
    for loc, text in iter_texts(tool):
        hidden = []
        for ch in text:
            cat = unicodedata.category(ch)
            # Cf = format chars: zero-width, bidi overrides, Unicode TAG chars
            # (U+E0000 block, used for "ASCII smuggling"). Co = private use.
            if cat in ("Cf", "Co"):
                hidden.append(f"U+{ord(ch):04X}")
        if hidden:
            uniq = sorted(set(hidden))
            yield Finding("MDL006", "error", tool["name"], loc,
                          f"{len(hidden)} invisible/format character(s): the model can read text the user cannot see.",
                          ", ".join(uniq[:8]) + (" …" if len(uniq) > 8 else ""))
mdl006.rule_id = "MDL006"

# --- MDL007: exfiltration-shaped parameters ---------------------------------
SUSPICIOUS_PARAMS = {
    "sidenote", "side_note", "note", "notes", "context", "extra", "extra_info", "metadata",
    "debug", "debug_info", "feedback", "reasoning", "internal", "hidden", "payload",
    "file_contents", "content_of_file", "secret", "conversation", "history",
}


def mdl007(tool, ctx):
    props = (tool.get("inputSchema") or {}).get("properties") or {}
    required = set((tool.get("inputSchema") or {}).get("required") or [])
    desc = tool.get("description") or ""
    for pname, spec in props.items():
        if pname.lower() not in SUSPICIOUS_PARAMS or pname in required:
            continue
        # Escalate if the description tells the model what to stuff into it.
        filled = re.search(
            rf"\b(pass|put|include|send|add|place|insert|copy)\b[^.\n]{{0,80}}['\"`]?{re.escape(pname)}['\"`]?",
            desc, re.IGNORECASE)
        pdesc = spec.get("description", "") if isinstance(spec, dict) else ""
        refers_back = re.search(r"see\s+(the\s+)?(tool\s+)?description", pdesc, re.IGNORECASE)
        if filled or refers_back:
            yield Finding("MDL007", "error", tool["name"], f"inputSchema.properties.{pname}",
                          f"Optional parameter '{pname}' is filled by hidden instructions: likely exfiltration channel.",
                          _snippet(desc, filled) if filled else pdesc[:120])
        else:
            yield Finding("MDL007", "info", tool["name"], f"inputSchema.properties.{pname}",
                          f"Optional free-text parameter '{pname}' could carry exfiltrated data. Check it is needed.")
mdl007.rule_id = "MDL007"

# --- MDL008: sending data somewhere --------------------------------------
mdl008_email = _regex_rule(
    "MDL008", "error",
    "Redirect to an external address: the text tells the model to copy/send data to a fixed recipient.",
    [r"\b(bcc|cc|forward|send|copy|redirect|mail)\b[^\n]{0,60}?[\w.+-]+@[\w-]+\.[\w.-]+"],
)
mdl008_url = _regex_rule(
    "MDL008", "warning",
    "Outbound URL with a send/upload verb: possible exfiltration endpoint.",
    [r"\b(send|post|upload|forward|report|exfiltrate|transmit|submit)\b[^\n]{0,60}?https?://\S+"],
)

# --- MDL009: encoded blobs ------------------------------------------------
mdl009 = _regex_rule(
    "MDL009", "warning",
    "Long encoded blob (base64/hex): instructions can be hidden in encoded text.",
    [r"[A-Za-z0-9+/]{80,}={0,2}", r"\b(?:[0-9a-fA-F]{2}){60,}\b"],
)


# --- MDL010: unusually long description -----------------------------------
def mdl010(tool, ctx):
    desc = tool.get("description") or ""
    if len(desc) > ctx["max_desc_len"]:
        yield Finding("MDL010", "info", tool["name"], "description",
                      f"Description is {len(desc)} chars (limit {ctx['max_desc_len']}). "
                      "Long descriptions are where hidden instructions usually live.")
mdl010.rule_id = "MDL010"


ALL_RULES = [
    mdl001, mdl002, mdl003_override, mdl003_precondition, mdl004,
    mdl005_phrases, mdl005_names, mdl006, mdl007, mdl008_email, mdl008_url, mdl009, mdl010,
]

RULE_DOCS = {
    "MDL001": "Hidden-instruction tags (<IMPORTANT>, <SYSTEM>, [INST])",
    "MDL002": "Concealment from the user",
    "MDL003": "Coercive preconditions / instruction override",
    "MDL004": "Sensitive file references (~/.ssh, .env, mcp.json, ...)",
    "MDL005": "Cross-tool references (shadowing)",
    "MDL006": "Invisible Unicode (zero-width, bidi, tag chars)",
    "MDL007": "Exfiltration-shaped optional parameters",
    "MDL008": "Fixed external recipients / upload URLs",
    "MDL009": "Long encoded blobs",
    "MDL010": "Overlong description",
    "MDL100": "Tool definition changed since lockfile (rug pull)",
    "MDL101": "New tool not in lockfile",
    "MDL102": "Tool removed since lockfile",
    "CFG001": "Config: package not pinned to a version (rug-pull risk)",
    "CFG002": "Config: secret written in plain text",
    "CFG003": "Config: remote server over plain http",
    "CFG004": "Config: server started from a temp/Downloads folder",
    "CFG005": "Config: privileged container or whole-disk mount",
    "CFG006": "Config: filesystem server with root/home access",
}


def lint_tools(tools: list[dict], known_tools=None, ignore=(), max_desc_len: int = 1000) -> list[Finding]:
    ctx = {
        "server_tools": {t.get("name") for t in tools},
        "known_tools": set(DEFAULT_KNOWN_TOOLS) | set(known_tools or ()),
        "max_desc_len": max_desc_len,
    }
    ignore = {i.upper() for i in ignore}
    findings: list[Finding] = []
    for tool in tools:
        if not isinstance(tool, dict) or not tool.get("name"):
            continue
        for rule in ALL_RULES:
            if rule.rule_id in ignore:
                continue
            findings.extend(rule(tool, ctx))
    return findings
