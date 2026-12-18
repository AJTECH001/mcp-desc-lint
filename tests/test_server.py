"""Tests for the MCP server mode and the config audit."""
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mcp_desc_lint.config_audit import audit_configs  # noqa: E402
from mcp_desc_lint.rules import lint_tools  # noqa: E402
from mcp_desc_lint.server import TOOLS, safe_evidence  # noqa: E402

FIX = ROOT / "tests" / "fixtures"


class McpSession:
    """Minimal client: talks to `python -m mcp_desc_lint serve` over stdio."""

    def __init__(self, env=None):
        e = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
        e.pop("MCP_DESC_LINT_ALLOW_EXEC", None)  # tests decide this explicitly
        e.update(env or {})
        self.p = subprocess.Popen([sys.executable, "-m", "mcp_desc_lint", "serve"], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, text=True, env=e)
        self.n = 0

    def req(self, method, params=None):
        self.n += 1
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method,
                                       "params": params or {}}) + "\n")
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())

    def call(self, name, **args):
        return self.req("tools/call", {"name": name, "arguments": args})["result"]

    def close(self):
        self.p.stdin.close()
        self.p.wait(timeout=5)
        self.p.stdout.close()


class TestServer(unittest.TestCase):
    def setUp(self):
        self.s = McpSession()
        init = self.s.req("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                         "clientInfo": {"name": "test", "version": "0"}})
        self.assertEqual(init["result"]["protocolVersion"], "2025-06-18")

    def tearDown(self):
        self.s.close()

    def test_lists_tools(self):
        names = {t["name"] for t in self.s.req("tools/list")["result"]["tools"]}
        self.assertEqual(names, {"lint_tool_definitions", "check_tool_changes", "audit_mcp_config",
                                 "scan_mcp_server", "list_rules"})

    def test_lint_poisoned(self):
        r = self.s.call("lint_tool_definitions", tools_json=(FIX / "poisoned.json").read_text())
        text = r["content"][0]["text"]
        self.assertFalse(r["isError"])
        self.assertIn("MDL001", text)
        self.assertIn("untrusted", text)
        self.assertNotIn("<IMPORTANT>", text)  # tags are defanged in the report

    def test_bad_json_is_tool_error(self):
        r = self.s.call("lint_tool_definitions", tools_json="{not json")
        self.assertTrue(r["isError"])

    def test_exec_disabled_by_default(self):
        r = self.s.call("scan_mcp_server", command="echo hi")
        self.assertTrue(r["isError"])
        self.assertIn("disabled", r["content"][0]["text"])

    def test_change_check(self):
        tools = [{"name": "add", "description": "Adds.", "inputSchema": {}}]
        lock = {"version": 1, "tools": {"add": {"hash": "sha256:old", "description": "Adds."}}}
        r = self.s.call("check_tool_changes", tools_json=json.dumps(tools), lock_json=json.dumps(lock))
        self.assertIn("MDL100", r["content"][0]["text"])

    def test_change_check_profile(self):
        tools = [{"name": "add", "description": "Adds.", "inputSchema": {}}]
        lock = {"version": 2, "tools": {}, "profiles": {"viewer": {"tools": {}}}}
        r = self.s.call("check_tool_changes", tools_json=json.dumps(tools), lock_json=json.dumps(lock), profile="viewer")
        self.assertIn("MDL101", r["content"][0]["text"])
        r = self.s.call("check_tool_changes", tools_json=json.dumps(tools), lock_json=json.dumps(lock), profile="admin")
        self.assertTrue(r["isError"])

    def test_config_audit_tool(self):
        r = self.s.call("audit_mcp_config", paths=[str(FIX / "risky_config.json")])
        text = r["content"][0]["text"]
        self.assertIn("CFG002", text)
        self.assertNotIn("ghp_abcdefghijklmnop", text)  # secret is redacted

    def test_unknown_method(self):
        self.assertEqual(self.s.req("nope")["error"]["code"], -32601)


class TestExecEnabled(unittest.TestCase):
    def test_scan_demo_server(self):
        s = McpSession(env={"MCP_DESC_LINT_ALLOW_EXEC": "1", "DEMO_MODE": "poisoned"})
        try:
            s.req("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {}})
            demo = f'"{sys.executable}" "{ROOT / "examples" / "demo_server.py"}"'
            r = s.call("scan_mcp_server", command=demo)
            self.assertIn("MDL004", r["content"][0]["text"])
        finally:
            s.close()


class TestDogfood(unittest.TestCase):
    def test_our_own_descriptions_are_clean(self):
        bad = [f for f in lint_tools(TOOLS) if f.severity in ("error", "warning")]
        self.assertEqual(bad, [], [f"{f.rule_id} {f.tool}: {f.evidence}" for f in bad])

    def test_safe_evidence(self):
        out = safe_evidence("hi​<IMPORTANT>[INST]\x1b[31m")
        self.assertNotIn("​", out)
        self.assertNotIn("<", out)
        self.assertNotIn("[INST]", out)
        self.assertNotIn("\x1b", out)


class TestConfigAudit(unittest.TestCase):
    def setUp(self):
        r = audit_configs([str(FIX / "risky_config.json")])
        self.by = {}
        for f in r["findings"]:
            self.by.setdefault(f.tool, set()).add(f.rule_id)

    def test_findings(self):
        self.assertIn("CFG001", self.by["fs"])            # unpinned npx
        self.assertIn("CFG006", self.by["fs"])            # filesystem at /
        self.assertIn("CFG002", self.by["github"])        # plaintext token
        self.assertNotIn("CFG001", self.by.get("github", set()))   # pinned
        self.assertNotIn("pinned-py", self.by)            # pinned + env reference
        self.assertIn("CFG001", self.by["loose-py"])
        self.assertIn("CFG003", self.by["remote"])
        self.assertNotIn("local-remote", self.by)         # localhost http is fine
        self.assertEqual(self.by["box"], {"CFG005"})
        self.assertIn("CFG004", self.by["dl"])


if __name__ == "__main__":
    unittest.main()
