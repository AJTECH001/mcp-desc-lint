"""Get the tool list: from a JSON file, or by starting the server and asking it.

Asking the live server is the accurate option. It returns exactly what a host
(Claude, Cursor, ...) will paste into the model's context, including text built
at runtime that a source-code grep would miss.

MCP over stdio is newline-delimited JSON-RPC 2.0:
  client -> initialize                  (handshake, version negotiation)
  server -> result
  client -> notifications/initialized   (notification: no id, no reply)
  client -> tools/list                  (repeat with nextCursor until none)
"""
from __future__ import annotations

import json
import os
import queue
import shlex
import subprocess
import threading
import time

from . import __version__

PROTOCOL_VERSION = "2025-06-18"


class LoadError(Exception):
    pass


def load_tools_file(path: str) -> list[dict]:
    """Accept a bare list, {"tools": [...]}, or a raw JSON-RPC response."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        raise LoadError(f"{path}: {e}") from e
    if isinstance(data, dict) and isinstance(data.get("result"), dict):
        data = data["result"]
    if isinstance(data, dict):
        data = data.get("tools")
    if not isinstance(data, list):
        raise LoadError(f"{path}: expected a list of tools or an object with a 'tools' list")
    return data


class _StdioClient:
    def __init__(self, cmd: str, timeout: float):
        self.timeout = timeout
        self.next_id = 0
        try:
            self.proc = subprocess.Popen(
                shlex.split(cmd), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True, bufsize=1, env=os.environ.copy(),
            )
        except OSError as e:
            raise LoadError(f"could not start server '{cmd}': {e}") from e
        self.lines: queue.Queue = queue.Queue()
        self.stderr_tail: list[str] = []
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()

    def _read_stdout(self):
        for line in self.proc.stdout:
            self.lines.put(line)
        self.lines.put(None)  # EOF marker: the server exited

    def _read_stderr(self):
        for line in self.proc.stderr:
            self.stderr_tail = (self.stderr_tail + [line])[-20:]

    def send(self, msg: dict):
        try:
            self.proc.stdin.write(json.dumps(msg) + "\n")
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as e:
            raise LoadError(f"server closed its input: {e}{self._err()}") from e

    def request(self, method: str, params: dict | None = None) -> dict:
        self.next_id += 1
        rid = self.next_id
        msg = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)
        deadline = time.monotonic() + self.timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise LoadError(f"timed out after {self.timeout}s waiting for '{method}'{self._err()}")
            try:
                line = self.lines.get(timeout=left)
            except queue.Empty:
                continue
            if line is None:
                raise LoadError(f"server exited before answering '{method}'{self._err()}")
            line = line.strip()
            if not line:
                continue
            try:
                resp = json.loads(line)
            except json.JSONDecodeError:
                continue  # servers sometimes print logs to stdout; skip them
            if resp.get("id") != rid:
                continue  # notifications or server->client requests
            if "error" in resp:
                raise LoadError(f"'{method}' failed: {resp['error']}")
            return resp.get("result") or {}

    def _err(self) -> str:
        tail = "".join(self.stderr_tail).strip()
        return f"\n--- server stderr ---\n{tail}" if tail else ""

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=2)
        except Exception:
            self.proc.kill()
            self.proc.wait()
        for stream in (self.proc.stdout, self.proc.stderr):
            try:
                stream.close()
            except Exception:
                pass


def fetch_tools_from_server(cmd: str, timeout: float = 20.0) -> list[dict]:
    client = _StdioClient(cmd, timeout)
    try:
        client.request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "mcp-desc-lint", "version": __version__},
        })
        client.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools, cursor = [], None
        for _ in range(100):  # pagination guard
            result = client.request("tools/list", {"cursor": cursor} if cursor else {})
            tools.extend(result.get("tools") or [])
            cursor = result.get("nextCursor")
            if not cursor:
                break
        return tools
    finally:
        client.close()
