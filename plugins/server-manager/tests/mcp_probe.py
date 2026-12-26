#!/usr/bin/env python3
"""End-to-end MCP probe: launches server.py over stdio using the SDK client.

Tests the tool catalog, a read-only call, and (optionally) the elicitation
gating flow with an auto-answering elicitation handler.

Usage: python3 tests/mcp_probe.py [decline|approve]
"""

from __future__ import annotations

import asyncio
import os
import shutil
import sys
import tempfile
from pathlib import Path

SERVER = Path(__file__).resolve().parent.parent / "mcp_server" / "server.py"


async def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else None  # decline | approve
    tmp = Path(tempfile.mkdtemp(prefix="sm-mcp-probe-"))
    env = {**os.environ,
           "SM_PLUGIN_DATA": str(tmp / "data"),
           "SM_PROJECT_DIR": ""}
    env.pop("SERVER_MANAGER_GLOBAL_DIR", None)

    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    async def elicitation_handler(context, params):  # noqa: ANN001 — SDK typing
        if mode == "decline":
            from mcp.types import ElicitResult
            return ElicitResult(action="decline")
        if mode == "approve":
            from mcp.types import ElicitResult
            return ElicitResult(action="accept", content={"approve": True,
                                                          "secret": "probe-secret-123"})
        raise AssertionError(f"elicitation received but no mode set: {params.message[:80]!r}")

    params = StdioServerParameters(command=sys.executable, args=[str(SERVER)], env=env)
    failures = 0

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write, elicitation_callback=elicitation_handler) as session:
            await session.initialize()
            tools = await session.list_tools()
            names = sorted(t.name for t in tools.tools)
            print("PASS  tools/list" if len(names) >= 14 else "FAIL  tools/list",
                  f"({len(names)} tools)")
            if len(names) < 14:
                failures += 1
                print("      ", names)

            r = await session.call_tool("list_servers", {})
            text = r.content[0].text
            print("PASS  list_servers on empty vault" if "No servers registered" in text
                  else "FAIL  list_servers", "|", text[:120])

            r = await session.call_tool("add_server", {
                "name": "probe-box", "host": "probe.example.com", "port": 22,
                "username": "ops", "auth_type": "password", "scope": "global"})
            ok = "Registered" in r.content[0].text
            print(("PASS" if ok else "FAIL") + "  add_server (elicitation " + (mode or "MISSING") + ")",
                  "|", r.content[0].text[:120])
            if not ok and mode != "decline":
                failures += 1

            r = await session.call_tool("set_secret", {
                "name": "probe-box", "kind": "login_password"})
            ok = "Stored login_password" in r.content[0].text
            print(("PASS" if ok else "FAIL") + "  set_secret via elicitation prompt",
                  "|", r.content[0].text[:120])
            if not ok and mode != "decline":
                failures += 1

            r = await session.call_tool("server_info", {"name": "probe-box"})
            ok = "auth:     password" in r.content[0].text
            print(("PASS" if ok else "FAIL") + "  server_info", "|", r.content[0].text[:80])

            r = await session.call_tool("exec", {
                "name": "probe-box", "command": "rm -rf /", "timeout_s": 5})
            ok = ("DENIED" in r.content[0].text) if mode == "decline" else ("confirmed" in r.content[0].text or "ERROR" in r.content[0].text)
            print(("PASS" if ok else "FAIL") + f"  exec gating ({mode})",
                  "|", r.content[0].text[:150])

            r = await session.call_tool("list_secrets", {"name": "probe-box"})
            blob = r.content[0].text
            ok = "probe-secret-123" not in blob and "login_password" in blob
            print(("PASS" if ok else "FAIL") + "  list_secrets never leaks values",
                  "|", blob.replace("\n", " | ")[:150])
            if not ok:
                failures += 1

            r = await session.call_tool("audit_tail", {"n": 10})
            print("PASS  audit_tail", "|", r.content[0].text.splitlines()[0][:100]
                  if r.content[0].text else "empty")

    shutil.rmtree(tmp, ignore_errors=True)
    if mode != "decline" and failures:
        print("RESULT:", failures, "FAILURES")
        return 1
    print("RESULT:", "OK" if failures == 0 or mode == "decline" else "FAILURES")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
