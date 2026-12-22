"""Runs the real server as a subprocess, the way an MCP client does. It does not use the network."""

import asyncio
import os
import sys

from mcp import Client, StdioServerParameters


def test_over_stdio(tmp_path):
    (tmp_path / "shop").mkdir()
    (tmp_path / "shop" / "package.json").write_text('{"dependencies": {"next": "^14.0.0"}}')
    params = StdioServerParameters(
        command=sys.executable,
        args=["-c", "from vm_guard_mcp.server import main; main()"],
        env={**os.environ, "VM_GUARD_PROJECTS_DIR": str(tmp_path)},
    )

    async def scenario():
        async with Client(params) as client:
            tools = (await client.list_tools()).tools
            assert {t.name for t in tools} == {"list_projects", "scan_all", "scan_project", "suggest_upgrades", "get_advisory"}
            assert all(t.annotations.read_only_hint and not t.annotations.destructive_hint for t in tools)
            listed = await client.call_tool("list_projects", {})
            assert not listed.is_error and "shop" in listed.content[0].text
            wrong = await client.call_tool("scan_project", {"project": "../etc"})
            assert wrong.is_error and "no project" in wrong.content[0].text

    asyncio.run(scenario())
