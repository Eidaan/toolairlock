"""Serve airlock-guarded tools over MCP (stdio).

    pip install "toolairlock[mcp]"
    python examples/mcp_server.py

Point any MCP client at it. Side-effect tools return a preview; the client must call
airlock_commit, and approvals arrive out of band via Airlock.approve().
"""

from __future__ import annotations

from tools import airlock

from toolairlock.adapters.mcp import register_mcp

try:
    from mcp.server.mcpserver import MCPServer as Server  # mcp 2.x
except ImportError:
    from mcp.server.fastmcp import FastMCP as Server  # mcp 1.x

server = Server("support-tools")
register_mcp(airlock, server, actor="mcp-client")

if __name__ == "__main__":
    server.run()
