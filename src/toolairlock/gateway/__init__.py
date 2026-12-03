"""MCP gateway: put toolairlock in front of any MCP server, with no code change in the client or the server.

Run it with ``toolairlock gateway --config airlock.toml`` and point Claude Desktop, Cursor or any
other MCP client at that command instead of at the servers themselves.
"""

from .config import GatewayConfig, ServerConfig, ToolRule, config_from_dict, load_config
from .core import ConsoleApprover, ElicitationApprover, Gateway, Session, ToolEntry
from .pins import PinStore, check_description, tool_fingerprint
from .upstream import HttpUpstream, StdioUpstream, Upstream

__all__ = [
    "ConsoleApprover",
    "ElicitationApprover",
    "Gateway",
    "GatewayConfig",
    "HttpUpstream",
    "PinStore",
    "ServerConfig",
    "Session",
    "StdioUpstream",
    "ToolEntry",
    "ToolRule",
    "Upstream",
    "check_description",
    "config_from_dict",
    "load_config",
    "tool_fingerprint",
]
