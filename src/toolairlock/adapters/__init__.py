"""Framework adapters. Each one imports its framework lazily."""

from .tool_calling import COMMIT_TOOL, ParsedCall, ToolDispatcher, ToolResult, parse_tool_call, tool_definitions

__all__ = ["COMMIT_TOOL", "ParsedCall", "ToolDispatcher", "ToolResult", "parse_tool_call", "tool_definitions"]
