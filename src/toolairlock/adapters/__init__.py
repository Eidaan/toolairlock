"""Framework adapters. Each one imports its framework lazily."""

from .providers import (
    PROVIDERS,
    AgentLoop,
    AnthropicChat,
    ChatProvider,
    LoopResult,
    OllamaChat,
    OpenAICompatibleChat,
    ProviderError,
    Turn,
    is_tool_call_error,
    make_provider,
)
from .tool_calling import COMMIT_TOOL, ParsedCall, ToolDispatcher, ToolResult, parse_tool_call, tool_definitions

__all__ = [
    "COMMIT_TOOL",
    "PROVIDERS",
    "AgentLoop",
    "AnthropicChat",
    "ChatProvider",
    "LoopResult",
    "OllamaChat",
    "OpenAICompatibleChat",
    "ParsedCall",
    "ProviderError",
    "ToolDispatcher",
    "ToolResult",
    "Turn",
    "is_tool_call_error",
    "make_provider",
    "parse_tool_call",
    "tool_definitions",
]
