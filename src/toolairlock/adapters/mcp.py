"""Expose airlock-guarded tools on an MCP server.

Works with the official Python SDK's server class (``MCPServer`` in mcp 2.x, ``FastMCP`` in
mcp 1.x; ``pip install 'toolairlock[mcp]'``) or anything with a compatible
``add_tool(fn, name=..., description=..., annotations=...)`` method.

Every tool gets honest MCP annotations (``readOnlyHint``, ``destructiveHint``,
``idempotentHint``, ``openWorldHint``) so clients can show the right warnings, and
side-effect tools follow the preview -> ``airlock_commit`` two-step.
"""

from __future__ import annotations

import functools
import inspect
from typing import Any

from ..guard import Airlock
from ..types import Effect, ToolSpec
from .tool_calling import _COMMIT_DESC, _SIDE_EFFECT_NOTE, COMMIT_TOOL, ToolDispatcher


class AirlockToolError(RuntimeError):
    """Raised inside MCP handlers so the server marks the result as an error."""


def mcp_annotations(spec: ToolSpec) -> dict[str, Any]:
    return {
        "title": spec.name.replace("_", " ").capitalize(),
        "readOnlyHint": spec.effect is Effect.READ,
        "destructiveHint": spec.effect is Effect.DESTRUCTIVE,
        "idempotentHint": spec.idempotent or spec.effect is Effect.READ,
        "openWorldHint": spec.effect is Effect.EXTERNAL,
    }


def _annotations_obj(data: dict[str, Any]) -> Any:
    try:
        from mcp.types import ToolAnnotations
    except ImportError:
        return data
    return ToolAnnotations(**data)


def register_mcp(airlock: Airlock, server: Any, *, actor: str = "mcp-client", two_step: bool = True) -> list[str]:
    """Register every airlock tool on ``server``. Returns the registered names."""
    dispatcher = ToolDispatcher(airlock, actor=actor, auto_commit=not two_step)
    names: list[str] = []

    def make_handler(name: str, func: Any) -> Any:
        is_async = inspect.iscoroutinefunction(func)

        if is_async:

            @functools.wraps(func)
            async def ahandler(**kwargs: Any) -> str:
                res = await dispatcher.ahandle({"id": "mcp", "name": name, "input": kwargs})
                if res.is_error:
                    raise AirlockToolError(res.content)
                return res.content

            return ahandler

        @functools.wraps(func)
        def handler(**kwargs: Any) -> str:
            res = dispatcher.handle({"id": "mcp", "name": name, "input": kwargs})
            if res.is_error:
                raise AirlockToolError(res.content)
            return res.content

        return handler

    side_effects = False
    for spec in airlock.tools.values():
        handler = make_handler(spec.name, spec.func)
        handler.__signature__ = inspect.signature(spec.func).replace(return_annotation=str)
        handler.__annotations__ = {**getattr(spec.func, "__annotations__", {}), "return": str}
        desc = spec.description or spec.name
        if spec.effect.has_side_effects and two_step:
            desc += _SIDE_EFFECT_NOTE
            side_effects = True
        server.add_tool(handler, name=spec.name, description=desc, annotations=_annotations_obj(mcp_annotations(spec)))
        names.append(spec.name)

    if side_effects:

        def airlock_commit(token: str) -> str:
            res = dispatcher.handle({"id": "mcp", "name": COMMIT_TOOL, "input": {"token": token}})
            if res.is_error:
                raise AirlockToolError(res.content)
            return res.content

        server.add_tool(
            airlock_commit,
            name=COMMIT_TOOL,
            description=_COMMIT_DESC,
            annotations=_annotations_obj(
                {
                    "title": "Commit previewed action",
                    "readOnlyHint": False,
                    "destructiveHint": True,
                    "idempotentHint": True,
                    "openWorldHint": True,
                }
            ),
        )
        names.append(COMMIT_TOOL)
    return names


register_fastmcp = register_mcp  # name kept for mcp 1.x users
