"""Provider-neutral adapter for LLM tool calling.

Works with the OpenAI Chat Completions and Responses shapes, Anthropic ``tool_use`` blocks
and LangChain-style ``{"name", "args", "id"}`` dicts. No SDK is imported.

Side-effect tools are exposed to the model as two steps: calling the tool returns a
preview and a token, and only the extra ``airlock_commit`` tool can make it happen. The
model can't skip the preview, and can't change the arguments after the user has seen them.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any, Literal

from .. import errors as E
from ..guard import Airlock
from ..types import CallResult, Preview

log = logging.getLogger("toolairlock.adapters")

COMMIT_TOOL = "airlock_commit"
Format = Literal["openai", "responses", "anthropic"]

_SIDE_EFFECT_NOTE = (
    " This tool has side effects: calling it only returns a preview and a token. "
    f"Show the preview to the user; nothing happens until {COMMIT_TOOL} is called with that token."
)
_COMMIT_DESC = (
    "Execute a previously previewed action. Pass the exact token from the preview. "
    "Only call this after the user has agreed to the previewed action."
)
_COMMIT_PARAMS = {
    "type": "object",
    "properties": {"token": {"type": "string", "description": "Token returned by the preview."}},
    "required": ["token"],
    "additionalProperties": False,
}


def _definition(name: str, description: str, params: dict[str, Any], fmt: Format) -> dict[str, Any]:
    if fmt == "anthropic":
        return {"name": name, "description": description, "input_schema": params}
    if fmt == "responses":
        return {"type": "function", "name": name, "description": description, "parameters": params}
    return {"type": "function", "function": {"name": name, "description": description, "parameters": params}}


def tool_definitions(airlock: Airlock, fmt: Format = "openai", *, two_step: bool = True) -> list[dict[str, Any]]:
    """JSON tool definitions for every registered tool (plus ``airlock_commit`` if needed)."""
    defs = []
    any_side_effect = False
    for spec in airlock.tools.values():
        desc = spec.description or spec.name
        if spec.effect.has_side_effects and two_step:
            desc += _SIDE_EFFECT_NOTE
            any_side_effect = True
        defs.append(_definition(spec.name, desc, spec.parameters, fmt))
    if any_side_effect:
        defs.append(_definition(COMMIT_TOOL, _COMMIT_DESC, _COMMIT_PARAMS, fmt))
    return defs


@dataclass(frozen=True)
class ParsedCall:
    id: str
    name: str
    args: dict[str, Any]


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def parse_tool_call(tool_call: Any) -> ParsedCall:
    """Normalise any supported tool-call shape into ``ParsedCall``."""
    fn = _get(tool_call, "function")
    if fn is not None:  # OpenAI chat completions
        name, raw, call_id = _get(fn, "name"), _get(fn, "arguments"), _get(tool_call, "id")
    elif _get(tool_call, "type") == "function_call":  # OpenAI Responses
        name, raw, call_id = _get(tool_call, "name"), _get(tool_call, "arguments"), _get(tool_call, "call_id")
    elif _get(tool_call, "input") is not None:  # Anthropic tool_use
        name, raw, call_id = _get(tool_call, "name"), _get(tool_call, "input"), _get(tool_call, "id")
    else:  # LangChain {"name", "args", "id"}
        name, raw, call_id = _get(tool_call, "name"), _get(tool_call, "args"), _get(tool_call, "id")
    if not name:
        raise E.InvalidArguments("tool call has no name")
    if raw is None or raw == "":
        args: Any = {}
    elif isinstance(raw, str):
        try:
            args = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise E.InvalidArguments(f"{name}: arguments are not valid JSON ({exc.msg})", tool=name) from None
    else:
        args = dict(raw)
    if not isinstance(args, dict):
        raise E.InvalidArguments(f"{name}: arguments must be a JSON object", tool=name)
    return ParsedCall(str(call_id or ""), str(name), args)


@dataclass(frozen=True)
class ToolResult:
    call_id: str
    name: str
    content: str
    is_error: bool = False
    status: str = "ok"

    def as_openai_message(self) -> dict[str, Any]:
        return {"role": "tool", "tool_call_id": self.call_id, "content": self.content}

    def as_responses_item(self) -> dict[str, Any]:
        return {"type": "function_call_output", "call_id": self.call_id, "output": self.content}

    def as_ollama_message(self) -> dict[str, Any]:
        return {"role": "tool", "content": self.content, "tool_name": self.name}

    def as_anthropic_block(self) -> dict[str, Any]:
        block: dict[str, Any] = {"type": "tool_result", "tool_use_id": self.call_id, "content": self.content}
        if self.is_error:
            block["is_error"] = True
        return block


def _dump(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)


class ToolDispatcher:
    """Executes model tool calls through an :class:`Airlock` and returns tool results.

    ``auto_commit=True`` previews and commits in one step (approvers still run); use it
    when approval happens inside your loop (CLI, LangGraph interrupt) rather than via the model.
    Exceptions in ``passthrough`` (for example a framework's pause/interrupt signal) are
    re-raised instead of being turned into an error result.
    """

    def __init__(
        self,
        airlock: Airlock,
        *,
        actor: str = "agent",
        auto_commit: bool = False,
        passthrough: tuple[type[BaseException], ...] = (),
    ):
        self.airlock = airlock
        self.actor = actor
        self.auto_commit = auto_commit
        self.passthrough = passthrough

    def _preview_result(self, call: ParsedCall, preview: Preview) -> ToolResult:
        body = {
            "status": "preview",
            **preview.to_dict(),
            "next_step": f"Show this to the user. If they agree, call {COMMIT_TOOL} with this token.",
        }
        return ToolResult(call.id, call.name, _dump(body), status="preview")

    def _done(self, call: ParsedCall, result: CallResult, committed: bool) -> ToolResult:
        if not committed:
            return ToolResult(call.id, call.name, _dump(result.value))
        body = {"status": "committed", "tool": result.tool, "replayed": result.replayed, "result": result.value}
        return ToolResult(call.id, call.name, _dump(body), status="committed")

    def _blocked(self, call: ParsedCall, exc: E.AirlockError) -> ToolResult:
        if isinstance(exc, E.ApprovalRequired):
            body = {"status": "approval_required", "token": exc.token, "message": str(exc)}
            return ToolResult(call.id, call.name, _dump(body), is_error=False, status="approval_required")
        if isinstance(exc, E.AirlockBlocked):
            return ToolResult(call.id, call.name, exc.to_tool_message(), is_error=True, status=exc.code)
        return ToolResult(call.id, call.name, f"[toolairlock:error] {exc}", is_error=True, status="error")

    def _crash(self, call: ParsedCall, exc: Exception) -> ToolResult:
        log.exception("tool %s raised", call.name)
        msg = self.airlock.redactor.redact_text(f"{type(exc).__name__}: {exc}")
        return ToolResult(call.id, call.name, f"[tool_error] {msg}", is_error=True, status="tool_error")

    def handle(self, tool_call: Any) -> ToolResult:
        try:
            call = parse_tool_call(tool_call)
        except E.AirlockError as exc:
            return self._blocked(ParsedCall(str(_get(tool_call, "id") or ""), "?", {}), exc)
        try:
            if call.name == COMMIT_TOOL:
                return self._done(call, self.airlock.commit(str(call.args.get("token", ""))), True)
            spec = self.airlock.spec(call.name)
            if not spec.effect.has_side_effects:
                return self._done(call, self.airlock.call(call.name, call.args, actor=self.actor), False)
            preview = self.airlock.preview(call.name, call.args, actor=self.actor)
            if not self.auto_commit:
                return self._preview_result(call, preview)
            return self._done(call, self.airlock.commit(preview.token), True)
        except E.AirlockError as exc:
            return self._blocked(call, exc)
        except Exception as exc:
            if isinstance(exc, self.passthrough):
                raise
            return self._crash(call, exc)

    async def ahandle(self, tool_call: Any) -> ToolResult:
        try:
            call = parse_tool_call(tool_call)
        except E.AirlockError as exc:
            return self._blocked(ParsedCall(str(_get(tool_call, "id") or ""), "?", {}), exc)
        try:
            if call.name == COMMIT_TOOL:
                return self._done(call, await self.airlock.acommit(str(call.args.get("token", ""))), True)
            spec = self.airlock.spec(call.name)
            if not spec.effect.has_side_effects:
                return self._done(call, await self.airlock.acall(call.name, call.args, actor=self.actor), False)
            preview = self.airlock.preview(call.name, call.args, actor=self.actor)
            if not self.auto_commit:
                return self._preview_result(call, preview)
            return self._done(call, await self.airlock.acommit(preview.token), True)
        except E.AirlockError as exc:
            return self._blocked(call, exc)
        except Exception as exc:
            if isinstance(exc, self.passthrough):
                raise
            return self._crash(call, exc)

    def handle_all(self, tool_calls: list[Any]) -> list[ToolResult]:
        return [self.handle(tc) for tc in tool_calls]
