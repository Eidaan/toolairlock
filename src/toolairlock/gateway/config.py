"""Gateway configuration: which MCP servers to front, and how to treat each of their tools.

Loaded from TOML (``airlock.toml``) or JSON. On Python 3.10 TOML needs ``tomli``
(``pip install "toolairlock[gateway]"``); JSON always works. ``${VAR}`` in strings is
replaced from the environment so secrets stay out of the file.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Union

from ..budget import Limit
from ..errors import ConfigError
from ..injection import Risk
from ..types import ApprovalMode, Effect, Mode

_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")

FLOWS = ("auto", "two_step", "one_step")
PIN_MODES = ("block", "warn", "off")


def expand_env(value: Any, env: Optional[dict[str, str]] = None) -> Any:
    """Replace ``${VAR}`` and ``${VAR:-default}`` in every string inside ``value``."""
    env = os.environ if env is None else env  # type: ignore[assignment]
    if isinstance(value, str):

        def sub(m: re.Match[str]) -> str:
            name, default = m.group(1), m.group(2)
            if name in env:  # type: ignore[operator]
                return env[name]  # type: ignore[index]
            if default is not None:
                return default
            raise ConfigError(f"environment variable {name} is not set (used as ${{{name}}} in the config)")

        return _ENV_RE.sub(sub, value)
    if isinstance(value, list):
        return [expand_env(v, env) for v in value]
    if isinstance(value, dict):
        return {k: expand_env(v, env) for k, v in value.items()}
    return value


@dataclass(frozen=True)
class ServerConfig:
    """One upstream MCP server, either a local command (stdio) or a URL (streamable HTTP)."""

    name: str
    command: Optional[str] = None
    args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    cwd: Optional[str] = None
    url: Optional[str] = None
    headers: dict[str, str] = field(default_factory=dict)
    trust_annotations: bool = False
    """Let the server's ``readOnlyHint`` etc. *relax* the default effect. Off by default:
    annotations come from the server and can lie. They can always make a tool stricter."""
    untrusted_output: bool = True
    """Fence tool output as data and taint the session when it looks like an injection."""
    prefix: Optional[str] = None
    """Prefix for exposed tool names. ``None`` means ``"<name>__"`` when several servers are configured."""
    timeout: float = 120.0
    startup_timeout: float = 30.0

    @property
    def transport(self) -> str:
        return "http" if self.url else "stdio"


@dataclass(frozen=True)
class ToolRule:
    """Settings for every exposed tool whose name matches ``match`` (a glob)."""

    match: str
    server: Optional[str] = None
    effect: Optional[Effect] = None
    approval: Optional[ApprovalMode] = None
    cost: Optional[float] = None
    idempotent: Optional[bool] = None
    hide: bool = False
    allow_flagged: bool = False
    """Keep the tool even though its description was flagged as an injection (after you read it)."""

    def applies(self, exposed: str, server: str) -> bool:
        if self.server is not None and self.server != server:
            return False
        return fnmatch.fnmatchcase(exposed, self.match)


@dataclass
class GatewayConfig:
    servers: list[ServerConfig]
    rules: list[ToolRule] = field(default_factory=list)
    limits: list[Limit] = field(default_factory=list)
    mode: Mode = Mode.DRY_RUN
    default_effect: Effect = Effect.EXTERNAL
    deny: tuple[str, ...] = ()
    allow: Optional[tuple[str, ...]] = None
    two_person: tuple[str, ...] = ()
    block_injection_at: Risk = Risk.HIGH
    taint_untrusted: str = "always"
    flow: str = "auto"
    """``auto``: approve inside the client (MCP elicitation) when it supports it, else two-step.
    ``two_step``: always return a preview + token; the model calls ``airlock_commit``.
    ``one_step``: preview and commit in one call; approvers are asked synchronously."""
    actor: str = "mcp-client"
    audit: Optional[str] = None
    state: Optional[str] = None
    lockfile: Optional[str] = None
    pin_changes: str = "block"
    pin_new_tools: str = "allow"
    scan_descriptions: bool = True
    preview_ttl: float = 600.0
    idempotency_window: Optional[float] = 86_400.0
    approval_wait: float = 0.0
    console: bool = True
    console_host: str = "127.0.0.1"
    console_port: int = 0
    console_key: Optional[str] = None
    open_browser: bool = False
    approver_names: tuple[str, ...] = ()
    http_token: Optional[str] = None
    elicitation_timeout: float = 600.0
    webhooks: list[dict[str, Any]] = field(default_factory=list)
    base_dir: Path = field(default_factory=Path.cwd)

    def path(self, value: Optional[str]) -> Optional[Path]:
        if value is None:
            return None
        p = Path(os.path.expanduser(value))
        return p if p.is_absolute() else self.base_dir / p

    def prefix_for(self, server: ServerConfig) -> str:
        if server.prefix is not None:
            return server.prefix
        return f"{server.name}__" if len(self.servers) > 1 else ""

    def server(self, name: str) -> ServerConfig:
        for s in self.servers:
            if s.name == name:
                return s
        raise ConfigError(f"no server named {name!r}")


# ---------------------------------------------------------------------- parsing


def _enum(cls: Any, value: Any, where: str) -> Any:
    try:
        return cls(str(value).lower())
    except ValueError:
        allowed = ", ".join(m.value for m in cls)
        raise ConfigError(f"{where}: {value!r} is not one of {allowed}") from None


def _strs(value: Any, where: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where} must be a list of strings")
    return tuple(value)


def _str_map(value: Any, where: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{where} must be a table of strings")
    return {str(k): str(v) for k, v in value.items()}


def _check_keys(data: dict[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ConfigError(f"{where}: unknown key(s) {', '.join(unknown)}")


_SERVER_KEYS = {
    "name",
    "command",
    "args",
    "env",
    "cwd",
    "url",
    "headers",
    "trust_annotations",
    "untrusted_output",
    "prefix",
    "timeout",
    "startup_timeout",
}
_RULE_KEYS = {"match", "server", "effect", "approval", "cost", "idempotent", "hide", "allow_flagged"}
_LIMIT_KEYS = {"name", "match", "max_calls", "max_cost", "per_seconds"}
_GATEWAY_KEYS = {
    "mode",
    "flow",
    "actor",
    "audit",
    "state",
    "lockfile",
    "pin_changes",
    "pin_new_tools",
    "scan_descriptions",
    "preview_ttl_seconds",
    "idempotency_window_seconds",
    "approval_wait_seconds",
    "console",
    "console_host",
    "console_port",
    "console_key",
    "open_browser",
    "approvers",
    "http_token",
    "elicitation_timeout_seconds",
}
_POLICY_KEYS = {"default_effect", "deny", "allow", "two_person", "block_injection_at", "taint_untrusted"}
_TOP_KEYS = {"gateway", "policy", "servers", "rules", "limits", "webhooks"}


def _server(data: Any, i: int) -> ServerConfig:
    where = f"servers[{i}]"
    if not isinstance(data, dict):
        raise ConfigError(f"{where} must be a table")
    _check_keys(data, _SERVER_KEYS, where)
    name = str(data.get("name", ""))
    if not _NAME_RE.match(name):
        raise ConfigError(f"{where}: name must be 1-32 letters, digits, _ or - (got {name!r})")
    command, url = data.get("command"), data.get("url")
    if bool(command) == bool(url):
        raise ConfigError(f"{where} ({name}): set exactly one of command (stdio) or url (streamable HTTP)")
    if url and not (str(url).startswith("https://") or str(url).startswith("http://")):
        raise ConfigError(f"{where} ({name}): url must start with http:// or https://")
    prefix = data.get("prefix")
    if prefix is not None and not re.match(r"^[A-Za-z0-9_.-]*$", str(prefix)):
        raise ConfigError(f"{where} ({name}): prefix may only use letters, digits, _ . -")
    return ServerConfig(
        name=name,
        command=str(command) if command else None,
        args=_strs(data.get("args"), f"{where}.args"),
        env=_str_map(data.get("env"), f"{where}.env"),
        cwd=str(data["cwd"]) if data.get("cwd") else None,
        url=str(url) if url else None,
        headers=_str_map(data.get("headers"), f"{where}.headers"),
        trust_annotations=bool(data.get("trust_annotations", False)),
        untrusted_output=bool(data.get("untrusted_output", True)),
        prefix=str(prefix) if prefix is not None else None,
        timeout=float(data.get("timeout", 120.0)),
        startup_timeout=float(data.get("startup_timeout", 30.0)),
    )


def _rule(data: Any, i: int) -> ToolRule:
    where = f"rules[{i}]"
    if not isinstance(data, dict) or "match" not in data:
        raise ConfigError(f"{where} needs a match glob")
    _check_keys(data, _RULE_KEYS, where)
    return ToolRule(
        match=str(data["match"]),
        server=str(data["server"]) if data.get("server") else None,
        effect=_enum(Effect, data["effect"], f"{where}.effect") if data.get("effect") else None,
        approval=_enum(ApprovalMode, data["approval"], f"{where}.approval") if data.get("approval") else None,
        cost=float(data["cost"]) if data.get("cost") is not None else None,
        idempotent=bool(data["idempotent"]) if data.get("idempotent") is not None else None,
        hide=bool(data.get("hide", False)),
        allow_flagged=bool(data.get("allow_flagged", False)),
    )


def _limit(data: Any, i: int) -> Limit:
    where = f"limits[{i}]"
    if not isinstance(data, dict):
        raise ConfigError(f"{where} must be a table")
    _check_keys(data, _LIMIT_KEYS, where)
    return Limit(
        name=str(data.get("name") or f"limit-{i}"),
        match=str(data.get("match", "*")),
        max_calls=int(data["max_calls"]) if data.get("max_calls") is not None else None,
        max_cost=float(data["max_cost"]) if data.get("max_cost") is not None else None,
        per_seconds=float(data["per_seconds"]) if data.get("per_seconds") is not None else None,
    )


def config_from_dict(data: dict[str, Any], *, base_dir: Union[str, Path, None] = None) -> GatewayConfig:
    """Build a :class:`GatewayConfig` from parsed TOML/JSON. ``${VAR}`` is expanded first."""
    if not isinstance(data, dict):
        raise ConfigError("config must be a table")
    _check_keys(data, _TOP_KEYS, "config")
    data = expand_env(data)
    gw = data.get("gateway") or {}
    pol = data.get("policy") or {}
    _check_keys(gw, _GATEWAY_KEYS, "[gateway]")
    _check_keys(pol, _POLICY_KEYS, "[policy]")

    servers_raw = data.get("servers") or []
    if not isinstance(servers_raw, list) or not servers_raw:
        raise ConfigError("add at least one [[servers]] entry")
    servers = [_server(s, i) for i, s in enumerate(servers_raw)]
    names = [s.name for s in servers]
    if len(set(names)) != len(names):
        raise ConfigError("server names must be unique")

    flow = str(gw.get("flow", "auto"))
    if flow not in FLOWS:
        raise ConfigError(f"[gateway].flow must be one of {', '.join(FLOWS)}")
    pin_changes = str(gw.get("pin_changes", "block"))
    if pin_changes not in PIN_MODES:
        raise ConfigError(f"[gateway].pin_changes must be one of {', '.join(PIN_MODES)}")
    pin_new = str(gw.get("pin_new_tools", "allow"))
    if pin_new not in ("allow", "block"):
        raise ConfigError("[gateway].pin_new_tools must be allow or block")

    allow = pol.get("allow")
    cfg = GatewayConfig(
        servers=servers,
        rules=[_rule(r, i) for i, r in enumerate(data.get("rules") or [])],
        limits=[_limit(lim, i) for i, lim in enumerate(data.get("limits") or [])],
        mode=_enum(Mode, gw.get("mode", "dry_run"), "[gateway].mode"),
        default_effect=_enum(Effect, pol.get("default_effect", "external"), "[policy].default_effect"),
        deny=_strs(pol.get("deny"), "[policy].deny"),
        allow=_strs(allow, "[policy].allow") if allow is not None else None,
        two_person=_strs(pol.get("two_person"), "[policy].two_person"),
        block_injection_at=_enum(Risk, pol.get("block_injection_at", "high"), "[policy].block_injection_at"),
        taint_untrusted=str(pol.get("taint_untrusted", "always")),
        flow=flow,
        actor=str(gw.get("actor", "mcp-client")),
        audit=str(gw["audit"]) if gw.get("audit") else None,
        state=str(gw["state"]) if gw.get("state") else None,
        lockfile=str(gw["lockfile"]) if gw.get("lockfile") else None,
        pin_changes=pin_changes,
        pin_new_tools=pin_new,
        scan_descriptions=bool(gw.get("scan_descriptions", True)),
        preview_ttl=float(gw.get("preview_ttl_seconds", 600.0)),
        idempotency_window=(
            float(gw["idempotency_window_seconds"]) if gw.get("idempotency_window_seconds") is not None else 86_400.0
        ),
        approval_wait=float(gw.get("approval_wait_seconds", 0.0)),
        console=bool(gw.get("console", True)),
        console_host=str(gw.get("console_host", "127.0.0.1")),
        console_port=int(gw.get("console_port", 0)),
        console_key=str(gw["console_key"]) if gw.get("console_key") else None,
        open_browser=bool(gw.get("open_browser", False)),
        approver_names=_strs(gw.get("approvers"), "[gateway].approvers"),
        http_token=str(gw["http_token"]) if gw.get("http_token") else None,
        elicitation_timeout=float(gw.get("elicitation_timeout_seconds", 600.0)),
        webhooks=list(data.get("webhooks") or []),
        base_dir=Path(base_dir) if base_dir is not None else Path.cwd(),
    )
    if cfg.console_host not in ("127.0.0.1", "localhost", "::1"):
        raise ConfigError("[gateway].console_host must be a loopback address; the console can approve actions")
    if cfg.taint_untrusted not in ("always", "flagged"):
        raise ConfigError("[policy].taint_untrusted must be 'always' or 'flagged'")
    for hook in cfg.webhooks:
        if not isinstance(hook, dict) or not hook.get("url"):
            raise ConfigError("each [[webhooks]] entry needs a url")
    return cfg


def _load_toml(text: str) -> dict[str, Any]:
    try:
        import tomllib  # type: ignore[import-not-found,unused-ignore]
    except ImportError:  # Python 3.10
        try:
            import tomli as tomllib  # type: ignore[import-not-found,no-redef,unused-ignore]
        except ImportError:
            raise ConfigError(
                'reading TOML on Python 3.10 needs tomli: pip install "toolairlock[gateway]" (or use a .json config)'
            ) from None
    try:
        return dict(tomllib.loads(text))
    except Exception as exc:
        raise ConfigError(f"invalid TOML: {exc}") from None


def load_config(path: Union[str, Path]) -> GatewayConfig:
    """Load ``airlock.toml`` or a ``.json`` config. Relative paths in it resolve next to the file."""
    p = Path(path).expanduser()
    if not p.exists():
        raise ConfigError(f"config file not found: {p}")
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"invalid JSON in {p}: {exc}") from None
    else:
        data = _load_toml(text)
    return config_from_dict(data, base_dir=p.resolve().parent)
