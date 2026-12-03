"""Run a full governance check for one app: static scan, live reads, controls, report."""

from __future__ import annotations

import datetime as dt
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .checks import Context, run_checks
from .classify import classify_scan
from .live import LangfuseTracing, LiteLLMGateway, Transport, urllib_get
from .register import Register, load
from .report import Report
from .scan import DEFAULT_EXCLUDE, scan_repo

GATEWAY_URL_ENV = "LLM_GATEWAY_URL"
TRACING_URL_ENV = "LANGFUSE_HOST"


@dataclass
class LiveConfig:
    gateway_url: str = ""
    gateway_key: str = ""
    tracing_url: str = ""
    tracing_public_key: str = ""
    tracing_secret_key: str = ""

    @classmethod
    def from_env(cls, reg: Register, key_env: str, environ: Optional[dict[str, str]] = None) -> LiveConfig:
        env = os.environ if environ is None else environ
        return cls(
            gateway_url=env.get(GATEWAY_URL_ENV) or reg.gateway_url,
            gateway_key=env.get(key_env, "") if key_env else "",
            tracing_url=env.get(TRACING_URL_ENV) or env.get("LANGFUSE_BASE_URL") or reg.tracing_url,
            tracing_public_key=env.get("LANGFUSE_PUBLIC_KEY", ""),
            tracing_secret_key=env.get("LANGFUSE_SECRET_KEY", ""),
        )


def evaluate(
    register: str | Path | Register,
    app_name: str,
    *,
    offline: bool = False,
    live: Optional[LiveConfig] = None,
    audit_log: Optional[str | Path] = None,
    transport: Transport = urllib_get,
    today: Optional[dt.date] = None,
    now: Optional[dt.datetime] = None,
    exclude: tuple[str, ...] = DEFAULT_EXCLUDE,
) -> Report:
    reg = register if isinstance(register, Register) else load(register)
    app = reg.app(app_name)
    scan = scan_repo(reg.repo_path(app), exclude)
    classification = classify_scan(scan)
    gateway = tracing = None
    window = reg.policy.evidence_window_days
    if not offline:
        cfg = live or LiveConfig.from_env(reg, app.key_env)
        if cfg.gateway_url:
            gateway = LiteLLMGateway(cfg.gateway_url, cfg.gateway_key, transport).collect(window, now=now)
        if cfg.tracing_url:
            tracing = LangfuseTracing(
                cfg.tracing_url, cfg.tracing_public_key, cfg.tracing_secret_key, transport
            ).collect(f"app:{app.name}", window, now=now)
    ctx = Context(
        register=reg,
        app=app,
        scan=scan,
        classification=classification,
        gateway=gateway,
        tracing=tracing,
        today=today or dt.date.today(),
        audit_log=Path(audit_log) if audit_log else None,
    )
    return Report(
        app=app.name,
        owner=app.owner,
        declared_tier=app.tier,
        tier=ctx.tier,
        classification=classification,
        results=run_checks(ctx),
        offline=offline or (gateway is None and tracing is None),
    )
