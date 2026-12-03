"""Tests for toolairlock.govern: tiers, scan, register, live checks, report, scaffolding, CLI."""

from __future__ import annotations

import argparse
import datetime as dt
import io
import json
import shutil
import textwrap
from pathlib import Path
from typing import Any

import pytest

yaml = pytest.importorskip("yaml")

from toolairlock.govern import (  # noqa: E402
    CONTROLS,
    LiveConfig,
    RegisterError,
    Status,
    Tier,
    approve,
    baseline,
    classify,
    evaluate,
    is_pinned,
    load,
    scan_repo,
)
from toolairlock.govern import cli as gcli  # noqa: E402
from toolairlock.govern.catalog import CONTROLS_BY_ID, NIST_AI_RMF, OWASP_LLM_2025  # noqa: E402
from toolairlock.govern.live import LangfuseTracing, LiteLLMGateway, LiveError, urllib_get  # noqa: E402
from toolairlock.govern.model import Evidence, Severity  # noqa: E402
from toolairlock.govern.register import parse  # noqa: E402
from toolairlock.govern.scaffold import STACK_FILES, init, key_env_for, keyspec, render, stack  # noqa: E402
from toolairlock.govern.scan import guess_effect  # noqa: E402
from toolairlock.govern.testing import FakeStack, FakeState, governed_state, make_calls  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "governance"
MODEL = "gpt-4o-mini-2024-07-18"


def write(root: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(body), encoding="utf-8")
    return root


@pytest.fixture()
def example(tmp_path: Path) -> Path:
    dst = tmp_path / "ex"
    shutil.copytree(EXAMPLE, dst, ignore=shutil.ignore_patterns("__pycache__"))
    return dst / "ai-register.yaml"


def run_cli(*argv: str) -> tuple[int, str]:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    gcli.add_parser(sub)
    args = parser.parse_args(["govern", *argv])
    out = io.StringIO()
    return gcli.run(args, out), out.getvalue()


# --- catalog and model ---------------------------------------------------------------------------


def test_catalog_is_consistent() -> None:
    assert len(CONTROLS) == len(CONTROLS_BY_ID)
    for c in CONTROLS:
        assert c.fix, c.id
        for ref in c.owasp:
            assert ref in OWASP_LLM_2025, (c.id, ref)
        for ref in c.nist:
            assert ref in NIST_AI_RMF, (c.id, ref)
    assert len(baseline(Tier.A)) < len(baseline(Tier.B)) < len(baseline(Tier.C)) < len(baseline(Tier.D))
    assert not any(c.id.startswith("RAG") for c in baseline(Tier.B))
    assert Tier.parse("d") is Tier.D and Tier.D.includes(Tier.B) and not Tier.B.includes(Tier.C)
    assert Severity.CRITICAL.weight > Severity.MEDIUM.weight
    assert {e.value for e in Evidence} == {"live", "static", "register"}


@pytest.mark.parametrize(
    ("model", "pinned"),
    [
        (MODEL, True),
        ("claude-haiku-4-5-20251001", True),
        ("gpt-4o", False),
        ("claude-3-5-sonnet-latest", False),
        ("llama3.1:8b-v1.2", True),
    ],
)
def test_is_pinned(model: str, pinned: bool) -> None:
    assert is_pinned(model) is pinned


def test_guess_effect() -> None:
    assert guess_effect("search_orders") == "read"
    assert guess_effect("send_email") != "read"
    assert guess_effect("delete_user") != "read"


# --- scan and classify ---------------------------------------------------------------------------


def test_classify_tiers(tmp_path: Path) -> None:
    a = write(tmp_path / "a", {"app.py": "import flask\n"})
    b = write(tmp_path / "b", {"app.py": "from openai import OpenAI\nc = OpenAI()\n"})
    c = write(tmp_path / "c", {"app.py": "import chromadb\nfrom openai import OpenAI\n"})
    d = write(
        tmp_path / "d",
        {
            "app.py": """
        from openai import OpenAI
        tools = [{"type": "function", "function": {"name": "delete_ticket"}}]
    """
        },
    )
    js = write(
        tmp_path / "js", {"index.ts": "import Anthropic from '@anthropic-ai/sdk';\nconst c = new Anthropic();\n"}
    )
    assert classify(a).tier is Tier.A
    assert classify(b).tier is Tier.B
    assert classify(c).tier is Tier.C
    assert classify(d).tier is Tier.D
    assert classify(js).tier is Tier.B
    assert classify(d).to_dict()["tier"] == "D"


def test_scan_finds_gaps_and_guards(tmp_path: Path) -> None:
    root = write(
        tmp_path / "r",
        {
            "app.py": """
            from openai import OpenAI
            from toolairlock import Airlock, Effect
            airlock = Airlock()
            raw = OpenAI(base_url="https://api.openai.com/v1")
            KEY = "sk-proj-abcdefghijklmnopqrstuvwxyz123456"

            @airlock.tool(effect=Effect.EXTERNAL)
            def send_email(to: str) -> None: ...

            def tool_lookup(): ...
        """,
            "tests/test_x.py": "from openai import OpenAI\n",
            ".github/workflows/ci.yml": "jobs:\n  e:\n    steps:\n      - run: npx promptfoo eval\n",
            "evals/promptfooconfig.yaml": "tests:\n  - description: prompt injection attempt\n",
        },
    )
    res = scan_repo(root)
    assert res.llm_sdks and res.provider_urls and res.secrets and res.airlock
    assert res.ci_files and res.ci_eval_refs and res.eval_files
    assert res.eval_mentions(("injection",))
    tools = res.merged_tools()
    assert tools["send_email"].gated
    assert not any("tests/" in h.file for h in res.llm_sdks)


# --- register ------------------------------------------------------------------------------------


def test_register_load_and_errors(example: Path, tmp_path: Path) -> None:
    reg = load(example)
    app = reg.app("support-desk")
    assert app.tier is Tier.D and app.tool("issue_refund") is not None and app.tool("nope") is None
    assert reg.repo_path(app).is_dir()
    with pytest.raises(RegisterError):
        reg.app("missing")
    with pytest.raises(RegisterError):
        load(tmp_path / "missing.yaml")
    with pytest.raises(RegisterError):
        parse({"apps": [{"tier": "B"}]}, tmp_path / "x.yaml")
    with pytest.raises(RegisterError):
        parse({"apps": [{"name": "x", "owner": "o", "tier": "Z"}]}, tmp_path / "x.yaml")
    with pytest.raises(RegisterError):
        parse({"apps": "nope"}, tmp_path / "x.yaml")


def test_approval_binds_to_entry_digest(example: Path) -> None:
    before = load(example).app("support-desk").digest()
    ap = approve(example, "support-desk", "Mansi", on=dt.date(2026, 12, 1))
    app = load(example).app("support-desk")
    assert ap.digest == before == app.digest()
    assert app.approval is not None and app.approval.reviewer == "Mansi"
    data = yaml.safe_load(example.read_text())
    data["apps"][1]["models"].append("gpt-4.1-2025-04-14")
    example.write_text(yaml.safe_dump(data))
    assert load(example).app("support-desk").digest() != ap.digest
    approve(example, "support-desk", "Eidaan")  # recorded, but the check refuses self-approval
    s = statuses(evaluate(example, "support-desk", offline=True))
    assert s["INV-03"] is Status.PASS and s["INV-04"] is Status.FAIL
    with pytest.raises(RegisterError):
        approve(example, "support-desk", " ")


# --- live evidence -------------------------------------------------------------------------------


def test_fake_stack_and_clients() -> None:
    state = governed_state("support-desk", MODEL, n_calls=30)
    with FakeStack(state) as url:
        gw = LiteLLMGateway(url, state.key).collect(window_days=7)
        assert gw.reachable and gw.key_info and gw.key_info["key_alias"] == "support-desk"
        assert len(gw.calls) == 30 and gw.guardrails
        tr = LangfuseTracing(url, state.public_key, state.secret_key).collect("app:support-desk", window_days=7)
        assert tr.reachable and tr.traces_total == 30
        bad = LiteLLMGateway(url, "sk-wrong").collect(window_days=7)
        assert bad.reachable and bad.key_error and bad.calls_error and not bad.calls
        assert LangfuseTracing(url, "pk", "wrong").collect("app:x", window_days=7).traces_error
        assert LiteLLMGateway(url, "").collect(window_days=7).key_error == "no gateway key for this app"
    down = LiteLLMGateway("http://127.0.0.1:9", "k", timeout=2).collect(window_days=7)
    assert not down.reachable and down.error
    with pytest.raises(LiveError):
        urllib_get("file:///etc/passwd", {}, 1.0)


def test_paged_spend_logs() -> None:
    state = governed_state("app", MODEL, n_calls=1500)
    with FakeStack(state) as url:
        gw = LiteLLMGateway(url, state.key).collect(window_days=7, max_calls=1200)
    assert len(gw.calls) == 1200


def test_make_calls_untagged() -> None:
    rows = make_calls("x", 3, MODEL, tagged=False)
    assert len(rows) == 3 and rows[0]["request_tags"] == []


# --- checks end to end ---------------------------------------------------------------------------


def statuses(rep: Any) -> dict[str, Status]:
    return {r.control.id: r.status for r in rep.results}


def test_governed_app_scores_full_marks(example: Path) -> None:
    approve(example, "support-desk", "Mansi")
    state = governed_state("support-desk", MODEL)
    with FakeStack(state) as url:
        rep = evaluate(
            example, "support-desk", live=LiveConfig(url, state.key, url, state.public_key, state.secret_key)
        )
    assert rep.verdict == "governed" and rep.score == 100, rep.to_markdown()
    md = rep.to_markdown()
    assert "Not applicable (agent does no retrieval): RAG-01, RAG-02, RAG-03." in md
    assert "LLM06" in md and "MEASURE 2.7" in md
    d = rep.to_dict()
    assert d["verdict"] == "governed" and d["owasp_llm_2025"] and d["nist_ai_rmf"]
    json.dumps(d)


def test_legacy_app_is_ungoverned(example: Path) -> None:
    rep = evaluate(example, "support-desk-legacy", offline=True)
    s = statuses(rep)
    assert rep.verdict == "ungoverned" and rep.tier is Tier.D
    assert s["INV-02"] is Status.FAIL and s["GW-01"] is Status.FAIL and s["AGT-02"] is Status.FAIL
    assert s["GW-04"] is Status.UNVERIFIED
    assert "Fix first" in rep.to_markdown()


def test_live_drift_is_caught(example: Path) -> None:
    approve(example, "support-desk", "Mansi")
    state = governed_state("support-desk", MODEL, n_calls=40)
    state.calls += make_calls("support-desk", 40, "gpt-4o", tagged=False)  # unapproved model, untagged
    state.key_info.pop("max_budget")
    state.guardrails = []
    state.traces_by_tag = {"app:support-desk": 4}
    with FakeStack(state) as url:
        rep = evaluate(
            example, "support-desk", live=LiveConfig(url, state.key, url, state.public_key, state.secret_key)
        )
    s = statuses(rep)
    assert s["GW-02"] is not Status.PASS  # budget
    assert s["GW-05"] is not Status.PASS  # models outside the register
    assert s["GW-06"] is not Status.PASS  # tags
    assert s["OBS-02"] is not Status.PASS  # trace coverage
    assert rep.verdict != "governed"


def test_refused_calls_prove_the_allowlist(example: Path) -> None:
    approve(example, "support-desk", "Mansi")
    state = governed_state("support-desk", MODEL, n_calls=20)
    state.calls += make_calls("support-desk", 2, "gpt-4o", tagged=False, refused=True)
    with FakeStack(state) as url:
        rep = evaluate(
            example, "support-desk", live=LiveConfig(url, state.key, url, state.public_key, state.secret_key)
        )
    by_id = {r.control.id: r for r in rep.results}
    for cid in ("GW-03", "GW-04", "GW-05", "GW-06"):
        assert by_id[cid].status is Status.PASS, (cid, by_id[cid].summary)
    assert any("refused" in e for e in by_id["GW-05"].evidence)
    assert "20 call(s) served" in by_id["GW-04"].summary


def test_unreachable_gateway_is_unverified(example: Path) -> None:
    approve(example, "support-desk", "Mansi")
    rep = evaluate(example, "support-desk", live=LiveConfig("http://127.0.0.1:9", "k", None, None, None))
    assert statuses(rep)["GW-04"] is Status.UNVERIFIED
    assert any("unreachable" in r.summary or "gateway" in r.summary for r in rep.results if r.control.id == "GW-04")


def test_stale_approval_and_audit_log(example: Path, tmp_path: Path) -> None:
    from toolairlock import Airlock, Effect, JSONLAuditLog

    log = tmp_path / "audit.jsonl"
    air = Airlock(audit=JSONLAuditLog(log))

    @air.tool(effect=Effect.READ)
    def ping() -> str:
        return "pong"

    air.call("ping", {}, actor="t")
    approve(example, "support-desk", "Mansi", on=dt.date(2020, 1, 1))
    rep = evaluate(example, "support-desk", offline=True, audit_log=log)
    s = statuses(rep)
    assert s["INV-03"] is Status.FAIL  # older than approval_max_age_days
    assert s["AGT-03"] is Status.PASS
    rec = json.loads(log.read_text().splitlines()[0])
    rec["actor"] = "mallory"
    log.write_text(json.dumps(rec) + "\n")
    assert statuses(evaluate(example, "support-desk", offline=True, audit_log=log))["AGT-03"] is Status.FAIL


def test_live_config_from_env(example: Path) -> None:
    reg = load(example)
    cfg = LiveConfig.from_env(
        reg,
        "K",
        {
            "K": "sk",
            "LLM_GATEWAY_URL": "http://gw",
            "LANGFUSE_HOST": "http://lf",
            "LANGFUSE_PUBLIC_KEY": "pk",
            "LANGFUSE_SECRET_KEY": "sk2",
        },
    )
    assert (cfg.gateway_url, cfg.gateway_key, cfg.tracing_url) == ("http://gw", "sk", "http://lf")


# --- scaffolding ---------------------------------------------------------------------------------


def test_render_and_key_env() -> None:
    text = render(
        "env.example.tmpl", app="demo", key_env="DEMO_LLM_KEY", gateway_url="http://gw", tracing_url="http://lf"
    )
    assert "DEMO_LLM_KEY" in text and "{{ app }}" not in text
    assert key_env_for("support-desk") == "SUPPORT_DESK_LLM_KEY"


def test_init_scaffolds_and_checks(tmp_path: Path) -> None:
    repo = tmp_path / "bot"
    shutil.copytree(EXAMPLE / "support_desk_before", repo)
    res = init(repo, app="bot", owner="Eidaan", ci="both", use_cases=["reply-draft"])
    assert res.app.tier is Tier.D and res.classification.tier is Tier.D
    names = {p.relative_to(repo).as_posix() for p in res.written}
    for f in (
        "governance/llm.py",
        "governance/pii_guard.py",
        "governance/action_guard.py",
        "evals/promptfooconfig.yaml",
        "evals/redteam.yaml",
        ".github/workflows/ai-governance.yml",
        ".gitlab/ai-governance.gitlab-ci.yml",
        ".env.example",
    ):
        assert f in names, f
    for p in res.written:
        if p.suffix == ".py":
            compile(p.read_text(), str(p), "exec")
        if p.suffix in (".yaml", ".yml"):
            yaml.safe_load(p.read_text())
    assert res.register.exists()
    with pytest.raises(RegisterError):
        init(repo, app="bot", owner="Eidaan")  # already registered
    second = init(repo, app="bot-two", owner="Eidaan")
    assert not second.written and second.skipped
    lowered = init(repo, app="bot", owner="Eidaan", tier="B", force=True)
    assert lowered.app.tier is Tier.D  # never below what the code does
    assert len(load(res.register).apps) == 2


def test_init_rag_tier(tmp_path: Path) -> None:
    repo = write(tmp_path / "rag", {"app.py": "import chromadb\nfrom openai import OpenAI\n"})
    res = init(repo, app="kb", owner="Eidaan", ci="none")
    assert res.app.tier is Tier.C and res.app.knowledge_sources
    assert (
        "context-relevance" in (repo / "evals" / "promptfooconfig.yaml").read_text()
        or "context" in (repo / "evals" / "promptfooconfig.yaml").read_text()
    )
    assert not (repo / "governance" / "action_guard.py").exists()


def test_stack_and_keyspec(example: Path, tmp_path: Path) -> None:
    written = stack(tmp_path / "deploy")
    assert {p.name for p in written} >= {"docker-compose.yml", "litellm-config.yaml"}
    assert stack(tmp_path / "deploy") == []
    spec = keyspec(example, "support-desk")
    assert spec["key_alias"] == "support-desk" and spec["models"] == [MODEL]
    assert "app:support-desk" in spec["metadata"]["tags"]


def test_repo_deploy_matches_templates() -> None:
    deploy = ROOT / "deploy"
    if not deploy.exists():
        pytest.skip("no deploy/ in this checkout")
    from importlib import resources

    tpl = resources.files("toolairlock.govern") / "templates" / "stack"
    for src, name in STACK_FILES.items():
        assert (deploy / name).read_text() == (tpl / src).read_text(), name


# --- CLI -----------------------------------------------------------------------------------------


def test_cli_flow(example: Path, tmp_path: Path) -> None:
    code, out = run_cli("classify", str(example.parent / "support_desk_before"))
    assert code == 0 and "Tier D" in out
    code, out = run_cli("classify", str(example.parent / "support_desk_after"), "--json")
    assert json.loads(out)["tier"] == "D"
    code, out = run_cli("controls", "--tier", "B")
    assert code == 0 and "GW-01" in out and "RAG-01" not in out
    code, out = run_cli("controls", "--json")
    assert len(json.loads(out)) == len(baseline(Tier.D))
    code, out = run_cli("approve", "--app", "support-desk", "--reviewer", "Mansi", "--register", str(example))
    assert code == 0 and "Mansi" in out
    code, out = run_cli(
        "check", "--app", "support-desk-legacy", "--register", str(example), "--offline", "--fail-under", "50"
    )
    assert code == 1 and "INV-02" in out
    report = tmp_path / "r.json"
    code, out = run_cli(
        "check",
        "--app",
        "support-desk",
        "--register",
        str(example),
        "--offline",
        "--format",
        "json",
        "--out",
        str(report),
    )
    assert code == 0 and json.loads(report.read_text())["app"] == "support-desk"
    code, _ = run_cli("check", "--app", "support-desk", "--register", str(example), "--offline", "--strict")
    assert code == 1
    code, out = run_cli("keyspec", "--app", "support-desk", "--register", str(example))
    assert json.loads(out)["key_alias"] == "support-desk"
    code, out = run_cli("stack", "--out", str(tmp_path / "d"))
    assert "docker-compose.yml" in out
    code, out = run_cli("stack", "--out", str(tmp_path / "d"))
    assert "nothing written" in out
    code, _ = run_cli("check", "--app", "nope", "--register", str(example), "--offline")
    assert code == 2


def test_cli_check_live(example: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run_cli("approve", "--app", "support-desk", "--reviewer", "Mansi", "--register", str(example))
    state = governed_state("support-desk", MODEL)
    with FakeStack(state) as url:
        monkeypatch.setenv("SUPPORT_DESK_LLM_KEY", state.key)
        monkeypatch.setenv("LANGFUSE_PUBLIC_KEY", state.public_key)
        monkeypatch.setenv("LANGFUSE_SECRET_KEY", state.secret_key)
        code, out = run_cli(
            "check",
            "--app",
            "support-desk",
            "--register",
            str(example),
            "--gateway-url",
            url,
            "--tracing-url",
            url,
            "--strict",
        )
    assert code == 0 and "100/100" in out


def test_cli_init(tmp_path: Path) -> None:
    repo = tmp_path / "bot"
    shutil.copytree(EXAMPLE / "support_desk_before", repo)
    code, out = run_cli("init", str(repo), "--app", "bot", "--owner", "Eidaan", "--ci", "gitlab")
    assert code == 0 and "wrote" in out and (repo / ".gitlab" / "ai-governance.gitlab-ci.yml").exists()
    code, _ = run_cli("init", str(repo), "--app", "bot", "--owner", "Eidaan", "--ci", "gitlab")
    assert code == 2
    code, out = run_cli("init", str(repo), "--app", "bot-two", "--owner", "Eidaan", "--ci", "gitlab")
    assert code == 0 and "kept" in out


def test_main_entrypoint(example: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from toolairlock.__main__ import main

    assert main(["govern", "controls", "--tier", "A"]) == 0
    assert "INV-01" in capsys.readouterr().out


def test_walkthrough_runs() -> None:
    import runpy

    mod = runpy.run_path(str(EXAMPLE / "walkthrough.py"))
    assert mod["main"]([]) == 0


def test_fake_state_defaults() -> None:
    assert FakeState().key.startswith("sk-")


def test_scan_gateway_config_js_and_frameworks(tmp_path: Path) -> None:
    root = write(
        tmp_path / "r",
        {
            "gateway/config.yaml": """
            guardrails:
              - guardrail_name: pii-in
                litellm_params: {guardrail: presidio, mode: [pre_call]}
              - guardrail_name: out-scan
                litellm_params: {guardrail: custom, mode: post_call}
              - not-a-dict
            litellm_settings:
              success_callback: ["langfuse"]
        """,
            "web/agent.ts": """
            import OpenAI from 'openai';
            import { Pinecone } from '@pinecone-database/pinecone';
            import { Langfuse } from 'langfuse';
            const a = new OpenAI({ baseURL: process.env.LLM_GATEWAY_URL });
            const b = new OpenAI();
            const t = tool({ name: 'cancel_order' });
        """,
            "kb.py": """
            from langchain_core.tools import StructuredTool
            from langfuse import observe
            import chromadb
            t = StructuredTool.from_function(func=len, name="count_words")
            col = chromadb.Client().get_collection("docs")
            col.query(query_texts=["x"])
            airlock.register(do_payout, effect=Effect.EXTERNAL)
        """,
            "broken.py": "def (:\n",
            "bad.yaml": "guardrails: [unclosed\n",
        },
    )
    res = scan_repo(root)
    assert any("pii-in" in h.detail for h in res.pii_guard)
    assert any("out-scan" in h.detail for h in res.output_guard)
    assert res.tracing and res.vector_stores and res.retrieval
    assert res.gateway_clients and res.bare_clients
    names = set(res.merged_tools())
    assert {"count_words", "do_payout"} <= names
    assert res.merged_tools()["do_payout"].gated
    assert classify(root).tier is Tier.D
