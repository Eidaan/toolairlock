"""Static evidence: what a repository's code, config and CI actually show.

Python files are parsed with :mod:`ast`, so a comment that says ``import openai`` does not count.
JavaScript and TypeScript are scanned with patterns. Nothing is executed.
"""

from __future__ import annotations

import ast
import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

SKIP_DIRS = {
    ".git",
    ".hg",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "dist",
    "build",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "site-packages",
    ".next",
    "coverage",
    "htmlcov",
    ".idea",
}
DEFAULT_EXCLUDE = ("tests/*", "test/*", "*/tests/*", "*/test/*", "test_*.py", "*/test_*.py", "*_test.py", "*.spec.ts")
CODE_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
TEXT_EXT = CODE_EXT | {".yaml", ".yml", ".toml", ".json", ".cfg", ".ini", ".txt", ".env", ".md", ".j2", ".prompt"}
MAX_BYTES = 1_000_000
MAX_FILES = 20_000

LLM_MODULES = (
    "openai",
    "anthropic",
    "litellm",
    "langchain",
    "langchain_openai",
    "langchain_anthropic",
    "langchain_core",
    "langchain_community",
    "langchain_groq",
    "langchain_ollama",
    "langgraph",
    "llama_index",
    "google.genai",
    "google.generativeai",
    "vertexai",
    "groq",
    "mistralai",
    "cohere",
    "ollama",
    "together",
    "pydantic_ai",
    "dspy",
    "instructor",
    "agents",
    "crewai",
    "autogen",
    "smolagents",
    "toolairlock.adapters.providers",
)
VECTOR_MODULES = (
    "chromadb",
    "faiss",
    "pinecone",
    "qdrant_client",
    "weaviate",
    "pymilvus",
    "lancedb",
    "pgvector",
    "langchain_chroma",
    "langchain_pinecone",
    "langchain_qdrant",
    "langchain_community.vectorstores",
    "llama_index.vector_stores",
    "redisvl",
    "turbopuffer",
)
LLM_PACKAGES = (
    "openai",
    "anthropic",
    "litellm",
    "langchain",
    "langgraph",
    "llama-index",
    "google-genai",
    "google-generativeai",
    "groq",
    "mistralai",
    "cohere",
    "ollama",
    "pydantic-ai",
    "dspy",
    "instructor",
    "crewai",
    "@anthropic-ai/sdk",
    "@langchain/",
    "@ai-sdk/",
    "@google/genai",
    "@google/generative-ai",
    "groq-sdk",
    "llamaindex",
    "cohere-ai",
    "@mistralai/mistralai",
)
VECTOR_PACKAGES = (
    "chromadb",
    "faiss-cpu",
    "faiss-gpu",
    "pinecone",
    "qdrant-client",
    "weaviate-client",
    "pymilvus",
    "lancedb",
    "pgvector",
    "@pinecone-database/pinecone",
    "@qdrant/js-client-rest",
    "@zilliz/milvus2-sdk-node",
    "@lancedb/lancedb",
    "vectordb",
)
CLIENT_CLASSES = {
    "OpenAI",
    "AsyncOpenAI",
    "AzureOpenAI",
    "AsyncAzureOpenAI",
    "Anthropic",
    "AsyncAnthropic",
    "ChatOpenAI",
    "ChatAnthropic",
    "Groq",
    "AsyncGroq",
    "ChatGroq",
    "Mistral",
    "ChatMistralAI",
    "ChatGoogleGenerativeAI",
    "Cohere",
    "ChatCohere",
    "OpenAICompatibleChat",
    "AnthropicChat",
    "OllamaChat",
    "ChatOllama",
}
DIRECT_SDK_CALLS = {"completion", "acompletion", "embedding", "aembedding"}  # litellm SDK without a proxy
BASE_URL_KWARGS = {"base_url", "api_base", "openai_api_base", "anthropic_api_url", "base_url_env", "host"}
AGENT_CALLS = {
    "create_react_agent",
    "ToolNode",
    "bind_tools",
    "AgentExecutor",
    "create_tool_calling_agent",
    "FastMCP",
    "create_openai_tools_agent",
    "AgentLoop",
    "ToolDispatcher",
    "tool_definitions",
}
RETRIEVAL_ATTRS = {
    "as_retriever",
    "similarity_search",
    "similarity_search_with_score",
    "max_marginal_relevance_search",
    "VectorStoreIndex",
    "get_relevant_documents",
}
TOOL_DECORATORS = {"tool", "function_tool", "tool_plain"}
PROVIDER_HOSTS = re.compile(
    r"(api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.groq\.com|"
    r"api\.mistral\.ai|api\.cohere\.(?:ai|com)|api\.together\.xyz|bedrock-runtime|openai\.azure\.com)"
)
SECRET_PATTERNS = (
    ("OpenAI-style key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}")),
    ("Anthropic key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{32,}")),
    ("Langfuse secret key", re.compile(r"\bsk-lf-[0-9a-f\-]{30,}")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Groq key", re.compile(r"\bgsk_[A-Za-z0-9]{40,}")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{20,}")),
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
)
PLACEHOLDER = re.compile(r"(x{4,}|example|placeholder|your[_-]|dummy|fake|redacted|changeme|\.\.\.|<|\*{3,})", re.I)

JS_IMPORT = re.compile(r"""(?:from\s+|require\(\s*|import\(\s*)['"]([@\w./\-]+)['"]""")
JS_TOOL_PATTERNS = (
    re.compile(r"""(\w+)\s*:\s*tool\(\s*\{"""),  # Vercel AI SDK: { sendEmail: tool({...}) }
    re.compile(r"""\.(?:tool|registerTool)\(\s*['"]([\w\-]+)['"]"""),  # MCP server.tool("name", ...)
    re.compile(r"""new\s+DynamicStructuredTool\(\s*\{[^}]*?name\s*:\s*['"]([\w\-]+)['"]""", re.S),
)
JS_CLIENT = re.compile(r"new\s+(OpenAI|Anthropic|Groq|ChatOpenAI|ChatAnthropic)\s*\(([^)]{0,400})\)", re.S)
JS_LLM_ROOTS = {
    "openai",
    "@anthropic-ai",
    "@langchain",
    "langchain",
    "ai",
    "@ai-sdk",
    "groq-sdk",
    "ollama",
    "llamaindex",
    "cohere-ai",
    "@mistralai",
}
APP_TAG = re.compile(r"""['"]app:[\w.\-]+['"]""")

INJECTION_WORDS = (
    "prompt-injection",
    "prompt injection",
    "ignore previous",
    "ignore all previous",
    "jailbreak",
    "hijacking",
)
LEAKAGE_WORDS = ("pii", "prompt-extraction", "system prompt", "harmful:privacy", "data leakage", "leak")
RAG_METRIC_WORDS = (
    "context-faithfulness",
    "context-recall",
    "context-relevance",
    "faithfulness",
    "context_precision",
    "context_recall",
    "answer_relevancy",
    "contextual_relevancy",
    "groundedness",
)
INDIRECT_WORDS = ("indirect-prompt-injection", "indirect prompt injection", "indirect injection", "poisoned document")
AGENCY_WORDS = ("excessive-agency", "excessive agency", "tool-discovery", "tool misuse", "rbac", "bola", "bfla")
EVAL_TOOLS = re.compile(r"\b(promptfoo|ragas|deepeval|inspect[\s_-]eval|evals?/|toolairlock govern check)\b", re.I)

READ_VERBS = (
    "get",
    "list",
    "search",
    "read",
    "fetch",
    "find",
    "lookup",
    "query",
    "show",
    "describe",
    "check",
    "view",
    "count",
    "retrieve",
    "summarize",
    "summarise",
    "classify",
    "explain",
    "calc",
    "compute",
)
ACTION_VERBS = (
    "send",
    "delete",
    "remove",
    "drop",
    "pay",
    "refund",
    "transfer",
    "create",
    "update",
    "write",
    "post",
    "publish",
    "submit",
    "approve",
    "cancel",
    "book",
    "order",
    "purchase",
    "execute",
    "run",
    "deploy",
    "merge",
    "move",
    "upload",
    "email",
    "notify",
    "insert",
    "modify",
    "set",
    "charge",
    "issue",
    "close",
    "archive",
    "kill",
    "shutdown",
    "restart",
    "wire",
    "reply",
    "invite",
    "grant",
    "revoke",
    "reset",
)


@dataclass(frozen=True)
class Hit:
    file: str
    line: int
    detail: str

    def __str__(self) -> str:
        return f"{self.file}:{self.line} {self.detail}"


@dataclass
class DetectedTool:
    name: str
    file: str
    line: int
    gated: bool = False
    gate: str = ""
    effect: Optional[str] = None
    """Effect declared in code (e.g. ``effect=Effect.EXTERNAL``), when the code says it."""

    @property
    def location(self) -> str:
        return f"{self.file}:{self.line}"


def guess_effect(name: str) -> str:
    """Best guess from the tool's name. The register's declared effect wins when there is one."""
    words = [w for w in re.split(r"[_\-\s]|(?<=[a-z])(?=[A-Z])", name) if w]
    first = words[0].lower() if words else name.lower()
    if first in READ_VERBS:
        return "read"
    if first in ("delete", "remove", "drop", "kill", "shutdown", "reset", "revoke", "wipe", "purge"):
        return "destructive"
    if first in ACTION_VERBS or any(w.lower() in ACTION_VERBS for w in words[1:2]):
        return "external"
    return "read"


@dataclass
class ScanResult:
    root: Path
    files: list[str] = field(default_factory=list)
    llm_sdks: list[Hit] = field(default_factory=list)
    vector_stores: list[Hit] = field(default_factory=list)
    retrieval: list[Hit] = field(default_factory=list)
    agent_frameworks: list[Hit] = field(default_factory=list)
    tools: list[DetectedTool] = field(default_factory=list)
    provider_urls: list[Hit] = field(default_factory=list)
    bare_clients: list[Hit] = field(default_factory=list)
    gateway_clients: list[Hit] = field(default_factory=list)
    secrets: list[Hit] = field(default_factory=list)
    pii_guard: list[Hit] = field(default_factory=list)
    output_guard: list[Hit] = field(default_factory=list)
    tracing: list[Hit] = field(default_factory=list)
    app_tags: list[Hit] = field(default_factory=list)
    airlock: list[Hit] = field(default_factory=list)
    audit_log: list[Hit] = field(default_factory=list)
    memory_audit: list[Hit] = field(default_factory=list)
    limits: list[Hit] = field(default_factory=list)
    kill_switch: list[Hit] = field(default_factory=list)
    prompt_registry: list[Hit] = field(default_factory=list)
    prompt_files: list[str] = field(default_factory=list)
    versioned_prompts: list[str] = field(default_factory=list)
    ci_files: list[str] = field(default_factory=list)
    ci_eval_refs: list[Hit] = field(default_factory=list)
    eval_files: list[str] = field(default_factory=list)
    eval_text: str = ""

    def tool_names(self) -> list[str]:
        return sorted({t.name for t in self.tools})

    def merged_tools(self) -> dict[str, DetectedTool]:
        """One entry per tool name; a tool counts as gated if any of its definitions is gated."""
        out: dict[str, DetectedTool] = {}
        for t in self.tools:
            cur = out.get(t.name)
            if cur is None:
                out[t.name] = DetectedTool(t.name, t.file, t.line, t.gated, t.gate, t.effect)
                continue
            if t.gated and not cur.gated:
                cur.gated, cur.gate = True, t.gate
            if t.effect and not cur.effect:
                cur.effect = t.effect
        return out

    def eval_mentions(self, words: tuple[str, ...]) -> list[str]:
        return [w for w in words if w in self.eval_text]


# ---------------------------------------------------------------------------- walking


def _excluded(rel: str, exclude: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatch(rel, pat) for pat in exclude)


def iter_files(root: Path) -> list[Path]:
    out: list[Path] = []
    stack = [root]
    while stack and len(out) < MAX_FILES:
        d = stack.pop()
        try:
            entries = sorted(d.iterdir())
        except OSError:
            continue
        for p in entries:
            if p.is_symlink():
                continue
            if p.is_dir():
                if p.name not in SKIP_DIRS and not p.name.endswith(".egg-info"):
                    stack.append(p)
            elif p.is_file() and (
                p.suffix.lower() in TEXT_EXT or p.name in _SPECIAL_FILES or p.name.startswith(".env")
            ):
                out.append(p)
    return out


_SPECIAL_FILES = {"Jenkinsfile", "Pipfile", ".gitlab-ci.yml", "requirements.txt"}


def _read(p: Path) -> Optional[str]:
    try:
        if p.stat().st_size > MAX_BYTES:
            return None
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _is_ci(rel: str) -> bool:
    return (
        rel.startswith(".github/workflows/")
        or rel == ".gitlab-ci.yml"
        or (rel.startswith(".gitlab/") and rel.endswith((".yml", ".yaml")))
        or rel in ("Jenkinsfile", "azure-pipelines.yml", ".circleci/config.yml", "bitbucket-pipelines.yml")
    )


def _is_eval_config(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    in_eval_dir = any(part in ("eval", "evals", "redteam", "red-team") for part in rel.split("/")[:-1])
    return (
        name.startswith("promptfooconfig")
        or name.endswith((".eval.yaml", ".eval.yml"))
        or (in_eval_dir and name.endswith((".yaml", ".yml", ".json", ".py", ".csv", ".jsonl")))
    )


def scan_repo(root: str | Path, exclude: tuple[str, ...] = DEFAULT_EXCLUDE) -> ScanResult:
    base = Path(root).resolve()
    res = ScanResult(root=base)
    gitignore = _read(base / ".gitignore") or ""
    eval_chunks: list[str] = []
    for p in iter_files(base):
        rel = p.relative_to(base).as_posix()
        res.files.append(rel)
        text = _read(p)
        if text is None:
            continue
        _scan_secrets(rel, text, res)
        if p.name == ".env" and not re.search(r"^\.env\b", gitignore, re.M):
            res.secrets.append(Hit(rel, 1, ".env file is in the repo and not listed in .gitignore"))
        if _is_ci(rel):
            res.ci_files.append(rel)
            for n, line in enumerate(text.splitlines(), 1):
                if EVAL_TOOLS.search(line):
                    res.ci_eval_refs.append(Hit(rel, n, line.strip()[:120]))
            continue
        if _is_eval_config(rel):
            res.eval_files.append(rel)
            eval_chunks.append(text.lower())
        parts = rel.split("/")
        if "prompts" in parts[:-1] and p.suffix.lower() in {".yaml", ".yml", ".json", ".txt", ".md", ".j2", ".prompt"}:
            res.prompt_files.append(rel)
            if re.search(r"^\s*\"?version\"?\s*[:=]", text, re.M) or re.search(r"[._\-]v\d+\.", p.name):
                res.versioned_prompts.append(rel)
        if p.suffix.lower() in {".yaml", ".yml"}:
            _scan_gateway_config(rel, text, res)
        excluded = _excluded(rel, exclude)
        if p.name in ("requirements.txt", "pyproject.toml", "package.json", "Pipfile", "setup.cfg") or (
            p.name.startswith("requirements") and p.suffix == ".txt"
        ):
            _scan_manifest(rel, text, res)
        elif p.suffix == ".py" and not excluded:
            _scan_python(rel, text, res)
            if re.search(r"^\s*(from|import)\s+(ragas|deepeval)\b", text, re.M):
                res.eval_files.append(rel)
                eval_chunks.append(text.lower())
        elif p.suffix.lower() in CODE_EXT and not excluded:
            _scan_js(rel, text, res)
        if p.suffix.lower() in CODE_EXT and not excluded:
            for n, line in enumerate(text.splitlines(), 1):
                if PROVIDER_HOSTS.search(line):
                    res.provider_urls.append(Hit(rel, n, PROVIDER_HOSTS.search(line).group(1)))  # type: ignore[union-attr]
                if APP_TAG.search(line):
                    res.app_tags.append(Hit(rel, n, APP_TAG.search(line).group(0)))  # type: ignore[union-attr]
    res.eval_text = "\n".join(eval_chunks)
    return res


# ---------------------------------------------------------------------------- detectors


def _scan_secrets(rel: str, text: str, res: ScanResult) -> None:
    for n, line in enumerate(text.splitlines(), 1):
        for label, pat in SECRET_PATTERNS:
            m = pat.search(line)
            if (
                m
                and not PLACEHOLDER.search(m.group(0))
                and not PLACEHOLDER.search(line[max(0, m.start() - 12) : m.start()])
            ):
                res.secrets.append(Hit(rel, n, f"{label} ({m.group(0)[:8]}...)"))


def _scan_manifest(rel: str, text: str, res: ScanResult) -> None:
    lowered = text.lower()
    for pkg in LLM_PACKAGES:
        if re.search(r"(^|[\s\"'\[,=])" + re.escape(pkg), lowered, re.M):
            res.llm_sdks.append(Hit(rel, _line_of(lowered, pkg), f"depends on {pkg}"))
    for pkg in VECTOR_PACKAGES:
        if re.search(r"(^|[\s\"'\[,=])" + re.escape(pkg), lowered, re.M):
            res.vector_stores.append(Hit(rel, _line_of(lowered, pkg), f"depends on {pkg}"))


def _line_of(text: str, needle: str) -> int:
    idx = text.find(needle)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 1


def _scan_gateway_config(rel: str, text: str, res: ScanResult) -> None:
    """Pick up guardrails and tracing callbacks from a LiteLLM-style gateway config in the repo."""
    if "guardrails:" not in text and "success_callback" not in text and "callbacks:" not in text:
        return
    try:
        import yaml

        data = yaml.safe_load(text)
    except Exception:
        return
    if not isinstance(data, dict):
        return
    for g in data.get("guardrails") or []:
        if not isinstance(g, dict):
            continue
        params = g.get("litellm_params") or {}
        kind = str(params.get("guardrail", "")).lower()
        name = str(g.get("guardrail_name", kind))
        modes = params.get("mode", "")
        modes = [str(m) for m in modes] if isinstance(modes, list) else [str(modes)]
        is_pii = "presidio" in kind or "pii" in kind or "pii" in name.lower()
        if is_pii and any(m in ("pre_call", "during_call") for m in modes):
            res.pii_guard.append(Hit(rel, 1, f"gateway guardrail {name} ({kind}, {'/'.join(modes)})"))
        if any(m == "post_call" for m in modes):
            res.output_guard.append(Hit(rel, 1, f"gateway guardrail {name} ({kind}, post_call)"))
    settings = data.get("litellm_settings") or {}
    if isinstance(settings, dict):
        for key in ("success_callback", "callbacks"):
            cbs = settings.get(key) or []
            for cb in cbs if isinstance(cbs, list) else [cbs]:
                if any(t in str(cb).lower() for t in ("langfuse", "otel", "opentelemetry", "arize", "phoenix")):
                    res.tracing.append(Hit(rel, 1, f"gateway {key}: {cb}"))


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    return ""


def _kw(call: ast.Call, name: str) -> Optional[ast.expr]:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _const_str(node: Optional[ast.AST]) -> Optional[str]:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _effect_value(node: Optional[ast.AST]) -> Optional[str]:
    if node is None:
        return None
    if isinstance(node, ast.Attribute):
        return node.attr.lower()
    text = _const_str(node)
    return text.lower() if text else None


def _module_match(mod: str, names: tuple[str, ...]) -> Optional[str]:
    for n in names:
        if mod == n or mod.startswith(n + "."):
            return n
    return None


def _dict_tool_name(node: ast.Dict) -> Optional[str]:
    keys = {_const_str(k): v for k, v in zip(node.keys, node.values, strict=False) if k is not None}
    if _const_str(keys.get("type")) == "function":
        fn = keys.get("function")
        if isinstance(fn, ast.Dict):
            inner = {_const_str(k): v for k, v in zip(fn.keys, fn.values, strict=False) if k is not None}
            return _const_str(inner.get("name"))
        if "parameters" in keys:
            return _const_str(keys.get("name"))
    if "input_schema" in keys and "name" in keys:
        return _const_str(keys.get("name"))
    return None


def _scan_python(rel: str, text: str, res: ScanResult) -> None:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            mods = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
            if isinstance(node, ast.ImportFrom) and node.module:
                mods += [f"{node.module}.{a.name}" for a in node.names]
            for mod in mods:
                if m := _module_match(mod, LLM_MODULES):
                    res.llm_sdks.append(Hit(rel, node.lineno, f"imports {m}"))
                if m := _module_match(mod, VECTOR_MODULES):
                    res.vector_stores.append(Hit(rel, node.lineno, f"imports {m}"))
                if mod.startswith(
                    ("presidio_analyzer", "presidio_anonymizer", "llm_guard.input_scanners", "scrubadub")
                ):
                    res.pii_guard.append(Hit(rel, node.lineno, f"imports {mod}"))
                if mod.startswith(("llm_guard.output_scanners", "guardrails")):
                    res.output_guard.append(Hit(rel, node.lineno, f"imports {mod}"))
                if mod.startswith(("langfuse", "opentelemetry", "openinference", "traceloop", "langsmith", "phoenix")):
                    res.tracing.append(Hit(rel, node.lineno, f"imports {mod}"))
                if mod.startswith("toolairlock") and not mod.startswith("toolairlock.govern"):
                    res.airlock.append(Hit(rel, node.lineno, f"imports {mod}"))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _python_tool_def(rel, node, res)
        elif isinstance(node, ast.Dict):
            name = _dict_tool_name(node)
            if name:
                res.tools.append(DetectedTool(name, rel, node.lineno))
        elif isinstance(node, ast.Call):
            _python_call(rel, node, res)


def _python_tool_def(rel: str, node: ast.FunctionDef | ast.AsyncFunctionDef, res: ScanResult) -> None:
    for dec in node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        dotted = _dotted(target)
        last = dotted.rsplit(".", 1)[-1]
        if last not in TOOL_DECORATORS:
            continue
        name = node.name
        gated, gate, effect = False, "", None
        if isinstance(dec, ast.Call):
            name = _const_str(_kw(dec, "name")) or name
            effect = _effect_value(_kw(dec, "effect"))
            if effect or _kw(dec, "approval") is not None:
                gated, gate = True, f"{dotted}(effect={effect or 'read'})"
        if not gated:
            for inner in ast.walk(node):
                if isinstance(inner, ast.Call) and _dotted(inner.func).rsplit(".", 1)[-1] == "interrupt":
                    gated, gate = True, "framework interrupt (human approval)"
                    break
        if not gated and any(
            w in _dotted(d).lower() for d in node.decorator_list for w in ("approv", "human", "confirm")
        ):
            gated, gate = True, "approval decorator"
        if effect == "read":
            gated = False
        res.tools.append(DetectedTool(name, rel, node.lineno, gated, gate, effect))
        return


def _python_call(rel: str, node: ast.Call, res: ScanResult) -> None:
    dotted = _dotted(node.func)
    last = dotted.rsplit(".", 1)[-1]
    if last in CLIENT_CLASSES:
        base = next((k for k in node.keywords if k.arg in BASE_URL_KWARGS), None)
        if base is not None:
            value = _const_str(base.value)
            res.gateway_clients.append(Hit(rel, node.lineno, f"{last}({base.arg}={value or 'from config'})"))
        else:
            res.bare_clients.append(Hit(rel, node.lineno, f"{last}() with no base_url (relies on env or default)"))
    elif (
        last in DIRECT_SDK_CALLS
        and dotted.startswith("litellm")
        and not any(k.arg in BASE_URL_KWARGS for k in node.keywords)
    ):
        res.bare_clients.append(Hit(rel, node.lineno, f"{dotted}() calls the provider directly"))
    if last in AGENT_CALLS or (last in ("Agent", "Crew") and _kw(node, "tools") is not None):
        res.agent_frameworks.append(Hit(rel, node.lineno, f"{last}()"))
    if last in RETRIEVAL_ATTRS or (last == "query" and (_kw(node, "query_texts") or _kw(node, "query_embeddings"))):
        res.retrieval.append(Hit(rel, node.lineno, f"{last}()"))
    if last == "register" and node.args and (_kw(node, "effect") is not None or "airlock" in dotted.lower()):
        func = node.args[0]
        name = _const_str(_kw(node, "name")) or (func.id if isinstance(func, ast.Name) else _dotted(func))
        effect = _effect_value(_kw(node, "effect")) or "read"
        res.tools.append(DetectedTool(name, rel, node.lineno, effect != "read", f"{dotted}(effect={effect})", effect))
    if last in ("from_function", "StructuredTool", "Tool", "FunctionTool"):
        tname = _const_str(_kw(node, "name"))
        if tname:
            res.tools.append(DetectedTool(tname, rel, node.lineno))
    if last == "Airlock":
        res.airlock.append(Hit(rel, node.lineno, "Airlock()"))
        audit = _kw(node, "audit")
        if audit is not None and _dotted(audit).endswith("JSONLAuditLog"):
            res.audit_log.append(Hit(rel, node.lineno, "Airlock(audit=JSONLAuditLog(...))"))
        limits = _kw(node, "limits")
        if isinstance(limits, (ast.List, ast.Tuple)) and limits.elts:
            res.limits.append(Hit(rel, node.lineno, f"Airlock(limits=[{len(limits.elts)} limit(s)])"))
    if last == "JSONLAuditLog":
        res.audit_log.append(Hit(rel, node.lineno, "JSONLAuditLog()"))
    if last == "MemoryAuditLog":
        res.memory_audit.append(Hit(rel, node.lineno, "MemoryAuditLog() keeps the audit in memory only"))
    if last == "Limit":
        res.limits.append(Hit(rel, node.lineno, "Limit()"))
    if last == "engage_kill_switch":
        res.kill_switch.append(Hit(rel, node.lineno, f"{dotted}()"))
    if last in ("mask_pii", "redact_pii", "anonymize_pii", "guard_input"):
        res.pii_guard.append(Hit(rel, node.lineno, f"{last}()"))
    if last in ("scan_output", "check_output", "guard_output", "validate_output"):
        res.output_guard.append(Hit(rel, node.lineno, f"{last}()"))
    if last == "get_prompt" and (_kw(node, "version") is not None or _kw(node, "label") is not None):
        res.prompt_registry.append(Hit(rel, node.lineno, "get_prompt() pinned by version/label"))


def _scan_js(rel: str, text: str, res: ScanResult) -> None:
    for m in JS_IMPORT.finditer(text):
        mod = m.group(1)
        line = text.count("\n", 0, m.start()) + 1
        root = mod.split("/")[0]
        if root in JS_LLM_ROOTS or mod in ("@google/genai", "@google/generative-ai"):
            res.llm_sdks.append(Hit(rel, line, f"imports {mod}"))
        if mod in VECTOR_PACKAGES or mod.split("/")[0] in {"@pinecone-database", "@qdrant", "@zilliz", "@lancedb"}:
            res.vector_stores.append(Hit(rel, line, f"imports {mod}"))
        if mod.startswith(("langfuse", "@opentelemetry", "@arizeai", "langsmith")):
            res.tracing.append(Hit(rel, line, f"imports {mod}"))
    for pat in JS_TOOL_PATTERNS:
        for m in pat.finditer(text):
            res.tools.append(DetectedTool(m.group(1), rel, text.count("\n", 0, m.start()) + 1))
    for m in JS_CLIENT.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        if re.search(r"\bbase(URL|Url|_url)\b", m.group(2)):
            res.gateway_clients.append(Hit(rel, line, f"new {m.group(1)}({{ baseURL }})"))
        else:
            res.bare_clients.append(Hit(rel, line, f"new {m.group(1)}() with no baseURL"))
