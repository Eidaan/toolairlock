# Contributing

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,mcp,langgraph]"
pytest --cov
ruff check . && ruff format --check . && mypy src
python examples/demo_agent.py
```

Rules of thumb:

- Every refusal is an `AirlockBlocked` subclass with a stable `code`.
- Fail closed: if a check can't run, the call doesn't run.
- New behaviour needs a test, and the demo must keep passing.
