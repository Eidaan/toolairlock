import importlib.util
from pathlib import Path


def test_offline_demo_runs_end_to_end(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("TOOLAIRLOCK_MODE", raising=False)
    path = Path(__file__).resolve().parents[1] / "examples" / "demo_agent.py"
    spec = importlib.util.spec_from_file_location("demo_agent", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.main(["--audit", str(tmp_path / "audit.jsonl")]) == 0
    out = capsys.readouterr().out
    assert "nothing else" in out and "hash chain: intact" in out
