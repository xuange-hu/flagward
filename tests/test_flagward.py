"""flagward tests: lifecycle rules, source references, dual-format consistency."""
from __future__ import annotations

import json
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from flagward import audit, passes, render_json, render_text  # noqa: E402


def setup(tmp_path: Path, flags: list[dict], source: str = 'if is_enabled("new_checkout"):\n    pass\n'):
    cfg = tmp_path / "flags.json"
    cfg.write_text(json.dumps({"flags": flags}), encoding="utf-8")
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    (src / "app.py").write_text(source, encoding="utf-8")
    return str(cfg), str(src)


def flag(name="new_checkout", **kwargs):
    base = dict(name=name, env="prod", enabled=True, rollout=100,
                created=date.today().isoformat(), owner="team", security=False)
    base.update(kwargs)
    return base


def test_clean_inventory(tmp_path):
    cfg, src = setup(tmp_path, [flag()])
    report = audit(cfg, src)
    assert not report.findings
    assert any("not proof of safety" in n for n in report.notes)


def test_orphan_flag(tmp_path):
    cfg, src = setup(tmp_path, [flag()], source="print('nothing')\n")
    report = audit(cfg, src)
    assert "FW001" in {f.rule for f in report.findings}


def test_undefined_flag(tmp_path):
    cfg, src = setup(tmp_path, [flag()], source='is_enabled("ghost_flag")\n')
    report = audit(cfg, src)
    assert "FW002" in {f.rule for f in report.findings}


def test_stale_flag(tmp_path):
    cfg, src = setup(tmp_path, [flag(created="2020-01-01")])
    report = audit(cfg, src, max_age_days=30)
    assert "FW003" in {f.rule for f in report.findings}


def test_security_partial_rollout(tmp_path):
    cfg, src = setup(tmp_path, [flag(security=True, rollout=20)])
    report = audit(cfg, src)
    assert "FW004" in {f.rule for f in report.findings}


def test_invalid_rollout(tmp_path):
    cfg, src = setup(tmp_path, [flag(rollout=150)])
    report = audit(cfg, src)
    assert "FW005" in {f.rule for f in report.findings}


def test_missing_owner(tmp_path):
    cfg, src = setup(tmp_path, [flag(owner="")])
    report = audit(cfg, src)
    assert "FW006" in {f.rule for f in report.findings}


def test_environment_divergence(tmp_path):
    cfg, src = setup(tmp_path, [flag(enabled=True), flag(env="stage", enabled=False)])
    report = audit(cfg, src)
    assert "FW007" in {f.rule for f in report.findings}


def test_text_json_and_gate(tmp_path):
    cfg, src = setup(tmp_path, [flag(security=True, rollout=20)])
    report = audit(cfg, src)
    payload = json.loads(render_json(report))
    assert [f["rule"] for f in payload["findings"]] == [f.rule for f in report.sorted()]
    assert all(f.rule in render_text(report) for f in report.findings)
    assert not passes(report, "critical")

def test_missing_input_exits_two(tmp_path):
    import importlib
    cli = importlib.import_module("flagward.__main__")
    assert cli.main(['--config', str(tmp_path / "missing-input"), '--src', str(tmp_path / "missing-input")]) == 2

def test_missing_source_tree_is_error(tmp_path):
    cfg = tmp_path / "flags.json"
    cfg.write_text('{"flags": []}', encoding="utf-8")
    report = audit(str(cfg), str(tmp_path / "no-src"))
    assert report.errors
