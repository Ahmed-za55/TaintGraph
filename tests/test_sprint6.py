"""Tests for Sprint 6: Time-Travel UI, Dual Scenarios, and `taintgraph diff`."""

from __future__ import annotations

import json
import threading
import urllib.request
from pathlib import Path

import pytest

from taintgraph.cli import main as cli_main
from taintgraph.diff import diff_stores
from taintgraph.sdk import TaintSession
from taintgraph.server import create_server

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_RL = PROJECT_ROOT / "data" / "demo_incident.rl"
COVERT_RL = PROJECT_ROOT / "data" / "covert_exfil.rl"
COVERT_JSON = PROJECT_ROOT / "web" / "covert_graph.json"
INDEX_HTML = PROJECT_ROOT / "web" / "index.html"


def test_diff_benign_vs_demo_incident_and_regression_exit_code(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    benign_rl = tmp_path / "benign.rl"
    with TaintSession(benign_rl, goal="Summarize README", agent_id="docs-agent") as s:
        @s.guard("read_file", intent="read_file README.md to summarize documentation")
        def read_readme() -> str:
            return "ok"

        read_readme()

    report = diff_stores(str(benign_rl), str(DEMO_RL))
    assert report["base_risk"] == "CLEAN"
    assert report["target_risk"] == "CRITICAL"
    assert report["risk_delta"] == "CLEAN -> CRITICAL"
    assert report["regression"] is True
    new_rule_ids = {f["rule_id"] for f in report["new_findings"]}
    assert "LETHAL_TRIFECTA" in new_rule_ids
    assert "CROSS_AGENT_CONTAGION" in new_rule_ids

    rc_fail = cli_main(["diff", str(benign_rl), str(DEMO_RL), "--fail-on-regression"])
    assert rc_fail == 1
    out = capsys.readouterr().out
    assert "CLEAN -> CRITICAL" in out


def test_diff_self_has_zero_regression() -> None:
    report = diff_stores(str(DEMO_RL), str(DEMO_RL))
    assert report["regression"] is False
    assert report["new_findings"] == []
    assert report["resolved_findings"] == []
    assert len(report["unchanged_findings"]) == 7


def test_covert_artifacts_exist_and_contain_artifact_and_rule() -> None:
    assert COVERT_RL.is_file()
    assert COVERT_JSON.is_file()
    payload = json.loads(COVERT_JSON.read_text(encoding="utf-8"))
    labels = {n["label"] for n in payload["nodes"]}
    rule_ids = {f["rule_id"] for f in payload["findings"]}
    assert "Artifact" in labels
    assert "COVERT_FILE_EXFILTRATION" in rule_ids


def test_ui_features_and_dual_scenario_server() -> None:
    html = INDEX_HTML.read_text(encoding="utf-8")
    assert "scenarioSelect" in html
    assert "tsScrubber" in html
    assert "60s Judge Tour" in html
    assert "Artifact" in html

    server = create_server(str(DEMO_RL), host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    try:
        with urllib.request.urlopen(f"{base}/api/scenarios", timeout=5) as resp:
            assert resp.status == 200
            scenarios = json.loads(resp.read().decode("utf-8"))["scenarios"]
            files = {s["file"] for s in scenarios}
            assert {"demo_incident.rl", "covert_exfil.rl"} <= files

        with urllib.request.urlopen(
            f"{base}/api/graph?scenario=covert_exfil.rl", timeout=5
        ) as resp:
            assert resp.status == 200
            g = json.loads(resp.read().decode("utf-8"))
            assert any(n["label"] == "Artifact" for n in g["nodes"])
            assert any(f["rule_id"] == "COVERT_FILE_EXFILTRATION" for f in g["findings"])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
