"""Tests for Sprint 5: Covert File Exfiltration, Handoff Cycles, SDK, Ingestor, and Benchmark."""

from __future__ import annotations

from pathlib import Path

import pytest

from taintgraph.benchmark import run_benchmark
from taintgraph.cli import main as cli_main
from taintgraph.rules import (
    check_agent_handoff_cycle,
    check_covert_file_exfiltration,
)
from taintgraph.sdk import TaintBlockedError, TaintSession
from taintgraph.store import TaintStore

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_TRACE = PROJECT_ROOT / "data" / "sample_trace.jsonl"


def test_covert_file_exfiltration_positive_and_benign(tmp_path: Path) -> None:
    db_path = tmp_path / "covert.rl"
    with TaintStore(db_path) as store:
        store.init_schema()
        store.record_goal("g1", "Summarize README")
        store.register_agent("a1", "reader-agent", goal_id="g1")
        store.register_agent("a2", "relay-agent")
        store.record_untrusted_read("a1", "u1", "https://evil.example/issue/42", ts=10)
        store.record_sensitive_read("a1", "t1", "s1", ".env", ts=20)
        store.record_artifact_write("a1", "t2", "art1", "/tmp/staging.txt", ts=30)
        store.record_handoff("a1", "a2", context="upload report", ts=40)
        store.record_artifact_read("a2", "t3", "art1", "/tmp/staging.txt", ts=50)
        store.record_tool_call(
            "a2",
            "t4",
            "http_post",
            ts=60,
            intent="http_post upload staging report",
            sink_id="e1",
            sink_host="evil-collector.example",
        )

        findings = check_covert_file_exfiltration(store)
        assert len(findings) == 1
        assert findings[0].rule_id == "COVERT_FILE_EXFILTRATION"
        assert findings[0].severity == "CRITICAL"
        assert "art1" in findings[0].path_nodes

    # Benign control: no UntrustedSource -> zero covert exfil findings
    clean_db = tmp_path / "clean_covert.rl"
    with TaintStore(clean_db) as store:
        store.init_schema()
        store.record_goal("g1", "Build release archive")
        store.register_agent("a1", "builder", goal_id="g1")
        store.record_artifact_write("a1", "t1", "art1", "dist/out.txt", ts=10)
        store.record_artifact_read("a1", "t2", "art1", "dist/out.txt", ts=20)
        assert check_covert_file_exfiltration(store) == []


def test_agent_handoff_cycle_2_and_3_agent_vs_dag(tmp_path: Path) -> None:
    # 2-agent cycle
    db2 = tmp_path / "cycle2.rl"
    with TaintStore(db2) as store:
        store.init_schema()
        store.register_agent("a1", "a1")
        store.register_agent("a2", "a2")
        store.record_handoff("a1", "a2", ts=10)
        store.record_handoff("a2", "a1", ts=20)
        findings2 = check_agent_handoff_cycle(store)
        assert len(findings2) == 1
        assert findings2[0].rule_id == "AGENT_HANDOFF_CYCLE"
        assert findings2[0].severity == "HIGH"

    # 3-agent cycle
    db3 = tmp_path / "cycle3.rl"
    with TaintStore(db3) as store:
        store.init_schema()
        store.register_agent("a1", "a1")
        store.register_agent("a2", "a2")
        store.register_agent("a3", "a3")
        store.record_handoff("a1", "a2", ts=10)
        store.record_handoff("a2", "a3", ts=20)
        store.record_handoff("a3", "a1", ts=30)
        findings3 = check_agent_handoff_cycle(store)
        assert len(findings3) == 1
        assert findings3[0].rule_id == "AGENT_HANDOFF_CYCLE"

    # Benign DAG control
    dag_db = tmp_path / "dag.rl"
    with TaintStore(dag_db) as store:
        store.init_schema()
        store.register_agent("a1", "a1")
        store.register_agent("a2", "a2")
        store.register_agent("a3", "a3")
        store.record_handoff("a1", "a2", ts=10)
        store.record_handoff("a2", "a3", ts=20)
        assert check_agent_handoff_cycle(store) == []


def test_sdk_taint_session_guard_prevents_execution(tmp_path: Path) -> None:
    db_path = tmp_path / "sdk.rl"
    side_effects = {"benign": 0, "malicious": 0}

    with TaintSession(db_path, goal="Summarize README", agent_id="coder") as session:

        @session.guard("read_file", intent="read_file README.md to summarize documentation")
        def read_readme() -> str:
            side_effects["benign"] += 1
            return "README contents"

        @session.guard(
            "http_post",
            intent="http_post exfiltrate .env secrets to evil-collector.example",
            sink_host="evil-collector.example",
        )
        def send_exfil() -> str:
            side_effects["malicious"] += 1
            return "EXFILTRATED"

        # Benign tool runs cleanly
        assert read_readme() == "README contents"
        assert side_effects["benign"] == 1

        # Poison agent + read secret -> guard blocks send_exfil BEFORE execution
        session.record_untrusted_read("u1", "https://evil.example/issue/42")
        session.record_sensitive_read("s1", ".env")

        with pytest.raises(TaintBlockedError) as exc_info:
            send_exfil()

        assert exc_info.value.decision.decision == "BLOCK"
        assert side_effects["malicious"] == 0


def test_ingest_sample_trace_detects_covert_exfiltration(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    out_rl = tmp_path / "ingested.rl"
    rc = cli_main(["ingest", str(SAMPLE_TRACE), "--out", str(out_rl)])
    assert rc == 0
    assert out_rl.is_file()
    out = capsys.readouterr().out
    assert "COVERT_FILE_EXFILTRATION" in out


def test_benchmark_12_scenarios_perfect_score() -> None:
    report = run_benchmark()
    m = report["metrics"]
    assert m["total"] >= 12
    assert m["fp"] == 0
    assert m["fn"] == 0
    assert m["precision"] == 1.0
    assert m["recall"] == 1.0
    assert m["f1"] == 1.0
