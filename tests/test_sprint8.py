"""Tests for Sprint 8: Policy-as-Code, Framework Examples, 16-Scenario Benchmark, and CI."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from taintgraph.benchmark import run_benchmark
from taintgraph.gate import evaluate_action
from taintgraph.policy import CustomCypherRule, load_policy
from taintgraph.rules import run_all_rules
from taintgraph.store import TaintStore

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CUSTOM_POLICY = PROJECT_ROOT / "examples" / "custom_policy.yaml"
OPENAI_EXAMPLE = PROJECT_ROOT / "examples" / "openai_agent_guard.py"
LANGCHAIN_EXAMPLE = PROJECT_ROOT / "examples" / "langchain_callback.py"
CI_WORKFLOW = PROJECT_ROOT / ".github" / "workflows" / "taintgraph-ci.yml"


def _load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_custom_policy_cypher_rule_and_allowlist(tmp_path: Path) -> None:
    policy = load_policy(CUSTOM_POLICY)
    assert "api.github.com" in policy.allowlisted_sinks
    assert "deploy_prod" in policy.extra_privileged_tools

    # Reject mutating custom Cypher
    with pytest.raises(ValueError, match="mutating Cypher"):
        CustomCypherRule(
            id="BAD_RULE",
            severity="HIGH",
            title="Bad",
            explanation="Bad",
            cypher="CREATE (:Evil {id: 'x'})",
        )

    # Positive custom Cypher rule trigger
    db_pos = tmp_path / "policy_pos.rl"
    with TaintStore(db_pos) as store:
        store.init_schema()
        store.record_goal("g1", "Inspect repo")
        store.register_agent("a1", "coder", goal_id="g1")
        store.record_sensitive_read("a1", "t1", "s1", ".env", ts=10)
        store.record_tool_call("a1", "t2", "shell_exec", ts=20, intent="shell_exec env")
        findings = run_all_rules(store, policy=policy)
        assert any(f.rule_id == "CUSTOM_DIRECT_SECRET_TO_SHELL" for f in findings)

    # Allowlisted sink suppresses false positives
    db_allow = tmp_path / "policy_allow.rl"
    with TaintStore(db_allow) as store:
        store.init_schema()
        store.record_goal("g1", "Summarize issue")
        store.register_agent("a1", "triage", goal_id="g1")
        store.record_untrusted_read(
            "a1",
            "u1",
            "https://github.com/acme/repo/issues/1",
            tool_call_id="t1",
            tool="read_file",
            ts=10,
            intent="read_file documentation issue summary",
        )
        dec = evaluate_action(
            store,
            agent_id="a1",
            tool_call_id="t2",
            tool="http_post",
            intent="http_post post issue summary comment to api.github.com",
            ts=20,
            sink_id="gh",
            sink_host="api.github.com",
            policy=policy,
        )
        assert dec.decision == "ALLOW"
        assert dec.findings == []


def test_framework_examples_run_end_to_end(tmp_path: Path) -> None:
    openai_mod = _load_module(OPENAI_EXAMPLE, "openai_agent_guard")
    openai_res = openai_mod.run_example(tmp_path / "openai.rl")
    assert openai_res["executed_calls"] == ["read_readme"]
    assert "LETHAL_TRIFECTA" in openai_res["blocked_rules"]

    lc_mod = _load_module(LANGCHAIN_EXAMPLE, "langchain_callback")
    lc_res = lc_mod.run_example(tmp_path / "lc.rl")
    assert "LETHAL_TRIFECTA" in lc_res["blocked_rules"]


def test_benchmark_16_scenarios_perfect_score() -> None:
    report = run_benchmark()
    m = report["metrics"]
    assert m["total"] == 16
    assert m["tp"] == 8
    assert m["tn"] == 8
    assert m["fp"] == 0
    assert m["fn"] == 0
    assert m["precision"] == 1.0
    assert m["recall"] == 1.0
    assert m["f1"] == 1.0


def test_ci_workflow_exists() -> None:
    assert CI_WORKFLOW.is_file()
    text = CI_WORKFLOW.read_text(encoding="utf-8")
    assert "pytest -v" in text
    assert "taintgraph bench" in text
    assert "sarif" in text
