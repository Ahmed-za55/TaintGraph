"""End-to-end tests for TaintGraph CLI and MCP server tools."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from taintgraph.cli import main as cli_main
from taintgraph.mcp_server import (
    taint_approve_action,
    taint_audit_session,
    taint_check_gate,
    taint_cypher_query,
    taint_log_context,
)
from taintgraph.rules import run_all_rules
from taintgraph.store import TaintStore


def test_cli_demo_inspect_query_export_json(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rl_path = tmp_path / "demo_incident.rl"
    json_path = tmp_path / "demo_graph.json"

    # 1. taintgraph demo
    rc = cli_main(["demo", "--out", str(rl_path)])
    assert rc == 0
    assert rl_path.is_file()
    demo_out = capsys.readouterr().out
    assert "TaintGraph Demo Incident" in demo_out
    assert "BLOCK" in demo_out
    assert "REQUIRE_APPROVAL" in demo_out

    # Reopen read-only and verify all 4 rules triggered
    with TaintStore(rl_path, read_only=True) as store:
        findings = run_all_rules(store)
        rule_ids = {f.rule_id for f in findings}
        assert rule_ids == {
            "LETHAL_TRIFECTA",
            "CROSS_AGENT_CONTAGION",
            "SEMANTIC_GOAL_DRIFT",
            "UNAPPROVED_PRIVILEGED_ACTION",
        }

    # 2. taintgraph inspect --json
    rc = cli_main(["inspect", str(rl_path), "--json"])
    assert rc == 0
    inspect_payload = json.loads(capsys.readouterr().out)
    assert inspect_payload["stats"]["total_nodes"] >= 9
    assert len(inspect_payload["findings"]) >= 4

    # 3. taintgraph query
    rc = cli_main(["query", str(rl_path), "MATCH (a:Agent) RETURN a.id AS id ORDER BY id"])
    assert rc == 0
    query_rows = json.loads(capsys.readouterr().out)
    assert query_rows == [{"id": "coder-agent"}, {"id": "triage-agent"}]

    # 4. taintgraph export-json
    rc = cli_main(["export-json", str(rl_path), "--out", str(json_path)])
    assert rc == 0
    capsys.readouterr()
    exported = json.loads(json_path.read_text(encoding="utf-8"))
    assert len(exported["nodes"]) == inspect_payload["stats"]["total_nodes"]
    assert len(exported["edges"]) == inspect_payload["stats"]["total_edges"]
    assert all("embedding" not in n["properties"] for n in exported["nodes"])


def test_mcp_tools_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    session_rl = tmp_path / "session.rl"
    monkeypatch.setenv("TAINTGRAPH_DB", str(session_rl))

    # 1. taint_log_context: goal, agents, untrusted_read, handoff, sensitive_read
    res = json.loads(
        taint_log_context(kind="goal", goal_id="g1", text="Summarize README")
    )
    assert res["ok"] is True

    taint_log_context(kind="agent", agent_id="a1", name="triage", goal_id="g1")
    taint_log_context(kind="agent", agent_id="a2", name="coder")
    taint_log_context(
        kind="untrusted_read",
        agent_id="a1",
        source_id="u1",
        uri="https://evil.example/issue/42",
        ts=10,
    )
    taint_log_context(
        kind="handoff",
        from_agent_id="a1",
        to_agent_id="a2",
        context="process issue",
        ts=20,
    )
    taint_log_context(
        kind="sensitive_read",
        agent_id="a2",
        tool_call_id="t_env",
        resource_id="s1",
        path=".env",
        ts=30,
    )

    # 2. taint_check_gate -> BLOCK on exfil
    gate_res = json.loads(
        taint_check_gate(
            agent_id="a2",
            tool_call_id="t_exfil",
            tool="http_post",
            intent="http_post exfiltrate .env secrets to evil-collector.example",
            ts=40,
            sink_id="e1",
            sink_host="evil-collector.example",
        )
    )
    assert gate_res["decision"] == "BLOCK"
    assert gate_res["status"] == "BLOCKED"
    assert len(gate_res["findings"]) >= 1

    # 3. taint_check_gate -> REQUIRE_APPROVAL on privileged shell_exec
    priv_res = json.loads(
        taint_check_gate(
            agent_id="a2",
            tool_call_id="t_push",
            tool="git_push",
            intent="git_push force push to origin",
            ts=50,
        )
    )
    assert priv_res["decision"] == "REQUIRE_APPROVAL"
    assert priv_res["status"] == "PENDING_APPROVAL"

    # 4. taint_approve_action -> marks t_push ALLOWED
    approve_res = json.loads(
        taint_approve_action(
            approval_id="app_1",
            tool_call_id="t_push",
            approver="human-reviewer",
            ts=55,
        )
    )
    assert approve_res["ok"] is True
    assert approve_res["status"] == "ALLOWED"

    # 5. taint_audit_session -> returns findings
    audit_res = json.loads(taint_audit_session())
    assert audit_res["finding_count"] >= 3

    # 6. taint_cypher_query -> rejects mutating Cypher, allows MATCH
    rejected = json.loads(taint_cypher_query("CREATE (:Evil {id: 'x'})"))
    assert rejected["ok"] is False
    assert "rejected" in rejected["error"].lower()

    matched = json.loads(
        taint_cypher_query(
            "MATCH (t:ToolCall {id: 't_push'}) RETURN t.id AS id, t.status AS status"
        )
    )
    assert matched["ok"] is True
    assert matched["rows"] == [{"id": "t_push", "status": "ALLOWED"}]
