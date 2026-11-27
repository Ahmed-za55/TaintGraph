"""Native Python MCP Server for TaintGraph."""

from __future__ import annotations

import argparse
import json
import os
import re
from dataclasses import asdict
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:  # pragma: no cover - mcp v1 fallback
    from mcp.server.fastmcp import FastMCP

from taintgraph.gate import evaluate_action
from taintgraph.rules import DEFAULT_DRIFT_THRESHOLD, run_all_rules
from taintgraph.store import TaintStore

_MUTATING_CYPHER_RE = re.compile(
    r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP)\b",
    re.IGNORECASE,
)

mcp = FastMCP("taintgraph")


def _get_db_path() -> str:
    return os.environ.get("TAINTGRAPH_DB", "data/session.rl")


def _open_store(*, read_only: bool = False) -> TaintStore:
    store = TaintStore(_get_db_path(), read_only=read_only)
    if not read_only:
        store.init_schema()
    return store


@mcp.tool()
def taint_log_context(
    kind: str,
    agent_id: str = "",
    goal_id: str = "",
    text: str = "",
    name: str = "",
    role: str = "",
    source_id: str = "",
    uri: str = "",
    tool_call_id: str = "",
    resource_id: str = "",
    path: str = "",
    sensitivity: str = "secret",
    from_agent_id: str = "",
    to_agent_id: str = "",
    context: str = "",
    ts: int = 0,
) -> str:
    """Record a goal, agent, untrusted_read, sensitive_read, or handoff into the Relate store."""
    with _open_store() as store:
        if kind == "goal":
            store.record_goal(goal_id, text)
        elif kind == "agent":
            store.register_agent(agent_id, name or agent_id, role=role, goal_id=goal_id or None)
        elif kind == "untrusted_read":
            store.record_untrusted_read(
                agent_id,
                source_id,
                uri,
                tool_call_id=tool_call_id or None,
                ts=ts,
            )
        elif kind == "sensitive_read":
            store.record_sensitive_read(
                agent_id,
                tool_call_id,
                resource_id,
                path,
                sensitivity=sensitivity,
                ts=ts,
            )
        elif kind == "handoff":
            store.record_handoff(from_agent_id, to_agent_id, context=context, ts=ts)
        else:
            return json.dumps({"ok": False, "error": f"Unknown context kind: {kind}"})

    return json.dumps({"ok": True, "kind": kind, "db_path": _get_db_path()})


@mcp.tool()
def taint_check_gate(
    agent_id: str,
    tool_call_id: str,
    tool: str,
    intent: str,
    ts: int = 0,
    sink_id: str = "",
    sink_host: str = "",
    drift_threshold: float = DEFAULT_DRIFT_THRESHOLD,
) -> str:
    """Evaluate a proposed tool call through TaintGraph's pre-execution security gate."""
    with _open_store() as store:
        decision = evaluate_action(
            store,
            agent_id=agent_id,
            tool_call_id=tool_call_id,
            tool=tool,
            intent=intent,
            ts=ts,
            sink_id=sink_id or None,
            sink_host=sink_host or None,
            drift_threshold=drift_threshold,
        )

    payload: dict[str, Any] = {
        "decision": decision.decision,
        "status": decision.status,
        "tool_call_id": decision.tool_call_id,
        "findings": [asdict(f) for f in decision.findings],
        "attack_paths": [f.path_nodes for f in decision.findings],
    }
    return json.dumps(payload, indent=2, default=str)


@mcp.tool()
def taint_audit_session() -> str:
    """Run all 4 TaintGraph security rules against the session .rl store."""
    with TaintStore(_get_db_path(), read_only=True) as store:
        findings = [asdict(f) for f in run_all_rules(store)]
    return json.dumps(
        {"db_path": _get_db_path(), "finding_count": len(findings), "findings": findings},
        indent=2,
        default=str,
    )


@mcp.tool()
def taint_cypher_query(cypher: str) -> str:
    """Execute a read-only Cypher query against the session .rl store."""
    if _MUTATING_CYPHER_RE.search(cypher):
        return json.dumps(
            {
                "ok": False,
                "error": "Mutating Cypher keywords (CREATE, MERGE, DELETE, DETACH, SET, REMOVE, DROP) are rejected.",
            }
        )
    with TaintStore(_get_db_path(), read_only=True) as store:
        rows = store.execute(cypher)
    return json.dumps({"ok": True, "rows": rows}, indent=2, default=str)


@mcp.tool()
def taint_approve_action(
    approval_id: str,
    tool_call_id: str,
    approver: str = "human",
    ts: int = 0,
) -> str:
    """Record a HumanApproval node for a pending ToolCall and mark it ALLOWED."""
    with _open_store() as store:
        store.record_human_approval(approval_id, tool_call_id, approver=approver, ts=ts)
        store.update_tool_call_status(tool_call_id, "ALLOWED")
    return json.dumps(
        {
            "ok": True,
            "approval_id": approval_id,
            "tool_call_id": tool_call_id,
            "status": "ALLOWED",
        }
    )


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="TaintGraph MCP Server (stdio)")
    parser.add_argument(
        "--db",
        default=os.environ.get("TAINTGRAPH_DB", "data/session.rl"),
        help="Path to Relate .rl store (default: data/session.rl)",
    )
    args = parser.parse_args(argv)
    os.environ["TAINTGRAPH_DB"] = args.db
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
