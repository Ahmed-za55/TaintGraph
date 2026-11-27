"""Real-time Pre-Execution Guard for proposed agent tool calls."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from taintgraph.policy import TaintPolicy
from taintgraph.rules import DEFAULT_DRIFT_THRESHOLD, Finding, run_all_rules
from taintgraph.store import TaintStore

DecisionType = Literal["ALLOW", "BLOCK", "REQUIRE_APPROVAL"]


@dataclass(frozen=True, slots=True)
class GateDecision:
    """Outcome of evaluating a proposed ToolCall against TaintGraph rules."""

    decision: DecisionType
    tool_call_id: str
    status: str
    findings: list[Finding]


def evaluate_action(
    store: TaintStore,
    *,
    agent_id: str,
    tool_call_id: str,
    tool: str,
    intent: str,
    ts: int = 0,
    sink_id: str | None = None,
    sink_host: str | None = None,
    drift_threshold: float | None = None,
    policy: TaintPolicy | None = None,
) -> GateDecision:
    """Record a proposed ToolCall, run all rules, and enforce BLOCK / REQUIRE_APPROVAL / ALLOW."""
    store.record_tool_call(
        agent_id,
        tool_call_id,
        tool,
        ts=ts,
        intent=intent,
        status="PENDING",
        sink_id=sink_id,
        sink_host=sink_host,
    )

    all_findings = run_all_rules(
        store,
        drift_threshold=drift_threshold,
        policy=policy,
    )
    findings = [f for f in all_findings if tool_call_id in f.path_nodes]

    has_critical = any(f.severity == "CRITICAL" for f in findings)
    has_high = any(f.severity == "HIGH" for f in findings)

    if has_critical:
        decision: DecisionType = "BLOCK"
        status = "BLOCKED"
    elif has_high:
        decision = "REQUIRE_APPROVAL"
        status = "PENDING_APPROVAL"
    else:
        decision = "ALLOW"
        status = "ALLOWED"

    store.update_tool_call_status(tool_call_id, status)
    return GateDecision(
        decision=decision,
        tool_call_id=tool_call_id,
        status=status,
        findings=findings,
    )
