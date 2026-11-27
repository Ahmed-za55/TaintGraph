"""TaintGraph — Wireshark for AI Agents."""

from taintgraph.embedder import EMBEDDING_DIM, cosine_similarity, embed_text
from taintgraph.gate import GateDecision, evaluate_action
from taintgraph.policy import CustomCypherRule, TaintPolicy, load_policy
from taintgraph.rules import (
    DEFAULT_DRIFT_THRESHOLD,
    HIGH_RISK_TOOLS,
    Finding,
    check_agent_handoff_cycle,
    check_covert_file_exfiltration,
    check_cross_agent_contagion,
    check_lethal_trifecta,
    check_semantic_goal_drift,
    check_unapproved_privileged_action,
    run_all_rules,
)
from taintgraph.schema import NodeLabel, RelType
from taintgraph.sdk import TaintBlockedError, TaintSession
from taintgraph.store import TaintStore

__all__ = [
    "DEFAULT_DRIFT_THRESHOLD",
    "EMBEDDING_DIM",
    "Finding",
    "GateDecision",
    "HIGH_RISK_TOOLS",
    "NodeLabel",
    "RelType",
    "TaintBlockedError",
    "TaintSession",
    "TaintStore",
    "check_agent_handoff_cycle",
    "check_covert_file_exfiltration",
    "check_cross_agent_contagion",
    "check_lethal_trifecta",
    "check_semantic_goal_drift",
    "check_unapproved_privileged_action",
    "cosine_similarity",
    "embed_text",
    "evaluate_action",
    "run_all_rules",
]
