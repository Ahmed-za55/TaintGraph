"""Forensic diff and regression engine comparing two `.rl` Relate stores."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from taintgraph.rules import Finding, run_all_rules
from taintgraph.server import export_graph_payload
from taintgraph.store import TaintStore


def _compute_risk(findings: list[Finding]) -> str:
    if any(f.severity == "CRITICAL" for f in findings):
        return "CRITICAL"
    if any(f.severity == "HIGH" for f in findings):
        return "HIGH"
    return "CLEAN"


def _finding_key(f: Finding) -> tuple[str, tuple[str, ...]]:
    return (f.rule_id, tuple(f.path_nodes))


def diff_stores(base_db: str, target_db: str) -> dict[str, Any]:
    """Compare two Relate `.rl` stores (read-only) for graph and finding regressions."""
    with TaintStore(base_db, read_only=True) as base_store:
        base_payload = export_graph_payload(base_store, base_db)
        base_findings = run_all_rules(base_store)

    with TaintStore(target_db, read_only=True) as target_store:
        target_payload = export_graph_payload(target_store, target_db)
        target_findings = run_all_rules(target_store)

    base_nodes = {n["id"]: n for n in base_payload["nodes"]}
    target_nodes = {n["id"]: n for n in target_payload["nodes"]}

    added_nodes = [target_nodes[nid] for nid in sorted(target_nodes.keys() - base_nodes.keys())]
    removed_nodes = [base_nodes[nid] for nid in sorted(base_nodes.keys() - target_nodes.keys())]

    def edge_key(e: dict[str, Any]) -> tuple[str, str, str]:
        return (str(e["source"]), str(e["type"]), str(e["target"]))

    base_edges = {edge_key(e): e for e in base_payload["edges"]}
    target_edges = {edge_key(e): e for e in target_payload["edges"]}

    added_edges = [target_edges[k] for k in sorted(target_edges.keys() - base_edges.keys())]
    removed_edges = [base_edges[k] for k in sorted(base_edges.keys() - target_edges.keys())]

    base_f_map = {_finding_key(f): f for f in base_findings}
    target_f_map = {_finding_key(f): f for f in target_findings}

    new_findings = [
        asdict(target_f_map[k])
        for k in sorted(target_f_map.keys() - base_f_map.keys())
    ]
    resolved_findings = [
        asdict(base_f_map[k])
        for k in sorted(base_f_map.keys() - target_f_map.keys())
    ]
    unchanged_findings = [
        asdict(target_f_map[k])
        for k in sorted(target_f_map.keys() & base_f_map.keys())
    ]

    base_risk = _compute_risk(base_findings)
    target_risk = _compute_risk(target_findings)

    return {
        "base_db": base_db,
        "target_db": target_db,
        "base_risk": base_risk,
        "target_risk": target_risk,
        "risk_delta": f"{base_risk} -> {target_risk}",
        "regression": len(new_findings) > 0,
        "added_nodes": added_nodes,
        "removed_nodes": removed_nodes,
        "added_edges": added_edges,
        "removed_edges": removed_edges,
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "unchanged_findings": unchanged_findings,
    }
