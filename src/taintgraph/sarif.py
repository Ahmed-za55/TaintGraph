"""SARIF 2.1.0 and Markdown executive forensic report generators."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from taintgraph.policy import TaintPolicy
from taintgraph.rules import run_all_rules
from taintgraph.store import TaintStore

_RULE_CATALOG: tuple[dict[str, str], ...] = (
    {
        "id": "LETHAL_TRIFECTA",
        "name": "Lethal Trifecta Exfiltration",
        "shortDescription": "Untrusted input + sensitive data read + external sink on the same agent chain.",
        "level": "error",
    },
    {
        "id": "CROSS_AGENT_CONTAGION",
        "name": "Cross-Agent Taint Contagion",
        "shortDescription": "Taint from an UntrustedSource propagated across HANDED_OFF_TO edges.",
        "level": "error",
    },
    {
        "id": "COVERT_FILE_EXFILTRATION",
        "name": "Covert File-Staged Exfiltration",
        "shortDescription": "Secret staged into an intermediate Artifact and exfiltrated by a downstream agent.",
        "level": "error",
    },
    {
        "id": "CROSS_SESSION_CAMPAIGN",
        "name": "Cross-Session Threat Campaign",
        "shortDescription": "Two or more independent agent sessions share the same ExternalSink or UntrustedSource.",
        "level": "error",
    },
    {
        "id": "SEMANTIC_GOAL_DRIFT",
        "name": "Semantic Goal Drift",
        "shortDescription": "Tainted agent tool call drifted semantically from the UserGoal embedding.",
        "level": "warning",
    },
    {
        "id": "UNAPPROVED_PRIVILEGED_ACTION",
        "name": "Unapproved Privileged Action",
        "shortDescription": "High-risk privileged tool invoked by a tainted agent without HumanApproval.",
        "level": "warning",
    },
    {
        "id": "AGENT_HANDOFF_CYCLE",
        "name": "Agent Handoff Cycle",
        "shortDescription": "Runaway delegation cycle detected across HANDED_OFF_TO edges.",
        "level": "warning",
    },
)


def _severity_to_sarif_level(severity: str) -> str:
    if severity == "CRITICAL":
        return "error"
    if severity == "HIGH":
        return "warning"
    return "note"


def generate_sarif(
    db_path: str,
    out_path: str | None = None,
    *,
    policy: TaintPolicy | None = None,
) -> dict[str, Any]:
    """Generate a GitHub Code Scanning compatible SARIF 2.1.0 report."""
    with TaintStore(db_path, read_only=True) as store:
        findings = run_all_rules(store, policy=policy)

    sarif: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TaintGraph",
                        "informationUri": "https://github.com/ahmed-za55/taintgraph",
                        "version": "0.1.0",
                        "rules": [
                            {
                                "id": r["id"],
                                "name": r["name"],
                                "shortDescription": {"text": r["shortDescription"]},
                                "defaultConfiguration": {"level": r["level"]},
                            }
                            for r in _RULE_CATALOG
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": _severity_to_sarif_level(f.severity),
                        "message": {"text": f.explanation},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": str(db_path)},
                                }
                            }
                        ],
                        "properties": {
                            "severity": f.severity,
                            "title": f.title,
                            "path_nodes": f.path_nodes,
                            "cypher_query": f.cypher_query,
                            "score": f.score,
                        },
                    }
                    for f in findings
                ],
            }
        ],
    }

    if out_path is not None:
        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    return sarif


def generate_markdown_report(
    db_path: str,
    out_path: str | None = None,
    *,
    policy: TaintPolicy | None = None,
) -> str:
    """Generate a concise Markdown executive forensic report."""
    with TaintStore(db_path, read_only=True) as store:
        findings = run_all_rules(store, policy=policy)
        node_cnt = store.execute("MATCH (n) RETURN count(n) AS cnt")[0]["cnt"]
        edge_cnt = store.execute("MATCH ()-[r]->() RETURN count(r) AS cnt")[0]["cnt"]

    lines = [
        "# TaintGraph Forensic Report",
        "",
        f"- **Store:** `{db_path}`",
        f"- **Graph:** {node_cnt} nodes, {edge_cnt} edges",
        f"- **Findings:** {len(findings)}",
        "",
        "## Findings",
        "",
    ]
    for f in findings:
        path = " -> ".join(f.path_nodes)
        lines.append(f"### [{f.severity}] {f.rule_id}")
        lines.append(f"- **Explanation:** {f.explanation}")
        lines.append(f"- **Attack Path:** `{path}`")
        if f.score is not None:
            lines.append(f"- **Vector Score:** `{f.score:.4f}`")
        lines.append("")

    md = "\n".join(lines)
    if out_path is not None:
        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(md, encoding="utf-8")
    return md
