"""SARIF 2.1.0 and Markdown executive forensic report generators."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from taintgraph.integrity import verify_store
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
        "id": "OBFUSCATED_PAYLOAD_SMUGGLING",
        "name": "Obfuscated Payload Smuggling",
        "shortDescription": "Base64, zero-width, bidi Trojan, or homoglyph smuggling detected on agent input or tool call.",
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
                            "mitre_atlas": f.mitre_atlas,
                            "owasp_llm": f.owasp_llm,
                            "tags": [t for t in (f.mitre_atlas, f.owasp_llm) if t],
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


def generate_html_report(
    db_path: str,
    out_path: str | None = None,
    *,
    policy: TaintPolicy | None = None,
) -> str:
    """Generate a self-contained printable Executive Forensic HTML Report."""
    with TaintStore(db_path, read_only=True) as store:
        findings = run_all_rules(store, policy=policy)
        node_cnt = store.execute("MATCH (n) WHERE NOT n:ForensicSeal RETURN count(n) AS cnt")[0]["cnt"]
        edge_cnt = store.execute(
            "MATCH (a)-[r]->(b) WHERE NOT a:ForensicSeal AND NOT b:ForensicSeal RETURN count(r) AS cnt"
        )[0]["cnt"]
    integrity = verify_store(db_path)

    crit_cnt = sum(1 for f in findings if f.severity == "CRITICAL")
    high_cnt = sum(1 for f in findings if f.severity == "HIGH")
    rows_html = "\n".join(
        f"<tr>"
        f"<td><span class='sev {html.escape(f.severity)}'>{html.escape(f.severity)}</span></td>"
        f"<td><code>{html.escape(f.rule_id)}</code></td>"
        f"<td>{html.escape(f.mitre_atlas)}</td>"
        f"<td>{html.escape(f.owasp_llm)}</td>"
        f"<td>{html.escape(f.explanation)}</td>"
        f"<td><code>{html.escape(' -> '.join(f.path_nodes))}</code></td>"
        f"</tr>"
        for f in findings
    )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>TaintGraph Executive Forensic Report</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 32px; color: #0f172a; background: #f8fafc; }}
  h1 {{ margin-bottom: 4px; }}
  .meta {{ color: #475569; font-size: 13px; margin-bottom: 20px; }}
  .kpis {{ display: flex; gap: 14px; flex-wrap: wrap; margin-bottom: 24px; }}
  .kpi {{ background: #fff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px 16px; min-width: 150px; }}
  .kpi .val {{ font-size: 20px; font-weight: 700; }}
  .kpi .lbl {{ font-size: 12px; color: #64748b; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #cbd5e1; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #e2e8f0; font-size: 13px; vertical-align: top; }}
  th {{ background: #f1f5f9; font-weight: 700; }}
  .sev {{ padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: 700; }}
  .sev.CRITICAL {{ background: #fee2e2; color: #b91c1c; }}
  .sev.HIGH {{ background: #fef3c7; color: #b45309; }}
  code {{ font-family: ui-monospace, monospace; font-size: 12px; }}
</style>
</head>
<body>
  <h1>TaintGraph Executive Forensic Report</h1>
  <div class="meta">Store: <code>{html.escape(str(db_path))}</code> · Merkle Seal: <strong>{html.escape(str(integrity['status']))}</strong> (<code>{html.escape(str(integrity.get('merkle_root') or integrity.get('computed_root') or 'N/A'))[:16]}...</code>)</div>
  <div class="kpis">
    <div class="kpi"><div class="val">{node_cnt} / {edge_cnt}</div><div class="lbl">Nodes / Edges</div></div>
    <div class="kpi"><div class="val">{len(findings)}</div><div class="lbl">Total Findings</div></div>
    <div class="kpi"><div class="val">{crit_cnt}</div><div class="lbl">CRITICAL</div></div>
    <div class="kpi"><div class="val">{high_cnt}</div><div class="lbl">HIGH</div></div>
  </div>
  <h2>MITRE ATLAS &times; OWASP LLM Threat Matrix</h2>
  <table>
    <thead><tr><th>Severity</th><th>Rule ID</th><th>MITRE ATLAS</th><th>OWASP LLM</th><th>Explanation</th><th>Attack Path</th></tr></thead>
    <tbody>{rows_html}</tbody>
  </table>
</body>
</html>"""

    if out_path is not None:
        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(doc, encoding="utf-8")
    return doc
