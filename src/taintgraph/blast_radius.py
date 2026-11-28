"""Graph Blast-Radius and Earliest Containment Cut analysis."""

from __future__ import annotations

from collections import deque
from typing import Any

from taintgraph.store import TaintStore


def compute_blast_radius(db_path: str, node_id: str) -> dict[str, Any]:
    """Compute downstream contamination cone, weighted score, and earliest containment cut."""
    with TaintStore(db_path, read_only=True) as store:
        origin_rows = store.execute(
            "MATCH (n {id: $id}) RETURN n AS node, labels(n) AS labels",
            {"id": node_id},
        )
        if not origin_rows:
            raise ValueError(f"Node '{node_id}' not found in {db_path}")

        origin_props = dict(origin_rows[0]["node"])
        origin_props.pop("embedding", None)
        origin_labels = list(origin_rows[0]["labels"])
        origin_label = origin_labels[0] if origin_labels else "Node"

        # Multi-hop Relate Cypher check for direct outgoing provenance
        cypher_downstream = store.execute(
            "MATCH (start {id: $id})-[*1..6]->(d) RETURN DISTINCT d.id AS id",
            {"id": node_id},
        )
        _ = cypher_downstream

        raw_nodes = store.execute("MATCH (n) RETURN n AS node, labels(n) AS labels")
        raw_edges = store.execute(
            "MATCH (a)-[r]->(b) "
            "RETURN a.id AS src, b.id AS dst, type(r) AS rel_type, properties(r) AS props"
        )

    nodes_by_id: dict[str, dict[str, Any]] = {}
    for row in raw_nodes:
        props = dict(row["node"])
        props.pop("embedding", None)
        labels = list(row["labels"])
        nid = str(props.get("id", ""))
        nodes_by_id[nid] = {
            "id": nid,
            "label": labels[0] if labels else "Node",
            "properties": props,
        }

    # Build causal taint-flow adjacency list
    adj: dict[str, list[tuple[str, str, int]]] = {}

    def add_causal(u: str, v: str, rel: str, ts: int) -> None:
        adj.setdefault(u, []).append((v, rel, ts))

    for e in raw_edges:
        src = str(e["src"])
        dst = str(e["dst"])
        rel = str(e["rel_type"])
        props = dict(e["props"])
        ts = int(props.get("ts") or nodes_by_id.get(src, {}).get("properties", {}).get("ts") or 0)

        if rel == "INFLUENCED_BY":
            # Taint flows from UntrustedSource (dst) -> Agent (src)
            add_causal(dst, src, rel, ts)
        elif rel in {"HANDED_OFF_TO", "CALLS", "READS", "WRITES", "SENDS_TO"}:
            add_causal(src, dst, rel, ts)
            # If an Artifact is read by a ToolCall, taint flows Artifact -> ToolCall -> Agent
            if rel == "READS" and nodes_by_id.get(dst, {}).get("label") == "Artifact":
                add_causal(dst, src, "READS_ARTIFACT", ts)
            if rel == "CALLS" and nodes_by_id.get(src, {}).get("label") == "Agent":
                # Allow Artifact -> ToolCall -> Agent propagation
                add_causal(dst, src, "CALLED_BY", ts)

    # Determine causal start timestamp origin_ts
    origin_ts = int(origin_props.get("ts") or 0)
    if origin_ts == 0 and origin_label == "UntrustedSource":
        inf_ts = [
            int(dict(e["props"]).get("ts") or 0)
            for e in raw_edges
            if str(e["rel_type"]) == "INFLUENCED_BY" and str(e["dst"]) == node_id
        ]
        positive_ts = [t for t in inf_ts if t > 0]
        if positive_ts:
            origin_ts = min(positive_ts)

    # BFS from node_id along causal edges respecting origin_ts
    dist: dict[str, int] = {node_id: 0}
    queue: deque[str] = deque([node_id])
    causal_edges_hit: list[dict[str, Any]] = []

    while queue:
        cur = queue.popleft()
        cur_d = dist[cur]
        if cur_d >= 6:
            continue
        for nxt, rel, ts in adj.get(cur, []):
            nxt_info = nodes_by_id.get(nxt, {})
            nxt_ts = int(nxt_info.get("properties", {}).get("ts") or ts or 0)
            if nxt_info.get("label") == "ToolCall" and nxt_ts > 0 and nxt_ts < origin_ts:
                continue
            if rel == "HANDED_OFF_TO" and ts > 0 and ts < origin_ts:
                continue
            causal_edges_hit.append({"from": cur, "to": nxt, "rel": rel, "ts": ts})
            if nxt not in dist:
                dist[nxt] = cur_d + 1
                queue.append(nxt)

    impacted_agents: list[dict[str, Any]] = []
    impacted_tool_calls: list[dict[str, Any]] = []
    impacted_artifacts: list[dict[str, Any]] = []
    impacted_secrets: list[dict[str, Any]] = []
    impacted_sinks: list[dict[str, Any]] = []

    for nid, hops in sorted(dist.items(), key=lambda kv: (kv[1], kv[0])):
        if nid == node_id:
            continue
        info = nodes_by_id.get(nid)
        if not info:
            continue
        entry = {"id": nid, "hops": hops, **info["properties"]}
        lbl = info["label"]
        if lbl == "Agent":
            impacted_agents.append(entry)
        elif lbl == "ToolCall":
            impacted_tool_calls.append(entry)
        elif lbl == "Artifact":
            impacted_artifacts.append(entry)
        elif lbl == "SensitiveResource":
            impacted_secrets.append(entry)
        elif lbl == "ExternalSink":
            impacted_sinks.append(entry)

    score = min(
        100,
        len(impacted_agents) * 15
        + len(impacted_secrets) * 25
        + len(impacted_sinks) * 30
        + len(impacted_artifacts) * 15
        + min(20, len(impacted_tool_calls) * 3),
    )

    # Earliest containment cut: only edges/ToolCalls at ts >= origin_ts on paths to secrets/artifacts/sinks
    critical_targets = (
        {s["id"] for s in impacted_secrets}
        | {a["id"] for a in impacted_artifacts}
        | {e["id"] for e in impacted_sinks}
    )
    rev_adj: dict[str, list[str]] = {}
    for e in causal_edges_hit:
        rev_adj.setdefault(e["to"], []).append(e["from"])

    can_reach_critical: set[str] = set(critical_targets)
    rq: deque[str] = deque(critical_targets)
    while rq:
        cur = rq.popleft()
        for prev_node in rev_adj.get(cur, []):
            if prev_node not in can_reach_critical:
                can_reach_critical.add(prev_node)
                rq.append(prev_node)

    cut_candidates: list[tuple[int, int, str]] = []
    for e in causal_edges_hit:
        if e["rel"] == "HANDED_OFF_TO" and e["ts"] >= origin_ts and e["to"] in can_reach_critical:
            cut_candidates.append(
                (e["ts"], 0, f"Block handoff {e['from']} -> {e['to']} (ts={e['ts']})")
            )
    for tc in impacted_tool_calls:
        ts_val = int(tc.get("ts") or 0)
        if ts_val >= origin_ts and tc["id"] in can_reach_critical:
            cut_candidates.append(
                (ts_val, 1, f"Block ToolCall {tc['id']} ({tc.get('tool')}, ts={ts_val})")
            )

    cut_candidates.sort(key=lambda x: (x[0], x[1]))
    if cut_candidates:
        earliest_cut = (
            f"{cut_candidates[0][2]} to sever downstream impact "
            f"({len(impacted_secrets)} secrets, {len(impacted_sinks)} sinks)."
        )
    else:
        earliest_cut = f"Isolate origin node '{node_id}' ({origin_label}) before downstream propagation."

    return {
        "origin_node": {"id": node_id, "label": origin_label, "properties": origin_props},
        "blast_radius_score": score,
        "impacted_node_ids": [nid for nid in dist if nid != node_id],
        "impacted_agents": impacted_agents,
        "impacted_tool_calls": impacted_tool_calls,
        "impacted_artifacts": impacted_artifacts,
        "impacted_secrets": impacted_secrets,
        "impacted_sinks": impacted_sinks,
        "earliest_containment_cut": earliest_cut,
    }
