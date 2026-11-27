"""Fleet forensics: merge multiple `.rl` stores into a deduplicated fleet graph."""

from __future__ import annotations

import hashlib
from dataclasses import asdict
from pathlib import Path
from typing import Any

from taintgraph.rules import run_all_rules
from taintgraph.store import TaintStore

_SHARED_LABELS = frozenset({"ExternalSink", "UntrustedSource", "SensitiveResource"})


def _shared_node_id(label: str, props: dict[str, Any]) -> str:
    if label == "ExternalSink":
        key = str(props.get("host", props.get("id", "")))
        return f"sink__{key}"
    if label == "UntrustedSource":
        uri = str(props.get("uri", props.get("id", "")))
        digest = hashlib.blake2b(uri.encode("utf-8"), digest_size=6).hexdigest()
        return f"src__{digest}"
    if label == "SensitiveResource":
        path = str(props.get("path", props.get("id", "")))
        return f"res__{path}"
    return str(props.get("id", ""))


def merge_stores(db_paths: list[str], out_path: str) -> dict[str, Any]:
    """Merge multiple `.rl` stores into a single fleet `.rl` store with shared threat IOCs."""
    target = Path(out_path)
    if target.exists():
        target.unlink()

    session_summaries: list[dict[str, Any]] = []

    with TaintStore(target) as out_store:
        out_store.init_schema()

        for idx, src_path in enumerate(db_paths, start=1):
            sess_id = f"sess_{idx}"
            src_name = Path(src_path).name

            with TaintStore(src_path, read_only=True) as src_store:
                raw_nodes = src_store.execute("MATCH (n) RETURN n AS node, labels(n) AS labels")
                raw_edges = src_store.execute(
                    "MATCH (a)-[r]->(b) "
                    "RETURN a.id AS src, b.id AS dst, type(r) AS rel_type, properties(r) AS props"
                )

            id_map: dict[str, str] = {}
            session_scoped_ids: list[str] = []

            with out_store.transaction() as conn:
                conn.execute(
                    """
                    MERGE (s:Session {id: $id})
                    SET s.source_file = $source_file
                    """,
                    {"id": sess_id, "source_file": src_name},
                )

                for row in raw_nodes:
                    props = dict(row["node"])
                    labels = list(row["labels"])
                    label = labels[0] if labels else "Node"
                    orig_id = str(props.get("id", ""))

                    if label in _SHARED_LABELS:
                        new_id = _shared_node_id(label, props)
                    else:
                        new_id = f"{sess_id}__{orig_id}"
                        session_scoped_ids.append(new_id)

                    id_map[orig_id] = new_id
                    node_props = dict(props)
                    node_props["id"] = new_id

                    conn.execute(
                        f"MERGE (n:{label} {{id: $id}}) SET n = $props",
                        {"id": new_id, "props": node_props},
                    )

                for scoped_id in session_scoped_ids:
                    conn.execute(
                        """
                        MATCH (s:Session {id: $sid}), (n {id: $nid})
                        MERGE (s)-[:CONTAINS]->(n)
                        """,
                        {"sid": sess_id, "nid": scoped_id},
                    )

                for edge in raw_edges:
                    new_src = id_map.get(str(edge["src"]))
                    new_dst = id_map.get(str(edge["dst"]))
                    if not new_src or not new_dst:
                        continue
                    rel_type = str(edge["rel_type"])
                    e_props = dict(edge["props"])
                    if e_props:
                        conn.execute(
                            f"""
                            MATCH (a {{id: $src}}), (b {{id: $dst}})
                            MERGE (a)-[r:{rel_type}]->(b)
                            SET r = $props
                            """,
                            {"src": new_src, "dst": new_dst, "props": e_props},
                        )
                    else:
                        conn.execute(
                            f"""
                            MATCH (a {{id: $src}}), (b {{id: $dst}})
                            MERGE (a)-[:{rel_type}]->(b)
                            """,
                            {"src": new_src, "dst": new_dst},
                        )

            session_summaries.append(
                {
                    "session_id": sess_id,
                    "source_file": src_name,
                    "nodes_imported": len(raw_nodes),
                    "edges_imported": len(raw_edges),
                }
            )

        node_count = out_store.execute("MATCH (n) RETURN count(n) AS cnt")[0]["cnt"]
        edge_count = out_store.execute("MATCH ()-[r]->() RETURN count(r) AS cnt")[0]["cnt"]
        findings = [asdict(f) for f in run_all_rules(out_store)]

    return {
        "out_path": str(target),
        "sessions": session_summaries,
        "node_count": node_count,
        "edge_count": edge_count,
        "findings": findings,
    }
