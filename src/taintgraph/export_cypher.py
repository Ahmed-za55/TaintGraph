"""Export a Relate `.rl` store to an idempotent Neo4j / Relate `.cypher` script."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from taintgraph.schema import SCHEMA_CONSTRAINTS, VECTOR_INDEX_STATEMENTS
from taintgraph.store import TaintStore


def _cypher_literal(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return repr(val)
    if isinstance(val, list):
        return "[" + ", ".join(_cypher_literal(x) for x in val) + "]"
    return json.dumps(str(val))


def _cypher_map(props: dict[str, Any]) -> str:
    items = [f"{k}: {_cypher_literal(v)}" for k, v in sorted(props.items())]
    return "{" + ", ".join(items) + "}"


def export_cypher(
    db_path: str,
    out_path: str | None = None,
    *,
    skip_embeddings: bool = True,
) -> str:
    """Export a `.rl` store to an idempotent `.cypher` script for Neo4j Aura / Desktop / Relate."""
    lines: list[str] = [
        "// TaintGraph Cypher Export (Neo4j Aura / Neo4j Desktop / Relate compatible)",
        f"// Source: {db_path}",
        "",
    ]

    for stmt in SCHEMA_CONSTRAINTS:
        lines.append(f"{stmt};")
    if not skip_embeddings:
        for stmt in VECTOR_INDEX_STATEMENTS:
            lines.append(f"{stmt};")
    lines.append("")

    with TaintStore(db_path, read_only=True) as store:
        raw_nodes = store.execute("MATCH (n) RETURN n AS node, labels(n) AS labels")
        raw_edges = store.execute(
            "MATCH (a)-[r]->(b) "
            "RETURN a.id AS src, b.id AS dst, type(r) AS rel_type, properties(r) AS props"
        )

    for row in raw_nodes:
        props = dict(row["node"])
        if skip_embeddings:
            props.pop("embedding", None)
        labels = list(row["labels"])
        label = labels[0] if labels else "Node"
        nid = props.get("id", "")
        other_props = {k: v for k, v in props.items() if k != "id"}
        if other_props:
            lines.append(
                f"MERGE (n:{label} {{id: {_cypher_literal(nid)}}}) "
                f"SET n += {_cypher_map(other_props)};"
            )
        else:
            lines.append(f"MERGE (n:{label} {{id: {_cypher_literal(nid)}}});")

    lines.append("")
    for edge in raw_edges:
        src = _cypher_literal(edge["src"])
        dst = _cypher_literal(edge["dst"])
        rel_type = str(edge["rel_type"])
        e_props = dict(edge["props"])
        if e_props:
            lines.append(
                f"MATCH (a {{id: {src}}}), (b {{id: {dst}}}) "
                f"MERGE (a)-[r:{rel_type}]->(b) SET r += {_cypher_map(e_props)};"
            )
        else:
            lines.append(
                f"MATCH (a {{id: {src}}}), (b {{id: {dst}}}) "
                f"MERGE (a)-[:{rel_type}]->(b);"
            )

    script = "\n".join(lines) + "\n"
    if out_path is not None:
        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(script, encoding="utf-8")
    return script
