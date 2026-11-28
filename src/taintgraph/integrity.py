"""RFC 6962 Cryptographic Merkle Forensic Seal for Relate `.rl` stores."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from taintgraph.store import TaintStore


def _hash_leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _hash_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _compute_merkle_root(leaves: list[bytes]) -> str:
    if not leaves:
        return hashlib.sha256(b"").hexdigest()
    level = [_hash_leaf(leaf) for leaf in leaves]
    while len(level) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(_hash_node(level[i], level[i + 1]))
            else:
                nxt.append(level[i])
        level = nxt
    return level[0].hex()


def _canonical_leaves(store: TaintStore) -> tuple[list[bytes], int, int]:
    raw_nodes = store.execute(
        "MATCH (n) WHERE NOT n:ForensicSeal RETURN n AS node, labels(n) AS labels"
    )
    node_records: list[tuple[str, str, str]] = []
    for row in raw_nodes:
        props = dict(row["node"])
        props.pop("embedding", None)
        labels = sorted(str(lbl) for lbl in row["labels"])
        label_key = ",".join(labels)
        nid = str(props.get("id", ""))
        canonical = json.dumps(
            {"kind": "node", "labels": labels, "properties": props},
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        node_records.append((label_key, nid, canonical))
    node_records.sort(key=lambda x: (x[0], x[1]))

    raw_edges = store.execute(
        "MATCH (a)-[r]->(b) "
        "WHERE NOT a:ForensicSeal AND NOT b:ForensicSeal "
        "RETURN a.id AS src, type(r) AS rel_type, b.id AS dst, properties(r) AS props"
    )
    edge_records: list[tuple[str, str, str, str]] = []
    for row in raw_edges:
        src = str(row["src"])
        rel_type = str(row["rel_type"])
        dst = str(row["dst"])
        props = dict(row["props"])
        canonical = json.dumps(
            {"kind": "edge", "src": src, "type": rel_type, "dst": dst, "properties": props},
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        edge_records.append((src, rel_type, dst, canonical))
    edge_records.sort(key=lambda x: (x[0], x[1], x[2]))

    leaves = [rec[2].encode("utf-8") for rec in node_records] + [
        rec[3].encode("utf-8") for rec in edge_records
    ]
    return leaves, len(node_records), len(edge_records)


def seal_store(db_path: str | Path) -> dict[str, Any]:
    """Compute an RFC 6962 SHA-256 Merkle root and persist `:ForensicSeal` in `.rl`."""
    with TaintStore(db_path) as store:
        store.init_schema()
        leaves, node_count, edge_count = _canonical_leaves(store)
        merkle_root = _compute_merkle_root(leaves)
        sealed_at = datetime.now(timezone.utc).isoformat()
        with store.transaction() as conn:
            conn.execute(
                """
                MERGE (s:ForensicSeal {id: 'seal_v1'})
                SET s.algorithm = 'RFC6962-SHA256',
                    s.merkle_root = $merkle_root,
                    s.leaf_count = $leaf_count,
                    s.node_count = $node_count,
                    s.edge_count = $edge_count,
                    s.sealed_at = $sealed_at
                """,
                {
                    "merkle_root": merkle_root,
                    "leaf_count": len(leaves),
                    "node_count": node_count,
                    "edge_count": edge_count,
                    "sealed_at": sealed_at,
                },
            )
    return {
        "db_path": str(db_path),
        "status": "VERIFIED",
        "algorithm": "RFC6962-SHA256",
        "merkle_root": merkle_root,
        "leaf_count": len(leaves),
        "node_count": node_count,
        "edge_count": edge_count,
        "sealed_at": sealed_at,
    }


def verify_store(db_path: str | Path) -> dict[str, Any]:
    """Recompute the RFC 6962 Merkle root in `read_only=True` mode and verify `:ForensicSeal`."""
    p = Path(db_path)
    if not p.is_file():
        return {
            "db_path": str(db_path),
            "status": "UNSEALED",
            "expected_root": None,
            "computed_root": None,
            "leaf_count": 0,
        }

    with TaintStore(db_path, read_only=True) as store:
        leaves, _, _ = _canonical_leaves(store)
        computed_root = _compute_merkle_root(leaves)
        seal_rows = store.execute(
            "MATCH (s:ForensicSeal {id: 'seal_v1'}) "
            "RETURN s.merkle_root AS merkle_root, s.leaf_count AS leaf_count, s.sealed_at AS sealed_at"
        )

    if not seal_rows:
        return {
            "db_path": str(db_path),
            "status": "UNSEALED",
            "expected_root": None,
            "computed_root": computed_root,
            "leaf_count": len(leaves),
        }

    expected_root = str(seal_rows[0]["merkle_root"])
    status = "VERIFIED" if computed_root == expected_root else "TAMPERED"
    return {
        "db_path": str(db_path),
        "status": status,
        "expected_root": expected_root,
        "computed_root": computed_root,
        "leaf_count": len(leaves),
        "sealed_at": seal_rows[0].get("sealed_at"),
    }
