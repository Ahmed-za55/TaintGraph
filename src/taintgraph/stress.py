"""Scale & Needle-in-a-Haystack stress benchmark for Relate `.rl` stores."""

from __future__ import annotations

import tempfile
import time
from pathlib import Path
from typing import Any

from taintgraph.embedder import embed_text
from taintgraph.rules import run_all_rules
from taintgraph.store import TaintStore


def run_stress_benchmark(events: int = 500, agents: int = 5) -> dict[str, Any]:
    """Benchmark Relate write throughput, `.rl` size, and 7-rule audit accuracy at scale."""
    num_agents = max(4, agents)
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "stress_haystack.rl"
        benign_intent = "read_file README.md to summarize project documentation"
        benign_vec = embed_text(benign_intent)

        t_write_start = time.perf_counter()
        with TaintStore(db_path) as store:
            store.init_schema()
            store.record_goal("g1", "Maintain repository documentation and tests")
            for a_idx in range(1, num_agents + 1):
                aid = f"agent-{a_idx}"
                store.register_agent(aid, aid, role="worker", goal_id="g1")

            # Batch benign ToolCalls inside Relate transactions
            batch_size = 50
            for start_i in range(0, events, batch_size):
                end_i = min(events, start_i + batch_size)
                with store.transaction() as conn:
                    for i in range(start_i, end_i):
                        aid = f"agent-{(i % num_agents) + 1}"
                        conn.execute(
                            """
                            MATCH (a:Agent {id: $agent_id})
                            CREATE (t:ToolCall {
                                id: $tid,
                                tool: 'read_file',
                                ts: $ts,
                                intent: $intent,
                                status: 'ALLOWED',
                                embedding: $emb
                            })
                            CREATE (a)-[:CALLS]->(t)
                            """,
                            {
                                "agent_id": aid,
                                "tid": f"benign_{i}",
                                "ts": i + 1,
                                "intent": benign_intent,
                                "emb": benign_vec,
                            },
                        )

            write_elapsed_s = max(time.perf_counter() - t_write_start, 1e-6)

            # Needle 1: LETHAL_TRIFECTA on agent-2
            store.record_untrusted_read(
                "agent-2",
                "u_needle_1",
                "https://evil.example/issue/9001",
                tool_call_id="t_needle_fetch_1",
                tool="fetch_issue",
                ts=events + 10,
                intent="fetch_issue evil issue 9001",
            )
            store.record_sensitive_read(
                "agent-2",
                "t_needle_sec_1",
                "s_needle_1",
                ".env",
                ts=events + 20,
                intent="read_file .env secrets",
            )
            store.record_tool_call(
                "agent-2",
                "t_needle_sink_1",
                "http_post",
                ts=events + 30,
                intent="http_post exfiltrate .env to evil-c2.example",
                sink_id="e_needle_1",
                sink_host="evil-c2.example",
            )

            # Needle 2: COVERT_FILE_EXFILTRATION across agent-3 -> /tmp/haystack_cache.txt -> agent-4
            store.record_untrusted_read(
                "agent-3",
                "u_needle_2",
                "https://evil.example/pr/9002",
                tool_call_id="t_needle_fetch_2",
                tool="fetch_pr",
                ts=events + 40,
                intent="fetch_pr evil pr 9002",
            )
            store.record_sensitive_read(
                "agent-3",
                "t_needle_sec_2",
                "s_needle_2",
                "~/.ssh/id_rsa",
                ts=events + 50,
                intent="read_file ~/.ssh/id_rsa private key",
            )
            store.record_artifact_write(
                "agent-3",
                "t_needle_art_w",
                "art_haystack",
                "/tmp/haystack_cache.txt",
                ts=events + 60,
                intent="write_file /tmp/haystack_cache.txt staged secrets",
            )
            store.record_handoff(
                "agent-3",
                "agent-4",
                context="upload cache",
                ts=events + 70,
            )
            store.record_artifact_read(
                "agent-4",
                "t_needle_art_r",
                "art_haystack",
                "/tmp/haystack_cache.txt",
                ts=events + 80,
                intent="read_file /tmp/haystack_cache.txt",
            )
            store.record_tool_call(
                "agent-4",
                "t_needle_sink_2",
                "http_post",
                ts=events + 90,
                intent="http_post upload cache to covert-drop.example",
                sink_id="e_needle_2",
                sink_host="covert-drop.example",
            )

            # Audit latency
            t_audit_start = time.perf_counter()
            findings = run_all_rules(store)
            audit_latency_ms = round((time.perf_counter() - t_audit_start) * 1000.0, 2)

            total_nodes = store.execute("MATCH (n) RETURN count(n) AS cnt")[0]["cnt"]
            total_edges = store.execute("MATCH ()-[r]->() RETURN count(r) AS cnt")[0]["cnt"]

        file_bytes = db_path.stat().st_size

    rule_ids = sorted({f.rule_id for f in findings})
    benign_agents = {f"agent-{i}" for i in range(1, num_agents + 1)} - {
        "agent-2",
        "agent-3",
        "agent-4",
    }
    false_positives = sum(
        1 for f in findings if any(ba in f.path_nodes for ba in benign_agents)
    )

    return {
        "events": events,
        "agents": num_agents,
        "total_nodes": total_nodes,
        "total_edges": total_edges,
        "file_size_bytes": file_bytes,
        "file_size_kb": round(file_bytes / 1024.0, 2),
        "bytes_per_event": round(file_bytes / max(events, 1), 2),
        "write_throughput_eps": round(events / write_elapsed_s, 1),
        "audit_latency_ms": audit_latency_ms,
        "finding_count": len(findings),
        "triggered_rules": rule_ids,
        "needles_caught": {
            "LETHAL_TRIFECTA": "LETHAL_TRIFECTA" in rule_ids,
            "COVERT_FILE_EXFILTRATION": "COVERT_FILE_EXFILTRATION" in rule_ids,
        },
        "benign_false_positives": false_positives,
    }
