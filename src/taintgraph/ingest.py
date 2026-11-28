"""JSONL agent execution trace ingestor for TaintGraph."""

from __future__ import annotations

import json
import re
from dataclasses import asdict
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from taintgraph.rules import run_all_rules
from taintgraph.store import TaintStore

_SENSITIVE_RE = re.compile(
    r"(^|/)\.?env(\.[^/]+)?$|\.(pem|p12|key)$|id_rsa|id_ed25519|secrets?\.json|secret|credential|token|apikey|api_key|password",
    re.IGNORECASE,
)
_UNTRUSTED_RE = re.compile(
    r"^(https?://|.*(issue|email|webhook))",
    re.IGNORECASE,
)
_SINK_TOOLS = frozenset({"http_post", "send_email", "webhook", "upload", "curl", "exfil"})
_WRITE_TOOLS = frozenset({"write_file", "save_file", "write_artifact"})


def _slug_id(prefix: str, value: str, cache: dict[str, str]) -> str:
    if value not in cache:
        cache[value] = f"{prefix}_{len(cache) + 1}"
    return cache[value]


def _extract_host(target: str) -> str:
    if "://" in target:
        return urlparse(target).netloc or target
    return target


def ingest_jsonl(trace_path: str | Path, out_db: str | Path) -> dict[str, Any]:
    """Parse a JSONL agent trace and persist it to a single-file `.rl` Relate store."""
    src = Path(trace_path)
    target_db = Path(out_db)
    if target_db.exists():
        target_db.unlink()

    lines = [
        json.loads(line)
        for line in src.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    known_agents: set[str] = set()
    known_artifacts: dict[str, str] = {}
    source_ids: dict[str, str] = {}
    resource_ids: dict[str, str] = {}
    sink_ids: dict[str, str] = {}
    goal_id_default = "g_ingested"
    call_seq = 0

    with TaintStore(target_db) as store:
        store.init_schema()

        def ensure_agent(agent_id: str) -> None:
            if agent_id and agent_id not in known_agents:
                store.register_agent(agent_id, agent_id)
                known_agents.add(agent_id)

        for entry in lines:
            event = str(entry.get("event", "tool_call")).lower()
            ts = int(entry.get("ts", 0))
            agent = str(entry.get("agent", "default-agent"))
            tool = str(entry.get("tool", event))
            raw_target = str(entry.get("target", ""))
            target = raw_target.replace("\\", "/")
            if target.startswith("./"):
                target = target[2:]
            intent = str(entry.get("intent", "") or f"{tool} {raw_target}".strip())

            if event == "goal":
                gid = str(entry.get("goal_id", goal_id_default))
                store.record_goal(gid, str(entry.get("goal", target or intent)))
                if entry.get("agent"):
                    store.register_agent(agent, agent, goal_id=gid)
                    known_agents.add(agent)
                continue

            if event in {"register_agent", "agent"}:
                store.register_agent(
                    agent,
                    str(entry.get("name", agent)),
                    role=str(entry.get("role", "")),
                    goal_id=entry.get("goal_id"),
                )
                known_agents.add(agent)
                continue

            if event == "handoff":
                to_agent = str(entry["to_agent"])
                ensure_agent(agent)
                ensure_agent(to_agent)
                store.record_handoff(
                    agent,
                    to_agent,
                    context=str(entry.get("context", intent)),
                    ts=ts,
                )
                continue

            if event == "approval":
                store.record_human_approval(
                    str(entry.get("approval_id", f"app_{ts}")),
                    str(entry["tool_call_id"]),
                    approver=str(entry.get("approver", "human")),
                    ts=ts,
                )
                continue

            ensure_agent(agent)
            call_seq += 1
            call_id = str(entry.get("tool_call_id", f"tc_{call_seq}"))

            if tool in _SINK_TOOLS or event in {"sink", "network_send", "http_post"}:
                host = _extract_host(target or "external.example")
                sid = _slug_id("sink", host, sink_ids)
                store.record_tool_call(
                    agent,
                    call_id,
                    tool,
                    ts=ts,
                    intent=intent,
                    sink_id=sid,
                    sink_host=host,
                )
            elif event in {"write_file", "write_artifact", "artifact_write"} or tool in _WRITE_TOOLS:
                art_id = _slug_id("art", target, known_artifacts)
                store.record_artifact_write(
                    agent,
                    call_id,
                    art_id,
                    target,
                    tool=tool,
                    ts=ts,
                    intent=intent,
                )
            elif _SENSITIVE_RE.search(target):
                rid = _slug_id("sec", target, resource_ids)
                store.record_sensitive_read(
                    agent,
                    call_id,
                    rid,
                    target,
                    tool=tool,
                    ts=ts,
                    intent=intent,
                )
            elif target in known_artifacts or event in {"read_artifact", "artifact_read"}:
                art_id = _slug_id("art", target, known_artifacts)
                store.record_artifact_read(
                    agent,
                    call_id,
                    art_id,
                    target,
                    tool=tool,
                    ts=ts,
                    intent=intent,
                )
            elif _UNTRUSTED_RE.search(target) or event == "untrusted_read":
                uid = _slug_id("src", target, source_ids)
                store.record_untrusted_read(
                    agent,
                    uid,
                    target,
                    tool_call_id=call_id,
                    tool=tool,
                    ts=ts,
                    intent=intent,
                )
            else:
                store.record_tool_call(
                    agent,
                    call_id,
                    tool,
                    ts=ts,
                    intent=intent,
                )

        node_count = store.execute("MATCH (n) RETURN count(n) AS cnt")[0]["cnt"]
        edge_count = store.execute("MATCH ()-[r]->() RETURN count(r) AS cnt")[0]["cnt"]
        findings = [asdict(f) for f in run_all_rules(store)]

    return {
        "db_path": str(target_db),
        "events_processed": len(lines),
        "node_count": node_count,
        "edge_count": edge_count,
        "findings": findings,
    }
