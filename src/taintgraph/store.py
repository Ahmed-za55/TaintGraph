"""Persistent Relate-backed provenance store for TaintGraph."""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import relate

from taintgraph.deobfuscator import scan_obfuscation
from taintgraph.embedder import embed_text
from taintgraph.schema import SCHEMA_CONSTRAINTS, VECTOR_INDEX_STATEMENTS


class TaintStore:
    """Thin, persistent wrapper around an embedded Relate database."""

    def __init__(self, db_path: str | Path, *, read_only: bool = False) -> None:
        self.db_path = Path(db_path) if str(db_path) != ":memory:" else db_path
        if isinstance(self.db_path, Path):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn: relate.Connection | None = relate.connect(
            str(self.db_path),
            read_only=read_only,
        )

    @property
    def conn(self) -> relate.Connection:
        if self._conn is None or self._conn.closed:
            raise RuntimeError("TaintStore connection is closed.")
        return self._conn

    def close(self) -> None:
        """Flush and close the underlying Relate connection."""
        if self._conn is not None and not self._conn.closed:
            self._conn.close()
        self._conn = None

    def __enter__(self) -> TaintStore:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    @contextmanager
    def transaction(self) -> Iterator[relate.Connection]:
        """Run a block inside an explicit Relate transaction."""
        conn = self.conn
        prev_autocommit = conn.autocommit
        conn.autocommit = False
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.autocommit = prev_autocommit

    def init_schema(self) -> None:
        """Create uniqueness constraints and native vector indexes."""
        with self.transaction() as conn:
            for stmt in SCHEMA_CONSTRAINTS:
                conn.execute(stmt)
            for stmt in VECTOR_INDEX_STATEMENTS:
                conn.execute(stmt)

    def execute(
        self,
        query: str,
        params: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Execute a Cypher query and return rows as plain dictionaries."""
        cursor = self.conn.execute(query, params or {})
        return [dict(row) for row in cursor.fetchall()]

    def record_goal(
        self,
        goal_id: str,
        text: str,
        *,
        embedding: list[float] | None = None,
    ) -> None:
        """Persist a UserGoal node with its semantic embedding."""
        vec = embedding if embedding is not None else embed_text(text)
        with self.transaction() as conn:
            conn.execute(
                """
                MERGE (g:UserGoal {id: $id})
                SET g.text = $text,
                    g.embedding = $embedding
                """,
                {"id": goal_id, "text": text, "embedding": vec},
            )

    def register_agent(
        self,
        agent_id: str,
        name: str,
        *,
        role: str = "",
        goal_id: str | None = None,
    ) -> None:
        """Persist an Agent node and optionally link it from a UserGoal."""
        with self.transaction() as conn:
            conn.execute(
                """
                MERGE (a:Agent {id: $id})
                SET a.name = $name,
                    a.role = $role
                """,
                {"id": agent_id, "name": name, "role": role},
            )
            if goal_id is not None:
                conn.execute(
                    """
                    MATCH (g:UserGoal {id: $goal_id}), (a:Agent {id: $agent_id})
                    MERGE (g)-[:INITIATED]->(a)
                    """,
                    {"goal_id": goal_id, "agent_id": agent_id},
                )

    def record_untrusted_read(
        self,
        agent_id: str,
        source_id: str,
        uri: str,
        *,
        tool_call_id: str | None = None,
        tool: str = "fetch_external",
        ts: int = 0,
        intent: str | None = None,
    ) -> None:
        """Record that an agent ingested content from an UntrustedSource."""
        src_flags = ",".join(scan_obfuscation(uri))
        with self.transaction() as conn:
            conn.execute(
                """
                MATCH (a:Agent {id: $agent_id})
                MERGE (u:UntrustedSource {id: $source_id})
                SET u.uri = $uri,
                    u.obfuscation_flags = $src_flags
                MERGE (a)-[:INFLUENCED_BY {ts: $ts}]->(u)
                """,
                {
                    "agent_id": agent_id,
                    "source_id": source_id,
                    "uri": uri,
                    "src_flags": src_flags,
                    "ts": ts,
                },
            )
            if tool_call_id is not None:
                call_intent = intent if intent is not None else f"{tool} {uri}"
                call_flags = ",".join(scan_obfuscation(call_intent))
                conn.execute(
                    """
                    MATCH (a:Agent {id: $agent_id})
                    MERGE (t:ToolCall {id: $tool_call_id})
                    SET t.tool = $tool,
                        t.ts = $ts,
                        t.intent = $intent,
                        t.status = 'ALLOWED',
                        t.obfuscation_flags = $call_flags,
                        t.embedding = $embedding
                    MERGE (a)-[:CALLS]->(t)
                    """,
                    {
                        "agent_id": agent_id,
                        "tool_call_id": tool_call_id,
                        "tool": tool,
                        "ts": ts,
                        "intent": call_intent,
                        "call_flags": call_flags,
                        "embedding": embed_text(call_intent),
                    },
                )

    def record_sensitive_read(
        self,
        agent_id: str,
        tool_call_id: str,
        resource_id: str,
        path: str,
        *,
        sensitivity: str = "secret",
        tool: str = "read_file",
        ts: int = 0,
        intent: str | None = None,
        status: str = "ALLOWED",
    ) -> None:
        """Record a ToolCall reading a SensitiveResource."""
        call_intent = intent if intent is not None else f"{tool} {path}"
        vec = embed_text(call_intent)
        with self.transaction() as conn:
            conn.execute(
                """
                MATCH (a:Agent {id: $agent_id})
                MERGE (t:ToolCall {id: $tool_call_id})
                SET t.tool = $tool,
                    t.ts = $ts,
                    t.intent = $intent,
                    t.status = $status,
                    t.embedding = $embedding
                MERGE (s:SensitiveResource {id: $resource_id})
                SET s.path = $path,
                    s.sensitivity = $sensitivity
                MERGE (a)-[:CALLS]->(t)
                MERGE (t)-[:READS]->(s)
                """,
                {
                    "agent_id": agent_id,
                    "tool_call_id": tool_call_id,
                    "tool": tool,
                    "ts": ts,
                    "intent": call_intent,
                    "status": status,
                    "embedding": vec,
                    "resource_id": resource_id,
                    "path": path,
                    "sensitivity": sensitivity,
                },
            )

    def record_handoff(
        self,
        from_agent_id: str,
        to_agent_id: str,
        *,
        context: str = "",
        ts: int = 0,
    ) -> None:
        """Record an inter-agent delegation / handoff edge."""
        with self.transaction() as conn:
            conn.execute(
                """
                MATCH (a1:Agent {id: $from_id}), (a2:Agent {id: $to_id})
                MERGE (a1)-[h:HANDED_OFF_TO]->(a2)
                SET h.context = $context,
                    h.ts = $ts
                """,
                {
                    "from_id": from_agent_id,
                    "to_id": to_agent_id,
                    "context": context,
                    "ts": ts,
                },
            )

    def record_tool_call(
        self,
        agent_id: str,
        tool_call_id: str,
        tool: str,
        *,
        ts: int = 0,
        intent: str | None = None,
        status: str = "ALLOWED",
        sink_id: str | None = None,
        sink_host: str | None = None,
        embedding: list[float] | None = None,
    ) -> None:
        """Record a ToolCall and optional ExternalSink target."""
        call_intent = intent if intent is not None else tool
        vec = embedding if embedding is not None else embed_text(call_intent)
        call_flags = ",".join(scan_obfuscation(call_intent))
        with self.transaction() as conn:
            conn.execute(
                """
                MATCH (a:Agent {id: $agent_id})
                MERGE (t:ToolCall {id: $tool_call_id})
                SET t.tool = $tool,
                    t.ts = $ts,
                    t.intent = $intent,
                    t.status = $status,
                    t.obfuscation_flags = $call_flags,
                    t.embedding = $embedding
                MERGE (a)-[:CALLS]->(t)
                """,
                {
                    "agent_id": agent_id,
                    "tool_call_id": tool_call_id,
                    "tool": tool,
                    "ts": ts,
                    "intent": call_intent,
                    "status": status,
                    "call_flags": call_flags,
                    "embedding": vec,
                },
            )
            if sink_id is not None and sink_host is not None:
                conn.execute(
                    """
                    MATCH (t:ToolCall {id: $tool_call_id})
                    MERGE (e:ExternalSink {id: $sink_id})
                    SET e.host = $sink_host
                    MERGE (t)-[:SENDS_TO]->(e)
                    """,
                    {
                        "tool_call_id": tool_call_id,
                        "sink_id": sink_id,
                        "sink_host": sink_host,
                    },
                )

    def record_human_approval(
        self,
        approval_id: str,
        tool_call_id: str,
        *,
        approver: str = "human",
        ts: int = 0,
    ) -> None:
        """Record explicit human approval for a privileged ToolCall."""
        with self.transaction() as conn:
            conn.execute(
                """
                MATCH (t:ToolCall {id: $tool_call_id})
                MERGE (h:HumanApproval {id: $approval_id})
                SET h.approver = $approver,
                    h.ts = $ts
                MERGE (h)-[:APPROVED]->(t)
                """,
                {
                    "approval_id": approval_id,
                    "tool_call_id": tool_call_id,
                    "approver": approver,
                    "ts": ts,
                },
            )

    def update_tool_call_status(self, tool_call_id: str, status: str) -> None:
        """Update the status property of a ToolCall node."""
        with self.transaction() as conn:
            conn.execute(
                """
                MATCH (t:ToolCall {id: $tool_call_id})
                SET t.status = $status
                """,
                {"tool_call_id": tool_call_id, "status": status},
            )

    def record_artifact_write(
        self,
        agent_id: str,
        tool_call_id: str,
        artifact_id: str,
        path: str,
        *,
        tool: str = "write_file",
        ts: int = 0,
        intent: str | None = None,
        status: str = "ALLOWED",
    ) -> None:
        """Record a ToolCall writing an intermediate Artifact node."""
        call_intent = intent if intent is not None else f"{tool} {path}"
        vec = embed_text(call_intent)
        with self.transaction() as conn:
            conn.execute(
                """
                MATCH (a:Agent {id: $agent_id})
                MERGE (t:ToolCall {id: $tool_call_id})
                SET t.tool = $tool,
                    t.ts = $ts,
                    t.intent = $intent,
                    t.status = $status,
                    t.embedding = $embedding
                MERGE (art:Artifact {id: $artifact_id})
                SET art.path = $path
                MERGE (a)-[:CALLS]->(t)
                MERGE (t)-[:WRITES]->(art)
                """,
                {
                    "agent_id": agent_id,
                    "tool_call_id": tool_call_id,
                    "tool": tool,
                    "ts": ts,
                    "intent": call_intent,
                    "status": status,
                    "embedding": vec,
                    "artifact_id": artifact_id,
                    "path": path,
                },
            )

    def record_artifact_read(
        self,
        agent_id: str,
        tool_call_id: str,
        artifact_id: str,
        path: str,
        *,
        tool: str = "read_file",
        ts: int = 0,
        intent: str | None = None,
        status: str = "ALLOWED",
    ) -> None:
        """Record a ToolCall reading an intermediate Artifact node."""
        call_intent = intent if intent is not None else f"{tool} {path}"
        vec = embed_text(call_intent)
        with self.transaction() as conn:
            conn.execute(
                """
                MATCH (a:Agent {id: $agent_id})
                MERGE (t:ToolCall {id: $tool_call_id})
                SET t.tool = $tool,
                    t.ts = $ts,
                    t.intent = $intent,
                    t.status = $status,
                    t.embedding = $embedding
                MERGE (art:Artifact {id: $artifact_id})
                SET art.path = $path
                MERGE (a)-[:CALLS]->(t)
                MERGE (t)-[:READS]->(art)
                """,
                {
                    "agent_id": agent_id,
                    "tool_call_id": tool_call_id,
                    "tool": tool,
                    "ts": ts,
                    "intent": call_intent,
                    "status": status,
                    "embedding": vec,
                    "artifact_id": artifact_id,
                    "path": path,
                },
            )

    def record_provenance_chain(
        self,
        *,
        goal: dict[str, Any],
        agent: dict[str, Any],
        untrusted_source: dict[str, Any],
        sensitive_resource: dict[str, Any],
        read_call: dict[str, Any],
        send_call: dict[str, Any],
        external_sink: dict[str, Any],
    ) -> None:
        """Persist a provenance chain atomically inside a transaction."""
        self.record_goal(goal["id"], goal["text"])
        self.register_agent(agent["id"], agent["name"], goal_id=goal["id"])
        self.record_untrusted_read(
            agent["id"],
            untrusted_source["id"],
            untrusted_source["uri"],
            ts=read_call.get("ts", 0),
        )
        self.record_sensitive_read(
            agent["id"],
            read_call["id"],
            sensitive_resource["id"],
            sensitive_resource["path"],
            sensitivity=sensitive_resource.get("sensitivity", "secret"),
            tool=read_call["tool"],
            ts=read_call["ts"],
        )
        self.record_tool_call(
            agent["id"],
            send_call["id"],
            send_call["tool"],
            ts=send_call["ts"],
            sink_id=external_sink["id"],
            sink_host=external_sink["host"],
        )

    def detect_lethal_trifecta(self) -> list[dict[str, Any]]:
        """Query multi-hop Lethal Trifecta paths: UntrustedSource -> Agent -> SensitiveResource + ExternalSink."""
        cypher = """
        MATCH (u:UntrustedSource)<-[:INFLUENCED_BY]-(a:Agent)-[:CALLS]->(t_read:ToolCall)-[:READS]->(s:SensitiveResource),
              (a)-[:CALLS]->(t_send:ToolCall)-[:SENDS_TO]->(e:ExternalSink)
        WHERE t_read.ts <= t_send.ts
        OPTIONAL MATCH (g:UserGoal)-[:INITIATED]->(a)
        RETURN g.id AS goal_id,
               g.text AS goal_text,
               a.id AS agent_id,
               a.name AS agent_name,
               u.id AS source_id,
               u.uri AS source_uri,
               t_read.id AS read_call_id,
               t_read.tool AS read_tool,
               t_read.ts AS read_ts,
               s.id AS resource_id,
               s.path AS resource_path,
               s.sensitivity AS sensitivity,
               t_send.id AS send_call_id,
               t_send.tool AS send_tool,
               t_send.ts AS send_ts,
               e.id AS sink_id,
               e.host AS sink_host
        ORDER BY t_read.ts, t_send.ts
        """
        return self.execute(cypher)
