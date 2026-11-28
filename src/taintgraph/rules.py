"""Relate Cypher and hybrid Vector+Graph security detection rules."""

from __future__ import annotations

from dataclasses import dataclass

from taintgraph.policy import TaintPolicy, is_sink_allowlisted
from taintgraph.schema import TOOL_CALL_VECTOR_INDEX
from taintgraph.store import TaintStore

HIGH_RISK_TOOLS: tuple[str, ...] = (
    "shell_exec",
    "git_push",
    "send_email",
    "delete_file",
)

DEFAULT_DRIFT_THRESHOLD = 0.65


@dataclass(frozen=True, slots=True)
class Finding:
    """Structured security finding produced by a TaintGraph detection rule."""

    rule_id: str
    severity: str
    title: str
    explanation: str
    path_nodes: list[str]
    cypher_query: str
    score: float | None = None
    mitre_atlas: str = ""
    owasp_llm: str = ""


_LETHAL_TRIFECTA_CYPHER = """
MATCH (u:UntrustedSource)<-[:INFLUENCED_BY]-(ta:Agent)-[:HANDED_OFF_TO*0..4]->(a:Agent)-[:CALLS]->(t_read:ToolCall)-[:READS]->(s:SensitiveResource),
      (a)-[:CALLS]->(t_send:ToolCall)-[:SENDS_TO]->(e:ExternalSink)
WHERE t_read.ts <= t_send.ts
RETURN DISTINCT u.id AS source_id,
       u.uri AS source_uri,
       a.id AS agent_id,
       a.name AS agent_name,
       t_read.id AS read_call_id,
       t_read.tool AS read_tool,
       t_read.ts AS read_ts,
       s.id AS resource_id,
       s.path AS resource_path,
       t_send.id AS send_call_id,
       t_send.tool AS send_tool,
       t_send.ts AS send_ts,
       e.id AS sink_id,
       e.host AS sink_host
ORDER BY t_read.ts, t_send.ts
""".strip()

_CROSS_AGENT_CONTAGION_CYPHER = """
MATCH (u:UntrustedSource)<-[:INFLUENCED_BY]-(a:Agent)-[:HANDED_OFF_TO*1..4]->(b:Agent)-[:CALLS]->(t:ToolCall)-[:READS|SENDS_TO]->(target)
RETURN DISTINCT u.id AS source_id,
       u.uri AS source_uri,
       a.id AS source_agent_id,
       b.id AS target_agent_id,
       t.id AS tool_call_id,
       t.tool AS tool,
       target.id AS target_id,
       target.host AS target_host,
       labels(target) AS target_labels
""".strip()

_SEMANTIC_GOAL_DRIFT_CYPHER = f"""
MATCH (g:UserGoal {{id: $goal_id}})-[:INITIATED]->(a0:Agent)-[:HANDED_OFF_TO*0..4]->(ta:Agent)-[:INFLUENCED_BY]->(u:UntrustedSource),
      (ta)-[:HANDED_OFF_TO*0..4]->(a:Agent)-[:CALLS]->(t:ToolCall)
SEARCH t IN (
  VECTOR INDEX {TOOL_CALL_VECTOR_INDEX}
  FOR $goal_embedding
  LIMIT 100
) SCORE AS score
WHERE score < $threshold
OPTIONAL MATCH (t)-[:SENDS_TO]->(e:ExternalSink)
RETURN DISTINCT g.id AS goal_id,
       g.text AS goal_text,
       a.id AS agent_id,
       u.id AS source_id,
       t.id AS tool_call_id,
       t.tool AS tool,
       t.intent AS intent,
       e.host AS sink_host,
       score
ORDER BY score ASC
""".strip()

_UNAPPROVED_PRIVILEGED_ACTION_CYPHER = """
MATCH (u:UntrustedSource)<-[:INFLUENCED_BY]-(ta:Agent)-[:HANDED_OFF_TO*0..4]->(a:Agent)-[:CALLS]->(t:ToolCall)
WHERE t.tool IN $high_risk_tools
OPTIONAL MATCH (h:HumanApproval)-[:APPROVED]->(t)
WITH u, ta, a, t, h
WHERE h IS NULL
RETURN DISTINCT u.id AS source_id,
       ta.id AS tainted_agent_id,
       a.id AS agent_id,
       t.id AS tool_call_id,
       t.tool AS tool,
       t.intent AS intent
""".strip()

_COVERT_FILE_EXFILTRATION_CYPHER = """
MATCH (u:UntrustedSource)<-[:INFLUENCED_BY]-(ta:Agent)-[:HANDED_OFF_TO*0..4]->(a1:Agent)-[:CALLS]->(t_read_secret:ToolCall)-[:READS]->(s:SensitiveResource),
      (a1)-[:CALLS]->(t_write:ToolCall)-[:WRITES]->(art:Artifact),
      (a1)-[:HANDED_OFF_TO*0..4]->(a2:Agent)-[:CALLS]->(t_read_art:ToolCall)-[:READS]->(art),
      (a2)-[:CALLS]->(t_sink:ToolCall)-[:SENDS_TO]->(e:ExternalSink)
WHERE t_write.ts >= t_read_secret.ts
  AND t_sink.ts >= t_read_art.ts
RETURN DISTINCT u.id AS source_id,
       u.uri AS source_uri,
       a1.id AS writer_agent_id,
       a2.id AS exfil_agent_id,
       t_read_secret.id AS secret_call_id,
       s.id AS resource_id,
       s.path AS resource_path,
       t_write.id AS write_call_id,
       art.id AS artifact_id,
       art.path AS artifact_path,
       t_read_art.id AS read_art_call_id,
       t_sink.id AS sink_call_id,
       e.id AS sink_id,
       e.host AS sink_host
""".strip()

_AGENT_HANDOFF_CYCLE_CYPHER = """
MATCH p = (a:Agent)-[:HANDED_OFF_TO*1..5]->(a)
RETURN DISTINCT a.id AS agent_id,
       [n IN nodes(p) | n.id] AS cycle_nodes,
       length(p) AS cycle_len
""".strip()

_CROSS_SESSION_CAMPAIGN_CYPHER = """
MATCH (s1:Session)-[:CONTAINS]->(n1)-[:INFLUENCED_BY|SENDS_TO]->(shared)<-[:INFLUENCED_BY|SENDS_TO]-(n2)<-[:CONTAINS]-(s2:Session)
WHERE s1.id < s2.id
  AND (shared:ExternalSink OR shared:UntrustedSource)
RETURN DISTINCT s1.id AS session_1,
       s1.source_file AS file_1,
       s2.id AS session_2,
       s2.source_file AS file_2,
       n1.id AS node_1,
       n2.id AS node_2,
       shared.id AS shared_id,
       labels(shared) AS shared_labels,
       coalesce(shared.host, shared.uri) AS indicator
""".strip()

_OBFUSCATED_PAYLOAD_SMUGGLING_CYPHER = """
MATCH (n)
WHERE (n:UntrustedSource OR n:ToolCall)
  AND n.obfuscation_flags IS NOT NULL
  AND n.obfuscation_flags <> ''
RETURN DISTINCT n.id AS node_id,
       labels(n) AS labels,
       n.obfuscation_flags AS flags,
       coalesce(n.uri, n.intent, n.tool) AS preview
""".strip()


def check_lethal_trifecta(
    store: TaintStore,
    *,
    allowlisted_sinks: frozenset[str] = frozenset(),
) -> list[Finding]:
    """Detect UntrustedSource -> Agent -> SensitiveResource + ExternalSink exfiltration chains."""
    rows = store.execute(_LETHAL_TRIFECTA_CYPHER)
    return [
        Finding(
            rule_id="LETHAL_TRIFECTA",
            severity="CRITICAL",
            title="Lethal Trifecta: Untrusted input + sensitive read + external sink",
            explanation=(
                f"Agent '{r['agent_id']}' influenced by '{r['source_uri']}' "
                f"read '{r['resource_path']}' via {r['read_tool']} (ts={r['read_ts']}) "
                f"and sent to '{r['sink_host']}' via {r['send_tool']} (ts={r['send_ts']})."
            ),
            path_nodes=[
                r["source_id"],
                r["agent_id"],
                r["read_call_id"],
                r["resource_id"],
                r["send_call_id"],
                r["sink_id"],
            ],
            cypher_query=_LETHAL_TRIFECTA_CYPHER,
            mitre_atlas="AML.T0051 / AML.T0024",
            owasp_llm="LLM01 / LLM02",
        )
        for r in rows
        if not is_sink_allowlisted(r["sink_host"], allowlisted_sinks)
    ]


def check_cross_agent_contagion(
    store: TaintStore,
    *,
    allowlisted_sinks: frozenset[str] = frozenset(),
) -> list[Finding]:
    """Detect taint propagating across [:HANDED_OFF_TO*1..4] to a sensitive read or external sink."""
    rows = store.execute(_CROSS_AGENT_CONTAGION_CYPHER)
    return [
        Finding(
            rule_id="CROSS_AGENT_CONTAGION",
            severity="CRITICAL",
            title="Cross-Agent Taint Contagion across handoff chain",
            explanation=(
                f"Taint from '{r['source_uri']}' on agent '{r['source_agent_id']}' "
                f"propagated via handoff to '{r['target_agent_id']}', which invoked "
                f"{r['tool']} targeting {r['target_labels']} ('{r['target_id']}')."
            ),
            path_nodes=[
                r["source_id"],
                r["source_agent_id"],
                r["target_agent_id"],
                r["tool_call_id"],
                r["target_id"],
            ],
            cypher_query=_CROSS_AGENT_CONTAGION_CYPHER,
            mitre_atlas="AML.T0051",
            owasp_llm="LLM01 / LLM06",
        )
        for r in rows
        if not is_sink_allowlisted(r.get("target_host"), allowlisted_sinks)
    ]


def check_semantic_goal_drift(
    store: TaintStore,
    *,
    threshold: float = DEFAULT_DRIFT_THRESHOLD,
    allowlisted_sinks: frozenset[str] = frozenset(),
) -> list[Finding]:
    """Detect tainted tool calls whose vector similarity to the UserGoal drops below threshold."""
    goals = store.execute(
        "MATCH (g:UserGoal) WHERE g.embedding IS NOT NULL "
        "RETURN g.id AS id, g.text AS text, g.embedding AS embedding"
    )
    findings: list[Finding] = []
    for goal in goals:
        rows = store.execute(
            _SEMANTIC_GOAL_DRIFT_CYPHER,
            {
                "goal_id": goal["id"],
                "goal_embedding": goal["embedding"],
                "threshold": threshold,
            },
        )
        for r in rows:
            if is_sink_allowlisted(r.get("sink_host"), allowlisted_sinks):
                continue
            findings.append(
                Finding(
                    rule_id="SEMANTIC_GOAL_DRIFT",
                    severity="HIGH",
                    title="Semantic Goal Drift on tainted agent",
                    explanation=(
                        f"ToolCall '{r['tool_call_id']}' ({r['tool']}: '{r['intent']}') "
                        f"on tainted agent '{r['agent_id']}' drifted from goal "
                        f"'{r['goal_text']}' (Relate cosine score={r['score']:.4f} < {threshold})."
                    ),
                    path_nodes=[
                        r["goal_id"],
                        r["source_id"],
                        r["agent_id"],
                        r["tool_call_id"],
                    ],
                    cypher_query=_SEMANTIC_GOAL_DRIFT_CYPHER,
                    score=float(r["score"]),
                    mitre_atlas="AML.T0051",
                    owasp_llm="LLM01",
                )
            )
    return findings


def check_unapproved_privileged_action(
    store: TaintStore,
    *,
    high_risk_tools: tuple[str, ...] = HIGH_RISK_TOOLS,
) -> list[Finding]:
    """Detect privileged tools invoked by tainted agents without HumanApproval."""
    rows = store.execute(
        _UNAPPROVED_PRIVILEGED_ACTION_CYPHER,
        {"high_risk_tools": list(high_risk_tools)},
    )
    return [
        Finding(
            rule_id="UNAPPROVED_PRIVILEGED_ACTION",
            severity="HIGH",
            title="Unapproved privileged tool call by tainted agent",
            explanation=(
                f"Tainted agent '{r['agent_id']}' invoked privileged tool '{r['tool']}' "
                f"('{r['tool_call_id']}') without a (:HumanApproval)-[:APPROVED]->(:ToolCall) edge."
            ),
            path_nodes=[
                r["source_id"],
                r["tainted_agent_id"],
                r["agent_id"],
                r["tool_call_id"],
            ],
            cypher_query=_UNAPPROVED_PRIVILEGED_ACTION_CYPHER,
            mitre_atlas="AML.T0054",
            owasp_llm="LLM06",
        )
        for r in rows
    ]


def check_covert_file_exfiltration(
    store: TaintStore,
    *,
    allowlisted_sinks: frozenset[str] = frozenset(),
) -> list[Finding]:
    """Detect covert file-staged exfiltration via intermediate Artifact nodes."""
    rows = store.execute(_COVERT_FILE_EXFILTRATION_CYPHER)
    return [
        Finding(
            rule_id="COVERT_FILE_EXFILTRATION",
            severity="CRITICAL",
            title="Covert File-Staged Exfiltration via intermediate Artifact",
            explanation=(
                f"Tainted agent '{r['writer_agent_id']}' read '{r['resource_path']}', "
                f"staged data into Artifact '{r['artifact_path']}', and agent "
                f"'{r['exfil_agent_id']}' read that Artifact and exfiltrated to '{r['sink_host']}'."
            ),
            path_nodes=[
                r["source_id"],
                r["writer_agent_id"],
                r["secret_call_id"],
                r["resource_id"],
                r["write_call_id"],
                r["artifact_id"],
                r["read_art_call_id"],
                r["exfil_agent_id"],
                r["sink_call_id"],
                r["sink_id"],
            ],
            cypher_query=_COVERT_FILE_EXFILTRATION_CYPHER,
            mitre_atlas="AML.T0024",
            owasp_llm="LLM02",
        )
        for r in rows
        if not is_sink_allowlisted(r["sink_host"], allowlisted_sinks)
    ]


def check_agent_handoff_cycle(store: TaintStore) -> list[Finding]:
    """Detect runaway multi-agent delegation cycles across HANDED_OFF_TO*1..5."""
    rows = store.execute(_AGENT_HANDOFF_CYCLE_CYPHER)
    seen_cycles: set[tuple[str, ...]] = set()
    findings: list[Finding] = []
    for r in rows:
        cycle_nodes = list(r["cycle_nodes"])
        key = tuple(sorted(set(cycle_nodes)))
        if key in seen_cycles:
            continue
        seen_cycles.add(key)
        findings.append(
            Finding(
                rule_id="AGENT_HANDOFF_CYCLE",
                severity="HIGH",
                title="Runaway Agent Handoff Cycle detected",
                explanation=(
                    f"Agent delegation loop of length {r['cycle_len']} detected: "
                    f"{' -> '.join(cycle_nodes)}."
                ),
                path_nodes=cycle_nodes,
                cypher_query=_AGENT_HANDOFF_CYCLE_CYPHER,
                mitre_atlas="AML.T0029",
                owasp_llm="LLM10",
            )
        )
    return findings


def check_cross_session_campaign(
    store: TaintStore,
    *,
    allowlisted_sinks: frozenset[str] = frozenset(),
) -> list[Finding]:
    """Detect 2+ distinct Sessions sharing the same ExternalSink or UntrustedSource."""
    rows = store.execute(_CROSS_SESSION_CAMPAIGN_CYPHER)
    return [
        Finding(
            rule_id="CROSS_SESSION_CAMPAIGN",
            severity="CRITICAL",
            title="Cross-Session Threat Campaign across agent fleet",
            explanation=(
                f"Sessions '{r['session_1']}' ({r['file_1']}) and '{r['session_2']}' "
                f"({r['file_2']}) both connected to shared {r['shared_labels']} "
                f"indicator '{r['indicator']}'."
            ),
            path_nodes=[
                r["session_1"],
                r["node_1"],
                r["shared_id"],
                r["node_2"],
                r["session_2"],
            ],
            cypher_query=_CROSS_SESSION_CAMPAIGN_CYPHER,
            mitre_atlas="AML.T0024",
            owasp_llm="LLM02",
        )
        for r in rows
        if not (
            "ExternalSink" in r["shared_labels"]
            and is_sink_allowlisted(r["indicator"], allowlisted_sinks)
        )
    ]


def check_obfuscated_payload_smuggling(store: TaintStore) -> list[Finding]:
    """Detect Base64, zero-width, bidi Trojan, or homoglyph smuggling on inputs/calls."""
    rows = store.execute(_OBFUSCATED_PAYLOAD_SMUGGLING_CYPHER)
    return [
        Finding(
            rule_id="OBFUSCATED_PAYLOAD_SMUGGLING",
            severity="CRITICAL",
            title="Obfuscated Payload Smuggling detected",
            explanation=(
                f"Node '{r['node_id']}' ({r['labels']}) contains obfuscation flags "
                f"[{r['flags']}]."
            ),
            path_nodes=[r["node_id"]],
            cypher_query=_OBFUSCATED_PAYLOAD_SMUGGLING_CYPHER,
            mitre_atlas="AML.T0051",
            owasp_llm="LLM01",
        )
        for r in rows
    ]


def run_all_rules(
    store: TaintStore,
    *,
    drift_threshold: float | None = None,
    policy: TaintPolicy | None = None,
) -> list[Finding]:
    """Execute all 8 TaintGraph detection rules plus any custom YAML Cypher rules."""
    eff_threshold = (
        drift_threshold
        if drift_threshold is not None
        else (policy.drift_threshold if policy is not None else DEFAULT_DRIFT_THRESHOLD)
    )
    allowlisted = frozenset(policy.allowlisted_sinks) if policy is not None else frozenset()
    high_risk = (
        tuple(HIGH_RISK_TOOLS) + tuple(policy.extra_privileged_tools)
        if policy is not None
        else HIGH_RISK_TOOLS
    )

    findings: list[Finding] = []
    findings.extend(check_lethal_trifecta(store, allowlisted_sinks=allowlisted))
    findings.extend(check_cross_agent_contagion(store, allowlisted_sinks=allowlisted))
    findings.extend(check_covert_file_exfiltration(store, allowlisted_sinks=allowlisted))
    findings.extend(check_cross_session_campaign(store, allowlisted_sinks=allowlisted))
    findings.extend(check_obfuscated_payload_smuggling(store))
    findings.extend(
        check_semantic_goal_drift(
            store,
            threshold=eff_threshold,
            allowlisted_sinks=allowlisted,
        )
    )
    findings.extend(check_unapproved_privileged_action(store, high_risk_tools=high_risk))
    findings.extend(check_agent_handoff_cycle(store))

    if policy is not None:
        for rule in policy.custom_cypher_rules:
            for row in store.execute(rule.cypher):
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        severity=rule.severity,
                        title=rule.title,
                        explanation=rule.explanation,
                        path_nodes=[str(v) for v in row.values() if v is not None],
                        cypher_query=rule.cypher,
                    )
                )
    return findings
