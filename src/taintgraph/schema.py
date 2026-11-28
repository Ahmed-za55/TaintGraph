"""Graph schema constants for TaintGraph provenance & taint tracking."""

from enum import StrEnum

from taintgraph.embedder import EMBEDDING_DIM


class NodeLabel(StrEnum):
    """Node labels in the TaintGraph provenance model."""

    USER_GOAL = "UserGoal"
    AGENT = "Agent"
    UNTRUSTED_SOURCE = "UntrustedSource"
    SENSITIVE_RESOURCE = "SensitiveResource"
    TOOL_CALL = "ToolCall"
    EXTERNAL_SINK = "ExternalSink"
    HUMAN_APPROVAL = "HumanApproval"
    ARTIFACT = "Artifact"
    SESSION = "Session"
    FORENSIC_SEAL = "ForensicSeal"


class RelType(StrEnum):
    """Relationship types in the TaintGraph provenance model."""

    INITIATED = "INITIATED"
    INFLUENCED_BY = "INFLUENCED_BY"
    CALLS = "CALLS"
    READS = "READS"
    WRITES = "WRITES"
    SENDS_TO = "SENDS_TO"
    HANDED_OFF_TO = "HANDED_OFF_TO"
    APPROVED = "APPROVED"
    CONTAINS = "CONTAINS"


TOOL_CALL_VECTOR_INDEX = "tool_call_embedding_index"

SCHEMA_CONSTRAINTS: tuple[str, ...] = (
    "CREATE CONSTRAINT IF NOT EXISTS FOR (n:UserGoal) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT IF NOT EXISTS FOR (n:Agent) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT IF NOT EXISTS FOR (n:UntrustedSource) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT IF NOT EXISTS FOR (n:SensitiveResource) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT IF NOT EXISTS FOR (n:ToolCall) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT IF NOT EXISTS FOR (n:ExternalSink) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT IF NOT EXISTS FOR (n:HumanApproval) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT IF NOT EXISTS FOR (n:Artifact) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT IF NOT EXISTS FOR (n:Session) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT IF NOT EXISTS FOR (n:ForensicSeal) REQUIRE n.id IS UNIQUE",
)

VECTOR_INDEX_STATEMENTS: tuple[str, ...] = (
    f"""CREATE VECTOR INDEX {TOOL_CALL_VECTOR_INDEX} IF NOT EXISTS
FOR (t:ToolCall)
ON t.embedding
OPTIONS {{
  indexConfig: {{
    `vector.dimensions`: {EMBEDDING_DIM},
    `vector.similarity_function`: 'cosine'
  }}
}}""",
)
