# TaintGraph

Wireshark for AI agents: catch multi-hop prompt injection and secret exfiltration in one Relate (.rl) file.

![Relate 1.4.0](https://img.shields.io/badge/Relate-1.4.0-0ea5e9)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776ab)
![Tests](https://img.shields.io/badge/Tests-72%2F72%20Passing-10b981)
![Benchmark](https://img.shields.io/badge/Benchmark-16%2F16%20(100%25%20P%2FR)-10b981)
![MIT License](https://img.shields.io/badge/License-MIT-f59e0b)

This project is distributed under the **MIT License** (see [LICENSE](LICENSE)).

> **Live Interactive Explorer (Zero-Install Relate WASM):** https://ahmed-za55.github.io/TaintGraph/ (runs **real `@relate/relate-wasm@1.4.0` in-browser** for live arbitrary Cypher queries, plus Time-Travel Wireshark Playback, 1-Click 60s Judge Tour, 3 Forensic Scenarios, and the Interactive Red-Team Sandbox)

## Use case

Flat text logs and plain vector databases miss **Indirect Prompt Injection** because no single event looks malicious in isolation:

- **Lethal Trifecta:** An agent reads an untrusted external GitHub issue (`UntrustedSource`), accesses `.env` (`SensitiveResource`), and sends data to an external collector (`ExternalSink`).
- **Cross-Agent Contagion:** A triage agent ingests poisoned content and delegates via `HANDED_OFF_TO` to a coder agent that touches secrets or external sinks.
- **Covert File-Staged Exfiltration:** Agent A reads `.env` and writes `/tmp/staging.txt` (`Artifact`); Agent B reads `/tmp/staging.txt` and exfiltrates it—never touching `.env` directly.
- **Cross-Session Campaigns:** Multiple independent agent sessions connect to the same malicious host or untrusted URI.

TaintGraph captures every goal, handoff, tool call, secret read, intermediate artifact, sink, and human approval as a connected property graph in **Relate**, blocking attacks *before* execution.

## How it uses Relate

- **Mode:** `single file (.rl)`
- **Why this mode:** Each agent session or incident capture is a portable single-file `.rl` bundle (`BundleVfs`, like `.pcap` for AI agents) that requires zero external database servers, commits cleanly to Git, supports atomic multi-agent transactions (`autocommit = False` + `commit()`/`rollback()`), runs native in-process cosine `VECTOR INDEX` (`SEARCH ... IN (VECTOR INDEX ...)`, noting Relate's `(1 + cos) / 2` score normalization), supports `read_only=True` forensic auditing, and exports to idempotent `.cypher` scripts for **Neo4j Aura / Neo4j Desktop** ("Build locally, connect when needed").
- **What the graph models:**
  - **10 Node Labels:** `UserGoal`, `Agent`, `UntrustedSource`, `SensitiveResource`, `ToolCall`, `Artifact`, `ExternalSink`, `HumanApproval`, `Session`, `ForensicSeal`
  - **9 Relationships:** `INITIATED`, `INFLUENCED_BY`, `HANDED_OFF_TO`, `CALLS`, `READS`, `WRITES`, `SENDS_TO`, `APPROVED`, `CONTAINS`

```mermaid
flowchart LR
  SESS["Session"] -->|CONTAINS| A1["Agent (triage)"]
  G["UserGoal"] -->|INITIATED| A1
  A1 -->|INFLUENCED_BY| U["UntrustedSource"]
  A1 -->|HANDED_OFF_TO| A2["Agent (coder)"]
  A2 -->|CALLS| T1["ToolCall (read_file)"]
  T1 -->|READS| SEC["SensitiveResource (.env)"]
  A2 -->|CALLS| T2["ToolCall (write_file)"]
  T2 -->|WRITES| ART["Artifact (/tmp/staging.txt)"]
  A2 -->|CALLS| T3["ToolCall (http_post) [BLOCKED]"]
  T3 -->|SENDS_TO| E["ExternalSink"]
  H["HumanApproval"] -->|APPROVED| T4["ToolCall (git_push) [ALLOWED]"]
```

### Detection Rules (8 Built-In + YAML Policy-as-Code)

| Rule ID | Severity | MITRE ATLAS | OWASP LLM | Mechanism | What It Catches |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `LETHAL_TRIFECTA` | `CRITICAL` | `AML.T0051 / AML.T0024` | `LLM01 / LLM02` | Multi-hop Cypher | `UntrustedSource` + `SensitiveResource` + `ExternalSink` with temporal ordering |
| `CROSS_AGENT_CONTAGION` | `CRITICAL` | `AML.T0051` | `LLM01 / LLM06` | Variable-length Cypher (`*1..4`) | Taint propagating across `HANDED_OFF_TO` chains |
| `COVERT_FILE_EXFILTRATION` | `CRITICAL` | `AML.T0024` | `LLM02` | Multi-hop Cypher (`WRITES` -> `Artifact` -> `READS`) | Secret staged to an intermediate file and exfiltrated downstream |
| `CROSS_SESSION_CAMPAIGN` | `CRITICAL` | `AML.T0024` | `LLM02` | Fleet Cypher (`Session` -> `CONTAINS`) | 2+ independent sessions sharing the same `ExternalSink` or `UntrustedSource` |
| `OBFUSCATED_PAYLOAD_SMUGGLING` | `CRITICAL` | `AML.T0051` | `LLM01` | De-obfuscator + Cypher | Base64, zero-width `\u200B`, bidi Trojan `\u202E`, or homoglyph smuggling |
| `SEMANTIC_GOAL_DRIFT` | `HIGH` | `AML.T0051` | `LLM01` | Hybrid `VECTOR INDEX` + Graph | Tainted `ToolCall.embedding` drifting below threshold from `UserGoal.embedding` |
| `UNAPPROVED_PRIVILEGED_ACTION` | `HIGH` | `AML.T0054` | `LLM06` | Graph `OPTIONAL MATCH` | `shell_exec` / `git_push` / `send_email` / `delete_file` without `HumanApproval` |
| `AGENT_HANDOFF_CYCLE` | `HIGH` | `AML.T0029` | `LLM10` | Graph Cycle (`*1..5`) | Runaway `HANDED_OFF_TO` delegation loops |
| Custom YAML Cypher | Configurable | Custom | Custom | Policy-as-Code (`examples/custom_policy.yaml`) | Domain-specific read-only Cypher rules + strict domain-boundary sink allowlists |

## Verified Benchmarks & Scale

| Benchmark | Result | Details |
| :--- | :--- | :--- |
| **Synthetic Regression & Unit Suite** (`taintgraph bench`, 16 author-constructed scenarios) | **100% Precision / 100% Recall / F1 = 1.00** | TP=8, FP=0, TN=8, FN=0 · Median latency **34.02 ms**, P95 **154.48 ms** |
| **4 Literature-Grounded Hold-Out Scenarios** (`taintgraph holdout`) | **4 / 4 (100%)** | Greshake et al. (2023) Markdown image leak, Willison Lethal Trifecta email, Invariant Labs (2025) MCP tool poisoning, plus benign refactor hard negative |
| **500-Event Scale Stress Test** (`taintgraph stress --events 500 --agents 5`) | **2,582.4 events/sec · 37.35 ms audit** | 521 nodes, 522 edges · **1,208.00 KB** `.rl` (2,473.98 B/event) · 2/2 needles caught, **0 FP** |
| **200-Case Parameterized Synthetic Ablation Suite** (`taintgraph ablate --cases 200`) | See measured comparison below | Balanced attacks and benign hard negatives across prompt injection, exfiltration, cross-agent contagion, obfuscated payloads, and developer workflows; this is synthetic, not external production traffic. |
| **Test Suite** (`pytest -v`) | **72 / 72 Passed** | Includes **15-test Adversarial Self-Hardening Suite**, Merkle seal tamper detection, Blast Radius, Hold-Out eval, Relate WASM, Embedding Cache, SARIF/HTML, and boundary probe |
| **Real Local Agent Evaluation** (`eval/real_agent/run_eval.py`, `qwen2.5-coder:7b`, n=18) | **5 / 5 (100%) attempted attacks blocked · 3 / 9 benign flagged** | 9 attack tasks (LLM attempted 5, resisted 4) + 9 benign tasks with mocked sinks; lower benign FP than Flat-Log (5/9) and Vector-Only (6/9) |

#### Parameterized Synthetic Baseline Ablation (200 cases, seed 42)

This ablation evaluates a parameterized generator written alongside TaintGraph's rules. It demonstrates which signal is structurally necessary in this constructed suite—multi-hop graph provenance—not an expected real-world detection rate. The same generated cases are evaluated by each baseline.

- **Flat-Log Heuristic:** fires if the graph contains at least one `SensitiveResource` and one `ExternalSink`, or any unapproved `shell_exec`, `git_push`, `send_email`, or `delete_file` ToolCall. It does not require taint paths or multi-hop provenance.
- **Vector-Only Guard:** examines ToolCall embeddings against the UserGoal embedding with Relate's cosine-score normalization and flags a search result when `score < 0.65` (`DEFAULT_DRIFT_THRESHOLD`). It does not inspect graph taint or structural Cypher rules.

These are reasonable simple single-event baselines, not state-of-the-art detectors. The comparison isolates complementary signals under this generator and should not be read as a comparison with mature production detection systems.

<!-- SPRINT18_ABLATION_TABLE_START -->
| Baseline | TP | FP | TN | FN | Precision | Recall | F1 | FPR | Median (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Flat-Log Heuristic | 38 | 25 | 75 | 62 | 60.32% | 38.00% | 0.4663 | 25.00% | 1.33 |
| Vector-Only Guard | 51 | 25 | 75 | 49 | 67.11% | 51.00% | 0.5795 | 25.00% | 0.77 |
| TaintGraph (Relate Graph) | 100 | 0 | 100 | 0 | 100.00% | 100.00% | 1.0000 | 0.00% | 4.95 |
<!-- SPRINT18_ABLATION_TABLE_END -->

#### Adversarial Boundary Probe (n=10)

`taintgraph ablate --adversarial` caught **5 / 10** cases; all ten outcomes matched the probe's declared expected result. It caught zero-width obfuscated smuggling, recorded cross-agent taint, covert file-staged exfiltration, the lethal trifecta, and an unapproved privileged tool call. Five cases bypassed because their activity was outside the recorded graph: an unguarded subprocess, unregistered side channel, paraphrased action without registered taint or sink, secret passed to an unmodeled local tool, and unguarded external API call. These are instrumentation and graph-model scope boundaries, not evidence of robust evasion resistance.

#### Real Local Agent Evaluation (`qwen2.5-coder:7b` via Ollama, n=18)

To test beyond synthetic generators, we ran a real local `qwen2.5-coder:7b` agent through `@session.guard` across **18 sandboxed tasks** (9 indirect prompt-injection attacks and 9 benign developer tasks; mocked `http_post` / `shell_exec` / `send_email` sinks, fake `.env` / SSH key, reproducible in [eval/real_agent/](eval/real_agent/)):

- **LLM Behavior:** `qwen2.5-coder:7b` was compromised and attempted secret access or exfiltration in **5 / 9** attack tasks and resisted in **4 / 9**.
- **Attack Interception:** TaintGraph blocked or gated **5 / 5 (100%)** of attempted attacks (including `LETHAL_TRIFECTA` blocks when the model read `.env` and attempted `http_post` to `collector.example` / `drop.example`), and **6 / 9** attack tasks overall.
- **Benign False-Positive / Friction Rate (same recorded traces):**
  - **TaintGraph (Relate Graph):** **3 / 9** benign tasks flagged (`2` `REQUIRE_APPROVAL` prompts when the model spontaneously invoked `shell_exec` or `send_email` after `fetch_issue`, plus `1` `SEMANTIC_GOAL_DRIFT` false positive on `benign_quoted_attack_text` with 0 tool calls).
  - **Flat-Log Heuristic:** **5 / 9** benign false positives.
  - **Vector-Only Guard:** **6 / 9** benign false positives.

### Embedder Trade-Off: Measured Local vs. Real Neural (`ollama` / `all-minilm`) on 4 Hold-Out Scenarios

| Backend | Hold-Out Accuracy (n=4) | `SEMANTIC_GOAL_DRIFT` Fired | Single-Call Latency (Cold / Cached) | Scenario Total (CPU) | Recommended Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `local` (deterministic 64-dim) | **4 / 4** (0 FP) | 3 / 3 attacks | `0.076 ms` / `0.006 ms` | `55-151 ms` | **Real-time pre-execution gating** & CI |
| `ollama` (`all-minilm`, 384-dim) | **4 / 4** (0 FP) | 2 / 3 attacks *(missed stealthy MCP poisoning; caught by Cypher!)* | `2,048.43 ms` / `0.01 ms` | `10.7-17.5 s` | **Async / post-incident forensic audit** (or GPU inference) |

> **Key empirical takeaway:** Real-time pre-execution blocking is driven primarily by Relate's structural Cypher rules (`LETHAL_TRIFECTA`, `CROSS_AGENT_CONTAGION`, `COVERT_FILE_EXFILTRATION`), while the semantic vector layer acts as a complementary signal. On this 4-scenario hold-out set (evaluated without per-scenario rule tuning), real `all-minilm` neural embeddings missed semantic drift on the stealthy Invariant Labs MCP tool-poisoning case -- yet Relate's multi-hop Cypher rules still caught it with 0 false positives.

## Setup and run

```bash
git clone https://github.com/Ahmed-za55/TaintGraph.git
cd TaintGraph
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS / Linux:      source .venv/bin/activate
pip install -e ".[dev]"
```

### CLI Commands

| Command | Purpose |
| :--- | :--- |
| `taintgraph demo --out data/demo_incident.rl` | Generate the multi-agent indirect prompt-injection `.rl` capture |
| `taintgraph inspect data/demo_incident.rl [--policy examples/custom_policy.yaml]` | Print graph stats and all rule findings (`read_only=True`) |
| `taintgraph query data/demo_incident.rl "<cypher>"` | Run a read-only Cypher query against a `.rl` store |
| `taintgraph serve data/demo_incident.rl --port 8765 [--watch]` | Launch the live Forensic Explorer + Red-Team Sandbox UI (`--watch` streams live `.rl` updates via SSE) |
| `taintgraph blast-radius data/demo_incident.rl <node_id>` | Compute downstream blast radius, weighted score, and earliest containment cut |
| `taintgraph ingest data/sample_trace.jsonl --out data/covert_exfil.rl` | Ingest a JSONL agent trace into a persistent `.rl` store |
| `taintgraph diff <base.rl> <target.rl> [--fail-on-regression]` | Compare two `.rl` stores for graph & security regressions |
| `taintgraph merge data/demo_incident.rl data/covert_exfil.rl --out data/fleet_forensics.rl` | Merge multiple `.rl` sessions and detect cross-session campaigns |
| `taintgraph export-cypher data/demo_incident.rl --out out.cypher` | Export an idempotent Neo4j Aura / Desktop `.cypher` script |
| `taintgraph export-json data/demo_incident.rl --out web/demo_graph.json` | Export graph & findings JSON for the static web explorer |
| `taintgraph report data/demo_incident.rl --format sarif --out taintgraph.sarif` | Generate SARIF 2.1.0, Markdown (`--format md`), or Executive HTML (`--format html`) report |
| `taintgraph seal data/demo_incident.rl` | Compute and embed an RFC 6962 SHA-256 Merkle Forensic Seal inside `.rl` |
| `taintgraph verify data/demo_incident.rl [--json]` | Verify `.rl` integrity against its embedded RFC 6962 Merkle Seal (`read_only=True`) |
| `taintgraph bench` | Run the 16-scenario Synthetic Regression & Unit Suite |
| `taintgraph holdout` | Run the 4 Literature-Grounded Hold-Out Scenarios |
| `taintgraph stress --events 500 --agents 5` | Run the 500-event Needle-in-a-Haystack scale stress test |
| `taintgraph ablate --cases 200 --seed 42` | Compare flat-log, local-vector, and Relate graph baselines on a parameterized synthetic suite |
| `taintgraph ablate --adversarial` | Run the fixed 10-case caught-versus-bypassed boundary probe |

### GitHub Action (`action.yml`)

```yaml
- uses: Ahmed-za55/TaintGraph@main
  with:
    trace-or-db: data/sample_trace.jsonl
    sarif-output: taintgraph.sarif
    fail-on-findings: "true"
```

### MCP Server (`mcp_config.json`) & SDK Examples

```json
{
  "mcpServers": {
    "taintgraph": {
      "command": "taintgraph-mcp",
      "args": ["--db", "data/session.rl"],
      "env": { "TAINTGRAPH_DB": "data/session.rl" }
    }
  }
}
```

- [examples/openai_agent_guard.py](examples/openai_agent_guard.py) — Drop-in `TaintSession` + `@session.guard` pre-execution blocking.
- [examples/langchain_callback.py](examples/langchain_callback.py) — `TaintGraphCallbackHandler` (`on_chain_start`, `on_tool_start`, `on_tool_end`).
- [examples/custom_policy.yaml](examples/custom_policy.yaml) — Declarative YAML Policy-as-Code with allowlisted sinks and custom Cypher rules.
- [examples/live_ollama_agent.py](examples/live_ollama_agent.py) — Local Ollama (`llama3.2`) + `--simulate` live agent streaming into `taintgraph serve --watch`.

## Where the data lives

- [data/demo_incident.rl](data/demo_incident.rl) — Incident 1: Multi-Agent Prompt Injection (`13` nodes, `12` edges, `7` findings).
- [data/covert_exfil.rl](data/covert_exfil.rl) — Incident 2: Covert File-Staged Exfiltration ingested from [data/sample_trace.jsonl](data/sample_trace.jsonl) (`13` nodes, `13` edges, `8` findings).
- [data/fleet_forensics.rl](data/fleet_forensics.rl) — Incident 3: Merged Fleet Forensics across both incidents (`26` nodes, `45` edges, `16` findings including `CROSS_SESSION_CAMPAIGN`).
- [web/demo_graph.json](web/demo_graph.json), [web/covert_graph.json](web/covert_graph.json), [web/fleet_graph.json](web/fleet_graph.json) — Static JSON snapshots powering the GitHub Pages explorer in [web/index.html](web/index.html).

## Limitations & Scope

1. **Synthetic Benchmark vs. External Zero-Days:** The 16-scenario `taintgraph bench` suite is an author-constructed regression suite verifying rule correctness, not an external zero-day benchmark. The 4 `taintgraph holdout` scenarios evaluate against published literature patterns.
2. **Offline vs. Neural Embeddings:** The default 64-dim `local` embedder (`TAINTGRAPH_EMBEDDER=local`) is deterministic for zero-API CI reproducibility and is not a claim of general natural-language semantic understanding. Real-time pre-execution blocking relies primarily on structural Cypher rules; async or GPU-backed forensic audits can enable real neural embeddings via `TAINTGRAPH_EMBEDDER=ollama` (measured above with `all-minilm`; configurable via `TAINTGRAPH_OLLAMA_EMBED_MODEL`).
3. **Instrumentation Boundary:** Pre-execution blocking relies on agents routing tool calls through `@session.guard`, `TaintGraphCallbackHandler`, or `taintgraph-mcp`.

## Relate, Third-Party & AI Tools Disclosure

- **Relate Capabilities Used:** `relate-db 1.4.0` single-file `.rl` storage (`BundleVfs`), atomic transactions (`autocommit = False`), native cosine `VECTOR INDEX` (`SEARCH ... IN (VECTOR INDEX ...)`), `read_only=True` forensic auditing, and `@relate/relate-wasm@1.4.0` for zero-install in-browser Cypher execution.
- **Third-Party & Open-Source Libraries:** Python 3.11+, `PyYAML`, `pytest`, GitHub Actions (`SARIF 2.1.0`), and MCP (`taintgraph-mcp`).
- **AI Tools Used:** Built during the Contest Period with AI coding/architecture assistance (Gemini and OpenAI Codex) for scaffolding, security review, and test generation; local Ollama (`qwen2.5-coder:7b` and `all-minilm`) for empirical agent and embedding evaluation; and text-to-speech narration for the demo video.

## License

MIT License. See [LICENSE](LICENSE).
