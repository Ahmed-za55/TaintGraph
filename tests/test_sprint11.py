"""Tests for Sprint 11: Blast Radius, SSE --watch Stream, and Live Ollama Agent."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import re
import subprocess
import tempfile
import threading
import urllib.request
from pathlib import Path

from taintgraph.blast_radius import compute_blast_radius
from taintgraph.cli import main as cli_main
from taintgraph.server import create_server

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_RL = PROJECT_ROOT / "data" / "demo_incident.rl"
INDEX_HTML = PROJECT_ROOT / "web" / "index.html"
OLLAMA_EXAMPLE = PROJECT_ROOT / "examples" / "live_ollama_agent.py"


def test_compute_blast_radius_and_cli() -> None:
    report = compute_blast_radius(str(DEMO_RL), "u1")
    assert report["origin_node"]["id"] == "u1"
    assert report["blast_radius_score"] > 0
    agent_ids = {a["id"] for a in report["impacted_agents"]}
    assert {"triage-agent", "coder-agent"} <= agent_ids
    sink_ids = {s["id"] for s in report["impacted_sinks"]}
    assert "e1" in sink_ids
    assert report["earliest_containment_cut"]
    tool_ids = {t["id"] for t in report["impacted_tool_calls"]}
    assert "t_benign_readme" not in tool_ids
    assert "t_benign_readme" not in report["earliest_containment_cut"]

    rc = cli_main(["blast-radius", str(DEMO_RL), "u1", "--json"])
    assert rc == 0


def test_server_blast_radius_and_sse_stream() -> None:
    server = create_server(str(DEMO_RL), host="127.0.0.1", port=0, watch=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    try:
        with urllib.request.urlopen(f"{base}/api/blast-radius?node_id=u1", timeout=5) as resp:
            assert resp.status == 200
            br = json.loads(resp.read().decode("utf-8"))
            assert br["blast_radius_score"] > 0
            assert "e1" in br["impacted_node_ids"]

        with urllib.request.urlopen(f"{base}/api/stream", timeout=5) as resp:
            assert resp.status == 200
            assert "text/event-stream" in resp.headers.get("Content-Type", "")
            first_line = resp.readline().decode("utf-8")
            assert "event: graph_update" in first_line
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        if hasattr(server, "_sandbox"):
            server._sandbox.close()


def test_live_ollama_agent_simulate_blocks_exfiltration(tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location("live_ollama_agent", OLLAMA_EXAMPLE)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    out_rl = tmp_path / "live_capture.rl"
    res = mod.run_live_agent(str(out_rl), simulate=True, delay=0.0)
    assert out_rl.is_file()
    assert "LETHAL_TRIFECTA" in res["blocked_rules"]


def test_web_index_inline_js_syntax() -> None:
    html = INDEX_HTML.read_text(encoding="utf-8")
    m = re.search(r"<script>([\s\S]*)</script>", html)
    assert m is not None
    tmp_js = pathlib.Path(tempfile.gettempdir()) / "tg_sprint11_check.js"
    tmp_js.write_text(m.group(1), encoding="utf-8")
    res = subprocess.run(["node", "--check", str(tmp_js)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
