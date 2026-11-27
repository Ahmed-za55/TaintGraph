"""HTTP API & static asset tests for `taintgraph serve`."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from taintgraph.server import create_server

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_RL = PROJECT_ROOT / "data" / "demo_incident.rl"


def test_serve_endpoints_against_demo_incident() -> None:
    assert DEMO_RL.is_file(), "Expected data/demo_incident.rl to exist"
    server = create_server(str(DEMO_RL), host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    base = f"http://127.0.0.1:{port}"
    try:
        # 1. GET / returns 200 HTML containing TaintGraph
        with urllib.request.urlopen(f"{base}/", timeout=5) as resp:
            assert resp.status == 200
            html = resp.read().decode("utf-8")
            assert "TaintGraph" in html

        # 2. GET /api/graph returns 200 JSON with 13 nodes, 12 edges, 7 findings
        with urllib.request.urlopen(f"{base}/api/graph", timeout=5) as resp:
            assert resp.status == 200
            graph = json.loads(resp.read().decode("utf-8"))
            assert graph["mode"] == "live"
            assert len(graph["nodes"]) == 13
            assert len(graph["edges"]) == 12
            assert len(graph["findings"]) == 7

        # 3. POST /api/cypher with MATCH returns real rows
        req = urllib.request.Request(
            f"{base}/api/cypher",
            data=json.dumps(
                {"query": "MATCH (a:Agent) RETURN a.id AS id ORDER BY id"}
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
            cypher_res = json.loads(resp.read().decode("utf-8"))
            assert cypher_res["count"] == 2
            assert cypher_res["rows"] == [
                {"id": "coder-agent"},
                {"id": "triage-agent"},
            ]
            assert "elapsed_ms" in cypher_res

        # 4. POST /api/cypher with mutating CREATE returns HTTP 400
        bad_req = urllib.request.Request(
            f"{base}/api/cypher",
            data=json.dumps({"query": "CREATE (:Evil {id: 'x'})"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(bad_req, timeout=5)
        assert exc_info.value.code == 400
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
