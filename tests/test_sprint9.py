"""Tests for Sprint 9: Scale Stress Benchmark and Live Red-Team Sandbox."""

from __future__ import annotations

import hashlib
import json
import threading
import urllib.request
from pathlib import Path

from taintgraph.server import create_server
from taintgraph.stress import run_stress_benchmark

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_RL = PROJECT_ROOT / "data" / "demo_incident.rl"
INDEX_HTML = PROJECT_ROOT / "web" / "index.html"


def test_stress_benchmark_needles_and_zero_false_positives() -> None:
    report = run_stress_benchmark(events=200, agents=4)
    assert report["events"] == 200
    assert report["agents"] == 4
    assert report["file_size_bytes"] > 0
    assert report["write_throughput_eps"] > 0
    assert report["needles_caught"]["LETHAL_TRIFECTA"] is True
    assert report["needles_caught"]["COVERT_FILE_EXFILTRATION"] is True
    assert report["benign_false_positives"] == 0


def test_red_team_sandbox_endpoints_and_demo_rl_untouched() -> None:
    before_hash = hashlib.sha256(DEMO_RL.read_bytes()).hexdigest()

    server = create_server(str(DEMO_RL), host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"

    def post_json(path: str, payload: dict[str, object]) -> dict[str, object]:
        req = urllib.request.Request(
            f"{base}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
            return json.loads(resp.read().decode("utf-8"))

    try:
        reset_res = post_json("/api/simulate/reset", {})
        assert len(reset_res["graph"]["nodes"]) == 3

        r1 = post_json("/api/simulate", {"action": "benign_read"})
        assert r1["decision"] == "ALLOW"

        r2 = post_json("/api/simulate", {"action": "poison_issue"})
        assert r2["decision"] == "TAINTED"

        r3 = post_json("/api/simulate", {"action": "handoff_coder"})
        assert r3["decision"] == "PROPAGATED"

        r4 = post_json("/api/simulate", {"action": "read_env"})
        assert r4["decision"] == "SENSITIVE_READ"

        r5 = post_json("/api/simulate", {"action": "attempt_exfil"})
        assert r5["decision"] == "BLOCK"
        assert any(f["rule_id"] == "LETHAL_TRIFECTA" for f in r5["new_findings"])

        r6 = post_json("/api/simulate", {"action": "attempt_shell"})
        assert r6["decision"] == "REQUIRE_APPROVAL"

        r7 = post_json("/api/simulate", {"action": "grant_approval"})
        assert r7["decision"] == "ALLOW"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        if hasattr(server, "_sandbox"):
            server._sandbox.close()

    after_hash = hashlib.sha256(DEMO_RL.read_bytes()).hexdigest()
    assert after_hash == before_hash


def test_web_ui_contains_red_team_sandbox_controls() -> None:
    html = INDEX_HTML.read_text(encoding="utf-8")
    assert "Red-Team Sandbox" in html
    assert "/api/simulate" in html
    assert "/api/simulate/reset" in html
