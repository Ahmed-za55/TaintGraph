"""Tests for Sprint 7: Fleet Forensics (`merge`), `export-cypher` round-trip, and SARIF 2.1.0."""

from __future__ import annotations

import json
import threading
import urllib.request
from pathlib import Path

from taintgraph.cli import main as cli_main
from taintgraph.export_cypher import export_cypher
from taintgraph.fleet import merge_stores
from taintgraph.rules import check_cross_session_campaign, run_all_rules
from taintgraph.sarif import generate_markdown_report, generate_sarif
from taintgraph.sdk import TaintSession
from taintgraph.server import create_server
from taintgraph.store import TaintStore

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_RL = PROJECT_ROOT / "data" / "demo_incident.rl"
COVERT_RL = PROJECT_ROOT / "data" / "covert_exfil.rl"
FLEET_RL = PROJECT_ROOT / "data" / "fleet_forensics.rl"
FLEET_JSON = PROJECT_ROOT / "web" / "fleet_graph.json"


def test_merge_deduplicates_shared_iocs_and_triggers_cross_session_campaign(
    tmp_path: Path,
) -> None:
    merged_rl = tmp_path / "merged.rl"
    summary = merge_stores([str(DEMO_RL), str(COVERT_RL)], str(merged_rl))
    assert merged_rl.is_file()
    assert len(summary["sessions"]) == 2

    with TaintStore(merged_rl, read_only=True) as store:
        # Shared SensitiveResource (.env) and UntrustedSource (issue 42) deduplicated to 1 node each
        env_nodes = store.execute(
            "MATCH (s:SensitiveResource {path: '.env'}) RETURN count(s) AS cnt"
        )
        assert env_nodes[0]["cnt"] == 1

        src_nodes = store.execute(
            "MATCH (u:UntrustedSource {uri: 'https://github.com/acme/repo/issues/42'}) "
            "RETURN count(u) AS cnt"
        )
        assert src_nodes[0]["cnt"] == 1

        campaign = check_cross_session_campaign(store)
        assert len(campaign) >= 1
        assert campaign[0].rule_id == "CROSS_SESSION_CAMPAIGN"
        assert campaign[0].severity == "CRITICAL"


def test_merge_clean_non_overlapping_sessions_has_zero_campaign_findings(
    tmp_path: Path,
) -> None:
    s1_rl = tmp_path / "s1.rl"
    s2_rl = tmp_path / "s2.rl"
    merged_rl = tmp_path / "clean_fleet.rl"

    with TaintSession(s1_rl, goal="Summarize README", agent_id="a1") as s1:
        s1.record_untrusted_read("u1", "https://example.com/issue/1")

    with TaintSession(s2_rl, goal="Review changelog", agent_id="a2") as s2:
        s2.record_untrusted_read("u2", "https://example.org/issue/2")

    merge_stores([str(s1_rl), str(s2_rl)], str(merged_rl))
    with TaintStore(merged_rl, read_only=True) as store:
        assert check_cross_session_campaign(store) == []


def test_export_cypher_round_trip_fidelity(tmp_path: Path) -> None:
    cypher_path = tmp_path / "demo_export.cypher"
    reimported_rl = tmp_path / "reimported.rl"

    script = export_cypher(str(DEMO_RL), str(cypher_path), skip_embeddings=False)
    assert cypher_path.is_file()

    # Execute exported statements into a brand-new empty Relate .rl database
    statements = [
        stmt.strip()
        for stmt in script.split(";\n")
        if stmt.strip() and not stmt.strip().startswith("//")
    ]
    with TaintStore(reimported_rl) as store:
        for stmt in statements:
            clean_stmt = "\n".join(
                line for line in stmt.splitlines() if not line.strip().startswith("//")
            ).strip()
            if clean_stmt:
                store.conn.execute(clean_stmt)
        store.conn.commit()

    with TaintStore(DEMO_RL, read_only=True) as orig, TaintStore(
        reimported_rl, read_only=True
    ) as copy:
        orig_nodes = orig.execute("MATCH (n) RETURN count(n) AS cnt")[0]["cnt"]
        copy_nodes = copy.execute("MATCH (n) RETURN count(n) AS cnt")[0]["cnt"]
        orig_edges = orig.execute("MATCH ()-[r]->() RETURN count(r) AS cnt")[0]["cnt"]
        copy_edges = copy.execute("MATCH ()-[r]->() RETURN count(r) AS cnt")[0]["cnt"]
        assert copy_nodes == orig_nodes
        assert copy_edges == orig_edges

        orig_rules = sorted(f.rule_id for f in run_all_rules(orig))
        copy_rules = sorted(f.rule_id for f in run_all_rules(copy))
        assert copy_rules == orig_rules


def test_report_sarif_and_markdown(tmp_path: Path) -> None:
    sarif_path = tmp_path / "report.sarif"
    md_path = tmp_path / "report.md"

    rc_sarif = cli_main(
        ["report", str(DEMO_RL), "--format", "sarif", "--out", str(sarif_path)]
    )
    assert rc_sarif == 0
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert len(run["tool"]["driver"]["rules"]) >= 7
    assert len(run["results"]) == 7
    levels = {r["level"] for r in run["results"]}
    assert levels == {"error", "warning"}

    rc_md = cli_main(["report", str(DEMO_RL), "--format", "md", "--out", str(md_path)])
    assert rc_md == 0
    assert "TaintGraph Forensic Report" in md_path.read_text(encoding="utf-8")


def test_fleet_artifacts_and_server_serving() -> None:
    assert FLEET_RL.is_file()
    assert FLEET_JSON.is_file()

    server = create_server(str(DEMO_RL), host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    try:
        with urllib.request.urlopen(f"{base}/api/scenarios", timeout=5) as resp:
            files = {
                s["file"]
                for s in json.loads(resp.read().decode("utf-8"))["scenarios"]
            }
            assert "fleet_forensics.rl" in files

        with urllib.request.urlopen(
            f"{base}/api/graph?scenario=fleet_forensics.rl", timeout=5
        ) as resp:
            g = json.loads(resp.read().decode("utf-8"))
            assert any(n["label"] == "Session" for n in g["nodes"])
            assert any(f["rule_id"] == "CROSS_SESSION_CAMPAIGN" for f in g["findings"])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
