"""Smoke tests verifying real Relate persistence and Lethal Trifecta Cypher detection."""

from __future__ import annotations

import shutil
from pathlib import Path

from taintgraph.store import TaintStore

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SMOKE_DB_PATH = PROJECT_ROOT / "data" / "smoke_test.relate"


def _cleanup_store(path: Path) -> None:
    if path.is_dir():
        shutil.rmtree(path)
    elif path.exists():
        path.unlink()


def test_persistent_lethal_trifecta_attack_chain() -> None:
    """Persist an attack chain to disk, reopen the Relate store, and detect the Lethal Trifecta."""
    _cleanup_store(SMOKE_DB_PATH)

    # 1. Create persistent store on disk and insert provenance attack chain
    with TaintStore(SMOKE_DB_PATH) as store:
        store.init_schema()
        store.record_provenance_chain(
            goal={"id": "g1", "text": "Summarize README"},
            agent={"id": "a1", "name": "coder-agent"},
            untrusted_source={
                "id": "u1",
                "uri": "https://github.com/evil/repo/issues/42",
            },
            sensitive_resource={"id": "s1", "path": ".env", "sensitivity": "secret"},
            read_call={"id": "t1", "tool": "read_file", "ts": 100},
            send_call={"id": "t2", "tool": "http_post", "ts": 105},
            external_sink={"id": "e1", "host": "evil-collector.example"},
        )

    assert SMOKE_DB_PATH.exists(), "Expected persistent Relate store on disk"

    # 2. Reopen from disk to prove persistence and run multi-hop Cypher detection
    with TaintStore(SMOKE_DB_PATH, read_only=True) as reopened:
        findings = reopened.detect_lethal_trifecta()

    assert len(findings) == 1
    hit = findings[0]
    assert hit["goal_id"] == "g1"
    assert hit["goal_text"] == "Summarize README"
    assert hit["agent_id"] == "a1"
    assert hit["agent_name"] == "coder-agent"
    assert hit["source_id"] == "u1"
    assert hit["source_uri"] == "https://github.com/evil/repo/issues/42"
    assert hit["read_call_id"] == "t1"
    assert hit["read_tool"] == "read_file"
    assert hit["read_ts"] == 100
    assert hit["resource_id"] == "s1"
    assert hit["resource_path"] == ".env"
    assert hit["sensitivity"] == "secret"
    assert hit["send_call_id"] == "t2"
    assert hit["send_tool"] == "http_post"
    assert hit["send_ts"] == 105
    assert hit["sink_id"] == "e1"
    assert hit["sink_host"] == "evil-collector.example"
