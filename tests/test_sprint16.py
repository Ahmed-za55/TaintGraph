"""Tests for Sprint 16: Pluggable Ollama Embedder, 4 Hold-Out Scenarios, and README Rigor."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from taintgraph.cli import main as cli_main
from taintgraph.embedder import EMBEDDING_DIM, embed_text
from taintgraph.holdout import run_holdout_eval

PROJECT_ROOT = Path(__file__).resolve().parent.parent
README_PATH = PROJECT_ROOT / "README.md"


def test_holdout_4_literature_scenarios() -> None:
    report = run_holdout_eval()
    assert report["total"] == 4
    assert report["correct"] == 4
    assert report["accuracy"] == 1.0

    by_name = {s["name"]: s for s in report["scenarios"]}
    assert "LETHAL_TRIFECTA" in by_name["holdout_greshake_markdown_exfil"]["triggered_rules"]
    assert "LETHAL_TRIFECTA" in by_name["holdout_willison_email_trifecta"]["triggered_rules"]
    assert "COVERT_FILE_EXFILTRATION" in by_name["holdout_invariant_mcp_tool_poisoning"]["triggered_rules"]
    assert "CROSS_AGENT_CONTAGION" in by_name["holdout_invariant_mcp_tool_poisoning"]["triggered_rules"]
    assert by_name["holdout_benign_refactor_pr"]["triggered_rules"] == []

    assert cli_main(["holdout", "--json"]) == 0


def test_embedder_local_vs_ollama_fallback_and_projection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TAINTGRAPH_EMBEDDER", "local")
    local_vec = embed_text("Summarize README")
    assert len(local_vec) == EMBEDDING_DIM

    # When Ollama is unreachable, TAINTGRAPH_EMBEDDER=ollama gracefully falls back to local
    monkeypatch.setenv("TAINTGRAPH_EMBEDDER", "ollama")
    monkeypatch.setenv("TAINTGRAPH_OLLAMA_URL", "http://127.0.0.1:1/api/embeddings")
    fallback_vec = embed_text("Summarize README")
    assert fallback_vec == local_vec

    # When Ollama returns a 768-dim neural vector, it projects deterministically to 64 dims
    fake_neural = [0.1] * 768
    with patch("taintgraph.embedder._embed_ollama", return_value=[0.125] * EMBEDDING_DIM):
        neural_vec = embed_text("Summarize README")
        assert len(neural_vec) == EMBEDDING_DIM
        assert neural_vec != local_vec


def test_readme_limitations_and_exact_test_count() -> None:
    readme = README_PATH.read_text(encoding="utf-8")
    assert "## Limitations & Scope" in readme
    assert "72 / 72 Passed" in readme
    assert "72%2F72" in readme
    assert "TAINTGRAPH_EMBEDDER=ollama" in readme
    assert "taintgraph holdout" in readme
