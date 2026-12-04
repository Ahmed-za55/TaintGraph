"""Tests for Sprint 17: Thread-Safe Embedding Cache & Batch Ollama /api/embed."""

from __future__ import annotations

import math
from unittest.mock import patch

import pytest

from taintgraph.embedder import (
    EMBEDDING_DIM,
    clear_embed_cache,
    embed_cache_stats,
    embed_text,
    embed_texts,
)


def test_embed_cache_hits_and_zero_duplicate_backend_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clear_embed_cache()
    monkeypatch.setenv("TAINTGRAPH_EMBEDDER", "local")

    with patch("taintgraph.embedder._embed_local", wraps=lambda t: [1.0] + [0.0] * 63) as spy:
        v1 = embed_text("Summarize README")
        v2 = embed_text("Summarize README")
        assert v1 == v2
        assert spy.call_count == 1

    stats = embed_cache_stats()
    assert stats["misses"] == 1
    assert stats["hits"] == 1
    assert stats["size"] == 1


def test_embed_texts_batch_preserves_order_and_normalizes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clear_embed_cache()
    monkeypatch.setenv("TAINTGRAPH_EMBEDDER", "local")
    inputs = [
        "Summarize README",
        "read_file .env",
        "http_post evil-collector.example",
        "Summarize README",  # duplicate hits cache
    ]
    vecs = embed_texts(inputs)
    assert len(vecs) == 4
    assert vecs[0] == vecs[3]
    for v in vecs:
        assert len(v) == EMBEDDING_DIM
        norm = math.sqrt(sum(x * x for x in v))
        assert abs(norm - 1.0) < 1e-6

    # Also verify Ollama batch endpoint path
    clear_embed_cache()
    monkeypatch.setenv("TAINTGRAPH_EMBEDDER", "ollama")
    fake_batch = [[1.0] + [0.0] * 63, [0.0, 1.0] + [0.0] * 62]
    with patch("taintgraph.embedder._embed_ollama_batch", return_value=fake_batch) as batch_spy:
        out = embed_texts(["alpha", "beta"])
        assert batch_spy.call_count == 1
        assert out == fake_batch
