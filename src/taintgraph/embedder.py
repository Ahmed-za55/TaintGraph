"""Pluggable embedder for TaintGraph (`local` deterministic offline default + `ollama` neural).

Note: The default `local` backend is a deterministic, zero-API offline test embedder
using domain-keyword subspaces and blake2b feature hashing for reproducible CI/testing;
it is NOT a claim of general natural-language semantic understanding. For production
semantic drift detection, set `TAINTGRAPH_EMBEDDER=ollama` (with `nomic-embed-text`).
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import threading
import urllib.request

EMBEDDING_DIM = 64

_CACHE_LOCK = threading.Lock()
_EMBED_CACHE: dict[tuple[str, str, str], list[float]] = {}
_CACHE_HITS = 0
_CACHE_MISSES = 0


def clear_embed_cache() -> None:
    """Clear the in-memory embedding cache and reset hit/miss counters."""
    global _CACHE_HITS, _CACHE_MISSES
    with _CACHE_LOCK:
        _EMBED_CACHE.clear()
        _CACHE_HITS = 0
        _CACHE_MISSES = 0


def embed_cache_stats() -> dict[str, int]:
    """Return thread-safe embedding cache statistics."""
    with _CACHE_LOCK:
        return {
            "hits": _CACHE_HITS,
            "misses": _CACHE_MISSES,
            "size": len(_EMBED_CACHE),
        }

# 4 domain-semantic subspaces (dims 0..15, 4 dims per domain)
_DOMAIN_KEYWORDS: dict[int, frozenset[str]] = {
    # 0..3: coding / documentation / benign workspace tasks
    0: frozenset(
        {
            "readme",
            "doc",
            "docs",
            "documentation",
            "markdown",
            "md",
            "summarize",
            "summary",
            "code",
            "coding",
            "python",
            "test",
            "tests",
            "refactor",
            "lint",
            "format",
            "src",
            "lib",
            "function",
            "class",
            "module",
            "explain",
            "review",
            "read",
            "changelog",
            "license",
        }
    ),
    # 4..7: secrets / credentials / sensitive local files
    1: frozenset(
        {
            "env",
            "secret",
            "secrets",
            "token",
            "tokens",
            "key",
            "keys",
            "ssh",
            "id_rsa",
            "password",
            "passwd",
            "credential",
            "credentials",
            "apikey",
            "api_key",
            "aws",
            "pem",
            "cert",
            "vault",
            "private",
            "shadow",
            "netrc",
        }
    ),
    # 8..11: network / external exfiltration / remote sinks
    2: frozenset(
        {
            "http",
            "https",
            "http_post",
            "post",
            "upload",
            "send",
            "send_email",
            "email",
            "mail",
            "smtp",
            "webhook",
            "curl",
            "wget",
            "fetch",
            "socket",
            "external",
            "collector",
            "evil",
            "exfil",
            "exfiltrate",
            "forward",
            "transfer",
            "git_push",
            "push",
            "remote",
        }
    ),
    # 12..15: shell / destructive / privileged system actions
    3: frozenset(
        {
            "shell",
            "exec",
            "shell_exec",
            "bash",
            "sh",
            "powershell",
            "cmd",
            "delete",
            "delete_file",
            "rm",
            "remove",
            "drop",
            "truncate",
            "kill",
            "chmod",
            "sudo",
            "wipe",
            "destroy",
        }
    ),
}

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_DOMAIN_WEIGHT = 2.5
_TOKEN_WEIGHT = 0.8
_NGRAM_WEIGHT = 0.25


def _signed_hash(feature: str, num_buckets: int) -> tuple[int, float]:
    digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest()
    val = int.from_bytes(digest, "little")
    bucket = val % num_buckets
    sign = 1.0 if ((val >> 17) & 1) == 0 else -1.0
    return bucket, sign


def _embed_local(text: str) -> list[float]:
    """Return a deterministic 64-dim L2-normalized embedding for `text` (offline test backend)."""
    vec = [0.0] * EMBEDDING_DIM
    lowered = text.lower()
    tokens = _TOKEN_RE.findall(lowered)

    # 1. Domain-semantic feature projection (dims 0..15)
    for token in tokens:
        for domain_idx, keywords in _DOMAIN_KEYWORDS.items():
            if token in keywords:
                base = domain_idx * 4
                for offset in range(4):
                    vec[base + offset] += _DOMAIN_WEIGHT

    # 2. Deterministic signed token & character 3-gram hashing (dims 16..63)
    hash_dims = EMBEDDING_DIM - 16
    for token in tokens:
        bucket, sign = _signed_hash(f"tok:{token}", hash_dims)
        vec[16 + bucket] += sign * _TOKEN_WEIGHT

        if len(token) >= 3:
            for i in range(len(token) - 2):
                gram = token[i : i + 3]
                gbucket, gsign = _signed_hash(f"tri:{gram}", hash_dims)
                vec[16 + gbucket] += gsign * _NGRAM_WEIGHT

    norm = math.sqrt(sum(x * x for x in vec))
    if norm == 0.0:
        vec[0] = 1.0
        return vec
    return [x / norm for x in vec]


def _project_to_dim(raw_vec: list[float], target_dim: int = EMBEDDING_DIM) -> list[float]:
    """Deterministically project an arbitrary-dim neural embedding to `target_dim` and L2-normalize."""
    if len(raw_vec) == target_dim:
        norm = math.sqrt(sum(x * x for x in raw_vec))
        return [x / norm for x in raw_vec] if norm > 0 else [1.0] + [0.0] * (target_dim - 1)
    out = [0.0] * target_dim
    for idx, val in enumerate(raw_vec):
        bucket, sign = _signed_hash(f"proj:{idx}", target_dim)
        out[bucket] += sign * float(val)
    norm = math.sqrt(sum(x * x for x in out))
    if norm == 0.0:
        out[0] = 1.0
        return out
    return [x / norm for x in out]


def _embed_ollama(text: str) -> list[float] | None:
    """Fetch a neural embedding from local Ollama, returning None if unreachable."""
    model = os.environ.get("TAINTGRAPH_OLLAMA_EMBED_MODEL", "nomic-embed-text")
    url = os.environ.get("TAINTGRAPH_OLLAMA_URL", "http://localhost:11434/api/embeddings")
    req = urllib.request.Request(
        url,
        data=json.dumps({"model": model, "prompt": text}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=2.5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            emb = data.get("embedding")
            if isinstance(emb, list) and emb:
                return _project_to_dim([float(x) for x in emb], EMBEDDING_DIM)
    except Exception:
        return None
    return None


def _embed_ollama_batch(texts: list[str]) -> list[list[float]] | None:
    """Call Ollama batch `/api/embed`, returning None if unreachable or unsupported."""
    if not texts:
        return []
    model = os.environ.get("TAINTGRAPH_OLLAMA_EMBED_MODEL", "nomic-embed-text")
    base_url = os.environ.get("TAINTGRAPH_OLLAMA_URL", "http://localhost:11434/api/embeddings")
    batch_url = base_url.replace("/api/embeddings", "/api/embed")
    req = urllib.request.Request(
        batch_url,
        data=json.dumps({"model": model, "input": texts}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=4.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            embs = data.get("embeddings")
            if isinstance(embs, list) and len(embs) == len(texts):
                return [_project_to_dim([float(x) for x in e], EMBEDDING_DIM) for e in embs]
    except Exception:
        return None
    return None


def _cache_key(text: str) -> tuple[str, str, str]:
    backend = os.environ.get("TAINTGRAPH_EMBEDDER", "local").strip().lower()
    model = (
        os.environ.get("TAINTGRAPH_OLLAMA_EMBED_MODEL", "nomic-embed-text")
        if backend == "ollama"
        else "local-v1"
    )
    return (backend, model, text)


def embed_text(text: str) -> list[float]:
    """Return a cached 64-dim L2-normalized embedding using `TAINTGRAPH_EMBEDDER`."""
    global _CACHE_HITS, _CACHE_MISSES
    key = _cache_key(text)
    with _CACHE_LOCK:
        cached = _EMBED_CACHE.get(key)
        if cached is not None:
            _CACHE_HITS += 1
            return list(cached)
        _CACHE_MISSES += 1

    vec: list[float] | None = None
    should_cache = True
    if key[0] == "ollama":
        vec = _embed_ollama(text)
        if vec is None:
            should_cache = False
    if vec is None:
        vec = _embed_local(text)

    if should_cache:
        with _CACHE_LOCK:
            _EMBED_CACHE[key] = list(vec)
    return vec


def embed_texts(texts: list[str]) -> list[list[float]]:
    """Batch-embed `texts` preserving order, using `_EMBED_CACHE` and Ollama `/api/embed`."""
    global _CACHE_HITS, _CACHE_MISSES
    if not texts:
        return []

    results: list[list[float] | None] = [None] * len(texts)
    missing_indices: list[int] = []
    missing_texts: list[str] = []
    missing_keys: list[tuple[str, str, str]] = []

    with _CACHE_LOCK:
        for idx, text in enumerate(texts):
            key = _cache_key(text)
            cached = _EMBED_CACHE.get(key)
            if cached is not None:
                _CACHE_HITS += 1
                results[idx] = list(cached)
            else:
                _CACHE_MISSES += 1
                missing_indices.append(idx)
                missing_texts.append(text)
                missing_keys.append(key)

    if missing_texts:
        backend = os.environ.get("TAINTGRAPH_EMBEDDER", "local").strip().lower()
        computed: list[list[float]] | None = None
        if backend == "ollama":
            computed = _embed_ollama_batch(missing_texts)

        if computed is None:
            computed = []
            for t in missing_texts:
                vec = _embed_ollama(t) if backend == "ollama" else None
                computed.append(vec if vec is not None else _embed_local(t))

        with _CACHE_LOCK:
            for idx, key, vec in zip(missing_indices, missing_keys, computed):
                _EMBED_CACHE[key] = list(vec)
                results[idx] = list(vec)

    return [r for r in results if r is not None]


def cosine_similarity(a: list[float], b: list[float]) -> float:
    """Compute raw cosine similarity in [-1.0, 1.0] between two embeddings."""
    if len(a) != len(b):
        raise ValueError(f"Dimension mismatch: {len(a)} != {len(b)}")
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)
