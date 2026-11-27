"""Deterministic, zero-dependency local semantic embedder for TaintGraph."""

from __future__ import annotations

import hashlib
import math
import re

EMBEDDING_DIM = 64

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


def embed_text(text: str) -> list[float]:
    """Return a deterministic 64-dim L2-normalized embedding for `text`."""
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
