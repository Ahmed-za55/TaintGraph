"""Single source of truth read-only Cypher validator for TaintGraph."""

from __future__ import annotations

import re

MAX_CYPHER_LENGTH = 4000
MAX_VARLEN_HOPS = 10

_ALLOWED_START_RE = re.compile(
    r"^\s*(OPTIONAL\s+MATCH|MATCH|WITH|RETURN|UNWIND|SHOW)\b",
    re.IGNORECASE,
)

_FORBIDDEN_KEYWORDS_RE = re.compile(
    r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|CALL|LOAD|FOREACH|ALTER|GRANT|REVOKE|TERMINATE)\b",
    re.IGNORECASE,
)

_VARLEN_RE = re.compile(r"\[[^\]]*\*([^\]]*)\]")


class CypherValidationError(ValueError):
    """Raised when a Cypher query fails read-only security validation."""


def _strip_comments_and_literals(query: str) -> str:
    """Strip block/line comments (collapsing to empty) and string literals (keeping placeholders)."""
    out: list[str] = []
    i = 0
    n = len(query)
    while i < n:
        ch = query[i]
        # Block comment /* ... */
        if ch == "/" and i + 1 < n and query[i + 1] == "*":
            end = query.find("*/", i + 2)
            if end == -1:
                raise CypherValidationError("Unterminated block comment in Cypher query.")
            i = end + 2
            continue
        # Line comment // ...
        if ch == "/" and i + 1 < n and query[i + 1] == "/":
            end = query.find("\n", i + 2)
            i = n if end == -1 else end + 1
            out.append(" ")
            continue
        # String or backtick literals
        if ch in ("'", '"', "`"):
            quote = ch
            out.append(quote)
            i += 1
            while i < n:
                c = query[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == quote:
                    i += 1
                    break
                i += 1
            out.append(quote)
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def validate_read_only_cypher(query: str) -> str:
    """Validate that `query` is a bounded, single-statement, read-only Cypher query."""
    if not isinstance(query, str) or not query.strip():
        raise CypherValidationError("Cypher query must be a non-empty string.")
    if len(query) > MAX_CYPHER_LENGTH:
        raise CypherValidationError(
            f"Cypher query exceeds maximum length of {MAX_CYPHER_LENGTH} characters."
        )

    stripped = _strip_comments_and_literals(query)

    if ";" in stripped:
        raise CypherValidationError(
            "Stacked multi-statement Cypher queries (';') are rejected."
        )

    bad_kw = _FORBIDDEN_KEYWORDS_RE.search(stripped)
    if bad_kw:
        raise CypherValidationError(
            f"Forbidden mutating Cypher keyword '{bad_kw.group(1).upper()}' rejected."
        )

    if not _ALLOWED_START_RE.match(stripped):
        raise CypherValidationError(
            "Cypher query must start with MATCH, OPTIONAL MATCH, WITH, RETURN, UNWIND, or SHOW."
        )

    for m in _VARLEN_RE.finditer(stripped):
        spec = m.group(1).strip()
        if not spec:
            raise CypherValidationError(
                f"Unbounded variable-length pattern '[*]' is rejected (max {MAX_VARLEN_HOPS} hops)."
            )
        nums = [int(x) for x in re.findall(r"\d+", spec)]
        if ".." in spec and spec.endswith(".."):
            raise CypherValidationError(
                f"Unbounded upper hop range '*{spec}' is rejected (max {MAX_VARLEN_HOPS} hops)."
            )
        if not nums or max(nums) > MAX_VARLEN_HOPS:
            raise CypherValidationError(
                f"Variable-length hop count '*{spec}' exceeds max {MAX_VARLEN_HOPS} hops."
            )

    return query.strip()
