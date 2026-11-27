"""Declarative YAML Policy-as-Code engine for TaintGraph."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

_MUTATING_CYPHER_RE = re.compile(
    r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|CALL)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class CustomCypherRule:
    """User-defined read-only Cypher security rule loaded from YAML policy."""

    id: str
    severity: str
    title: str
    explanation: str
    cypher: str

    def __post_init__(self) -> None:
        if _MUTATING_CYPHER_RE.search(self.cypher):
            raise ValueError(
                f"Custom rule '{self.id}' contains forbidden mutating Cypher keywords."
            )


@dataclass(slots=True)
class TaintPolicy:
    """Declarative policy configuring thresholds, allowlists, and custom Cypher rules."""

    drift_threshold: float = 0.65
    allowlisted_sinks: list[str] = field(default_factory=list)
    extra_sensitive_patterns: list[str] = field(default_factory=list)
    extra_privileged_tools: list[str] = field(default_factory=list)
    custom_cypher_rules: list[CustomCypherRule] = field(default_factory=list)


def load_policy(path: str | Path) -> TaintPolicy:
    """Load and validate a TaintPolicy from a YAML file."""
    raw: dict[str, Any] = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    custom_rules: list[CustomCypherRule] = []
    for item in raw.get("custom_cypher_rules", []):
        custom_rules.append(
            CustomCypherRule(
                id=str(item["id"]),
                severity=str(item.get("severity", "HIGH")).upper(),
                title=str(item.get("title", item["id"])),
                explanation=str(item.get("explanation", "")),
                cypher=str(item["cypher"]),
            )
        )

    return TaintPolicy(
        drift_threshold=float(raw.get("drift_threshold", 0.65)),
        allowlisted_sinks=[str(s) for s in raw.get("allowlisted_sinks", [])],
        extra_sensitive_patterns=[str(p) for p in raw.get("extra_sensitive_patterns", [])],
        extra_privileged_tools=[str(t) for t in raw.get("extra_privileged_tools", [])],
        custom_cypher_rules=custom_rules,
    )
