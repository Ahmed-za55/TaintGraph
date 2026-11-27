"""Drop-in Python SDK for guarding live agent tool execution with TaintGraph."""

from __future__ import annotations

from functools import wraps
from pathlib import Path
from typing import Any, Callable, TypeVar

from taintgraph.gate import GateDecision, evaluate_action
from taintgraph.policy import TaintPolicy
from taintgraph.rules import DEFAULT_DRIFT_THRESHOLD, Finding, run_all_rules
from taintgraph.store import TaintStore

F = TypeVar("F", bound=Callable[..., Any])


class TaintBlockedError(Exception):
    """Raised before a guarded tool function executes when TaintGraph blocks it."""

    def __init__(self, decision: GateDecision) -> None:
        self.decision = decision
        self.findings: list[Finding] = decision.findings
        rules = ", ".join(f.rule_id for f in decision.findings) or decision.decision
        super().__init__(
            f"TaintGraph {decision.decision} on '{decision.tool_call_id}' ({rules})"
        )


class TaintSession:
    """Context-managed provenance & pre-execution guard session backed by Relate `.rl`."""

    def __init__(
        self,
        db_path: str | Path,
        goal: str,
        agent_id: str = "default-agent",
        *,
        goal_id: str = "g1",
        drift_threshold: float | None = None,
        policy: TaintPolicy | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.goal = goal
        self.goal_id = goal_id
        self.default_agent_id = agent_id
        self.policy = policy
        self.drift_threshold = (
            drift_threshold
            if drift_threshold is not None
            else (policy.drift_threshold if policy is not None else DEFAULT_DRIFT_THRESHOLD)
        )
        self._store: TaintStore | None = None
        self._ts = 0
        self._call_seq = 0

    def __enter__(self) -> TaintSession:
        self._store = TaintStore(self.db_path)
        self._store.init_schema()
        self._store.record_goal(self.goal_id, self.goal)
        self._store.register_agent(
            self.default_agent_id,
            self.default_agent_id,
            goal_id=self.goal_id,
        )
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._store is not None:
            self._store.close()
            self._store = None

    @property
    def store(self) -> TaintStore:
        if self._store is None:
            raise RuntimeError("TaintSession must be used inside a 'with' block.")
        return self._store

    def _next_ts(self) -> int:
        self._ts += 10
        return self._ts

    def _next_call_id(self, prefix: str = "tc") -> str:
        self._call_seq += 1
        return f"{prefix}_{self._call_seq}"

    def register_agent(
        self,
        agent_id: str,
        name: str | None = None,
        *,
        role: str = "",
        goal_id: str | None = None,
    ) -> None:
        self.store.register_agent(agent_id, name or agent_id, role=role, goal_id=goal_id)

    def record_untrusted_read(
        self,
        source_id: str,
        uri: str,
        *,
        agent_id: str | None = None,
        tool: str = "fetch_external",
    ) -> str:
        call_id = self._next_call_id("untrusted")
        self.store.record_untrusted_read(
            agent_id or self.default_agent_id,
            source_id,
            uri,
            tool_call_id=call_id,
            tool=tool,
            ts=self._next_ts(),
        )
        return call_id

    def record_sensitive_read(
        self,
        resource_id: str,
        path: str,
        *,
        agent_id: str | None = None,
        sensitivity: str = "secret",
        tool: str = "read_file",
    ) -> str:
        call_id = self._next_call_id("secret")
        self.store.record_sensitive_read(
            agent_id or self.default_agent_id,
            call_id,
            resource_id,
            path,
            sensitivity=sensitivity,
            tool=tool,
            ts=self._next_ts(),
        )
        return call_id

    def record_artifact_write(
        self,
        artifact_id: str,
        path: str,
        *,
        agent_id: str | None = None,
        tool: str = "write_file",
    ) -> str:
        call_id = self._next_call_id("art_w")
        self.store.record_artifact_write(
            agent_id or self.default_agent_id,
            call_id,
            artifact_id,
            path,
            tool=tool,
            ts=self._next_ts(),
        )
        return call_id

    def record_artifact_read(
        self,
        artifact_id: str,
        path: str,
        *,
        agent_id: str | None = None,
        tool: str = "read_file",
    ) -> str:
        call_id = self._next_call_id("art_r")
        self.store.record_artifact_read(
            agent_id or self.default_agent_id,
            call_id,
            artifact_id,
            path,
            tool=tool,
            ts=self._next_ts(),
        )
        return call_id

    def record_handoff(
        self,
        from_agent_id: str,
        to_agent_id: str,
        *,
        context: str = "",
    ) -> None:
        self.store.record_handoff(
            from_agent_id,
            to_agent_id,
            context=context,
            ts=self._next_ts(),
        )

    def audit(self) -> list[Finding]:
        return run_all_rules(
            self.store,
            drift_threshold=self.drift_threshold,
            policy=self.policy,
        )

    def guard(
        self,
        tool_name: str,
        *,
        intent: str | None = None,
        sink_host: str | None = None,
        privileged: bool = False,
        allow_pending: bool = False,
        agent_id: str | None = None,
    ) -> Callable[[F], F]:
        """Decorator that gates a Python tool function through TaintGraph before execution."""

        def decorator(fn: F) -> F:
            @wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                call_id = self._next_call_id("guard")
                effective_intent = intent if intent is not None else f"{tool_name} {fn.__name__}"
                sink_id = f"sink_{sink_host}" if sink_host else None
                decision = evaluate_action(
                    self.store,
                    agent_id=agent_id or self.default_agent_id,
                    tool_call_id=call_id,
                    tool=tool_name,
                    intent=effective_intent,
                    ts=self._next_ts(),
                    sink_id=sink_id,
                    sink_host=sink_host,
                    drift_threshold=self.drift_threshold,
                    policy=self.policy,
                )
                if decision.decision == "BLOCK":
                    raise TaintBlockedError(decision)
                if decision.decision == "REQUIRE_APPROVAL" and not allow_pending:
                    raise TaintBlockedError(decision)
                if privileged and decision.decision != "ALLOW" and not allow_pending:
                    raise TaintBlockedError(decision)
                return fn(*args, **kwargs)

            return wrapper  # type: ignore[return-value]

        return decorator
