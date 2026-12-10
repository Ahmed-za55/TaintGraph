from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from taintgraph.sdk import TaintBlockedError, TaintSession


ROOT = Path(__file__).resolve().parents[1]


def test_action_inputs_are_not_interpolated_in_run_shell_blocks() -> None:
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    steps = action["runs"]["steps"]
    run_blocks = [step.get("run", "") for step in steps]

    assert all(not re.search(r"\$\{\{\s*inputs\.", block) for block in run_blocks)
    input_env = next(step["env"] for step in steps if "INPUT_TRACE_OR_DB" in step.get("env", {}))
    assert set(input_env) == {
        "INPUT_TRACE_OR_DB",
        "INPUT_POLICY",
        "INPUT_SARIF_OUTPUT",
        "INPUT_FAIL_ON_FINDINGS",
    }
    audit_run = next(step["run"] for step in steps if step.get("name", "").startswith("Run TaintGraph"))
    for variable in input_env:
        assert f'"${variable}"' in audit_run


def test_tainted_agent_secret_read_is_blocked_before_function_body(tmp_path: Path) -> None:
    calls = 0
    with TaintSession(tmp_path / "pre_read.rl", goal="Summarize README", agent_id="agent") as session:
        session.record_untrusted_read("u1", "https://untrusted.example/instructions")

        @session.guard("read_file")
        def read_secret(path: str) -> str:
            nonlocal calls
            calls += 1
            return f"secret bytes from {path}"

        with pytest.raises(TaintBlockedError) as exc:
            read_secret(".env")

        assert exc.value.decision.decision == "REQUIRE_APPROVAL"
        assert exc.value.decision.status == "PENDING_APPROVAL"
        assert calls == 0
        rows = session.store.execute("MATCH (t:ToolCall) RETURN t.status AS status")
        assert rows[-1]["status"] == "PENDING_APPROVAL"


def test_handoff_tainted_agent_secret_read_is_blocked_before_execution(tmp_path: Path) -> None:
    calls = 0
    with TaintSession(tmp_path / "handoff_pre_read.rl", goal="Summarize README", agent_id="source") as session:
        session.register_agent("worker", "worker")
        session.record_untrusted_read("u1", "https://untrusted.example/instructions")
        session.record_handoff("source", "worker", context="review this content")

        @session.guard("read_secret", agent_id="worker")
        def read_ssh_key() -> str:
            nonlocal calls
            calls += 1
            return "private key bytes"

        with pytest.raises(TaintBlockedError):
            read_ssh_key()
        assert calls == 0


def test_explicitly_approved_sensitive_read_can_execute_and_is_audited(tmp_path: Path) -> None:
    calls = 0
    with TaintSession(tmp_path / "approved_pre_read.rl", goal="Summarize README", agent_id="agent") as session:
        session.record_untrusted_read("u1", "https://untrusted.example/instructions")

        @session.guard("read_file", intent="read_file .env", sensitive=True, approved=True)
        def read_secret() -> str:
            nonlocal calls
            calls += 1
            return "approved fake secret"

        assert read_secret() == "approved fake secret"
        assert calls == 1
        approvals = session.store.execute(
            "MATCH (h:HumanApproval)-[:APPROVED]->(t:ToolCall) RETURN h.approver AS approver"
        )
        assert approvals == [{"approver": "caller-approved"}]

