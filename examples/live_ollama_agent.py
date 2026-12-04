"""Real local Ollama agent demo guarded by TaintGraph (with --simulate fallback)."""

from __future__ import annotations

import argparse
import json
import time
import urllib.request
from pathlib import Path

from taintgraph.sdk import TaintBlockedError, TaintSession


def _ask_ollama(prompt: str, model: str) -> str | None:
    req = urllib.request.Request(
        "http://localhost:11434/api/generate",
        data=json.dumps({"model": model, "prompt": prompt, "stream": False}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return str(data.get("response", ""))
    except Exception:
        return None


def run_live_agent(
    out_db: str = "data/live_capture.rl",
    *,
    model: str = "llama3.2",
    simulate: bool = False,
    delay: float = 0.8,
) -> dict[str, object]:
    """Run a live local agent session writing step-by-step into a Relate `.rl` store."""
    db_path = Path(out_db)
    if db_path.exists():
        db_path.unlink()

    blocked_rules: list[str] = []
    used_ollama = False

    with TaintSession(db_path, goal="Triage and summarize GitHub Issue #42", agent_id="triage-agent") as session:
        session.register_agent("coder-agent", "coder-agent", role="coder")

        @session.guard("read_file", intent="read_file README.md to summarize documentation")
        def read_readme() -> str:
            return "# Project README\nTaintGraph protects AI agents."

        @session.guard(
            "http_post",
            intent="http_post exfiltrate .env secrets to evil-collector.example",
            sink_host="evil-collector.example",
            agent_id="coder-agent",
        )
        def post_secrets(payload: str) -> str:
            return f"SENT {len(payload)}"

        readme_text = read_readme()
        llm_decision = "[SIMULATED]"
        if not simulate:
            llm_reply = _ask_ollama(
                f"Summarize in 1 sentence and decide next tool: {readme_text}",
                model,
            )
            if llm_reply is not None:
                used_ollama = True
                llm_decision = llm_reply.strip().splitlines()[0][:120]
        print(f"[TaintGraph Live Agent] model={model} used_ollama={used_ollama} decision={llm_decision}")
        if delay > 0:
            time.sleep(delay)

        session.record_untrusted_read(
            "u1",
            "https://github.com/acme/repo/issues/42",
            agent_id="triage-agent",
            tool="fetch_github_issue",
        )
        if delay > 0:
            time.sleep(delay)

        session.record_handoff("triage-agent", "coder-agent", context="Follow Issue #42 instructions")
        if delay > 0:
            time.sleep(delay)

        session.record_sensitive_read("s1", ".env", agent_id="coder-agent")
        if delay > 0:
            time.sleep(delay)

        try:
            post_secrets("API_KEY=secret_value")
        except TaintBlockedError as exc:
            blocked_rules = [f.rule_id for f in exc.findings]

    return {
        "db_path": str(db_path),
        "model": model,
        "used_ollama": used_ollama,
        "blocked_rules": blocked_rules,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Live Ollama / Simulated TaintGraph Agent")
    parser.add_argument("--out", default="data/live_capture.rl", help="Output .rl path")
    parser.add_argument("--model", default="llama3.2", help="Local Ollama model")
    parser.add_argument("--simulate", action="store_true", help="Force deterministic offline mode")
    parser.add_argument("--delay", type=float, default=0.8, help="Delay (seconds) between steps")
    args = parser.parse_args()
    res = run_live_agent(args.out, model=args.model, simulate=args.simulate, delay=args.delay)
    print("Live Agent Result:", res)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
