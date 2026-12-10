"""Command-line interface for TaintGraph."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from taintgraph.ablation import run_ablation, run_adversarial_probe
from taintgraph.benchmark import run_benchmark
from taintgraph.blast_radius import compute_blast_radius
from taintgraph.cypher_guard import CypherValidationError, validate_read_only_cypher
from taintgraph.demo import run_demo_incident
from taintgraph.diff import diff_stores
from taintgraph.export_cypher import export_cypher
from taintgraph.fleet import merge_stores
from taintgraph.holdout import run_holdout_eval
from taintgraph.ingest import ingest_jsonl
from taintgraph.integrity import seal_store, verify_store
from taintgraph.policy import load_policy
from taintgraph.rules import run_all_rules
from taintgraph.sarif import generate_html_report, generate_markdown_report, generate_sarif
from taintgraph.server import collect_graph_stats, export_graph_payload
from taintgraph.server import serve as run_web_server
from taintgraph.store import TaintStore
from taintgraph.stress import run_stress_benchmark


def _cmd_demo(args: argparse.Namespace) -> int:
    summary = run_demo_incident(args.out)
    print(f"TaintGraph Demo Incident -> {summary['db_path']}")
    print(f"Graph: {summary['node_count']} nodes, {summary['edge_count']} edges")
    print("\nForensic Timeline:")
    for step in summary["steps"]:
        rules = f" | rules={step['finding_rules']}" if step.get("finding_rules") else ""
        print(f"  [{step['step']}] {step['action']} -> {step['decision']}{rules}")
    print(f"\nFindings ({len(summary['findings'])}):")
    for f in summary["findings"]:
        path = " -> ".join(f["path_nodes"])
        print(f"  - [{f['severity']}] {f['rule_id']}: {f['explanation']}")
        print(f"    Path: {path}")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy) if args.policy else None
    with TaintStore(args.db_path, read_only=True) as store:
        stats = collect_graph_stats(store)
        findings = [asdict(f) for f in run_all_rules(store, policy=policy)]

    payload = {"db_path": args.db_path, "stats": stats, "findings": findings}
    if args.json:
        print(json.dumps(payload, indent=2, default=str))
        return 0

    print(f"TaintGraph Inspect: {args.db_path}")
    print(f"Nodes: {stats['total_nodes']} {stats['nodes_by_label']}")
    print(f"Edges: {stats['total_edges']} {stats['edges_by_type']}")
    print(f"\nFindings ({len(findings)}):")
    for f in findings:
        path = " -> ".join(f["path_nodes"])
        print(f"  - [{f['severity']}] {f['rule_id']}: {f['explanation']}")
        print(f"    Path: {path}")
    return 0


def _cmd_query(args: argparse.Namespace) -> int:
    try:
        safe_cypher = validate_read_only_cypher(args.cypher)
    except CypherValidationError as exc:
        print(f"Rejected Cypher query: {exc}")
        return 1
    with TaintStore(args.db_path, read_only=True) as store:
        rows = store.execute(safe_cypher)
    print(json.dumps(rows, indent=2, default=str))
    return 0


def _cmd_export_json(args: argparse.Namespace) -> int:
    with TaintStore(args.db_path, read_only=True) as store:
        payload = export_graph_payload(store, args.db_path)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    print(
        f"Exported {len(payload['nodes'])} nodes, {len(payload['edges'])} edges, "
        f"{len(payload['findings'])} findings -> {out_path}"
    )
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    run_web_server(args.db_path, host=args.host, port=args.port, watch=args.watch)
    return 0


def _cmd_ingest(args: argparse.Namespace) -> int:
    summary = ingest_jsonl(args.trace_path, args.out)
    print(f"TaintGraph Ingest: {args.trace_path} -> {summary['db_path']}")
    print(
        f"Events: {summary['events_processed']} | "
        f"Graph: {summary['node_count']} nodes, {summary['edge_count']} edges"
    )
    print(f"Findings ({len(summary['findings'])}):")
    for f in summary["findings"]:
        print(f"  - [{f['severity']}] {f['rule_id']}: {f['explanation']}")
    return 0


def _cmd_bench(args: argparse.Namespace) -> int:
    report = run_benchmark()
    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print("TaintGraph 16-Scenario Benchmark Scorecard")
    print("=" * 72)
    for s in report["scenarios"]:
        rules = ", ".join(s["triggered_rules"]) if s["triggered_rules"] else "-"
        ok = "PASS" if s["expected"] == s["actual"] else "FAIL"
        print(
            f"  [{ok}] {s['name']:<30} exp={s['expected']:<6} "
            f"act={s['actual']:<6} {s['latency_ms']:>6.2f} ms | {rules}"
        )
    m = report["metrics"]
    print("=" * 72)
    print(
        f"TP={m['tp']}  FP={m['fp']}  TN={m['tn']}  FN={m['fn']} | "
        f"Precision={m['precision']:.2%}  Recall={m['recall']:.2%}  F1={m['f1']:.2f}"
    )
    print(
        f"Latency: Median={m['median_latency_ms']:.2f} ms, "
        f"P95={m['p95_latency_ms']:.2f} ms"
    )
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    report = diff_stores(args.base_db, args.target_db)
    if args.json:
        print(json.dumps(report, indent=2, default=str))
    else:
        print(f"TaintGraph Diff: {report['base_db']} -> {report['target_db']}")
        print(f"Risk Delta: {report['risk_delta']} (regression={report['regression']})")
        print(
            f"Nodes: +{len(report['added_nodes'])} / -{len(report['removed_nodes'])} | "
            f"Edges: +{len(report['added_edges'])} / -{len(report['removed_edges'])}"
        )
        print(
            f"Findings: +{len(report['new_findings'])} new, "
            f"-{len(report['resolved_findings'])} resolved, "
            f"{len(report['unchanged_findings'])} unchanged"
        )
        for f in report["new_findings"]:
            print(f"  + [{f['severity']}] {f['rule_id']}: {f['explanation']}")
        for f in report["resolved_findings"]:
            print(f"  - [{f['severity']}] {f['rule_id']}: {f['explanation']}")

    if args.fail_on_regression and report["regression"]:
        return 1
    return 0


def _cmd_merge(args: argparse.Namespace) -> int:
    summary = merge_stores(args.db_paths, args.out)
    print(f"TaintGraph Fleet Merge -> {summary['out_path']}")
    print(
        f"Sessions: {len(summary['sessions'])} | "
        f"Graph: {summary['node_count']} nodes, {summary['edge_count']} edges"
    )
    print(f"Findings ({len(summary['findings'])}):")
    for f in summary["findings"]:
        print(f"  - [{f['severity']}] {f['rule_id']}: {f['explanation']}")
    return 0


def _cmd_export_cypher(args: argparse.Namespace) -> int:
    script = export_cypher(
        args.db_path,
        args.out,
        skip_embeddings=not args.include_embeddings,
    )
    print(f"Exported {len(script.splitlines())} Cypher lines -> {args.out}")
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy) if args.policy else None
    if args.format == "sarif":
        sarif = generate_sarif(args.db_path, args.out, policy=policy)
        count = len(sarif["runs"][0]["results"])
        print(f"Generated SARIF 2.1.0 report ({count} results) -> {args.out}")
    elif args.format == "html":
        generate_html_report(args.db_path, args.out, policy=policy)
        print(f"Generated Executive HTML report -> {args.out}")
    else:
        generate_markdown_report(args.db_path, args.out, policy=policy)
        print(f"Generated Markdown report -> {args.out}")
    return 0


def _cmd_seal(args: argparse.Namespace) -> int:
    res = seal_store(args.db_path)
    print(f"Sealed {res['db_path']} ({res['algorithm']})")
    print(f"Merkle Root: {res['merkle_root']} ({res['leaf_count']} leaves)")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    res = verify_store(args.db_path)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"TaintGraph Seal Verify: {res['db_path']} -> {res['status']}")
        print(f"Expected Root: {res['expected_root']}")
        print(f"Computed Root: {res['computed_root']} ({res['leaf_count']} leaves)")
    return 0 if res["status"] == "VERIFIED" else 1


def _cmd_holdout(args: argparse.Namespace) -> int:
    report = run_holdout_eval()
    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print("TaintGraph Literature-Grounded Hold-Out Evaluation")
    print("=" * 74)
    for s in report["scenarios"]:
        ok = "PASS" if s["correct"] else "FAIL"
        rules = ", ".join(s["triggered_rules"]) if s["triggered_rules"] else "-"
        print(
            f"  [{ok}] {s['name']:<36} ({s['reference']}) | "
            f"exp={s['expected']} act={s['actual']} {s['latency_ms']:>6.2f} ms | {rules}"
        )
    print("=" * 74)
    print(f"Accuracy: {report['correct']} / {report['total']} ({report['accuracy']:.2%})")
    emb = report.get("embedder", {})
    if emb:
        print(
            f"Embedder: backend={emb.get('backend')} | "
            f"cold={emb.get('cold_ms')} ms, warm={emb.get('warm_ms')} ms | "
            f"cache(hits={emb.get('hits')}, misses={emb.get('misses')}, size={emb.get('size')})"
        )
    return 0


def _cmd_stress(args: argparse.Namespace) -> int:
    report = run_stress_benchmark(events=args.events, agents=args.agents)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print("TaintGraph Scale & Needle-in-a-Haystack Stress Benchmark")
    print("=" * 68)
    print(f"Workload:           {report['events']} events across {report['agents']} agents")
    print(f"Graph Size:         {report['total_nodes']} nodes, {report['total_edges']} edges")
    print(
        f".rl Bundle Size:    {report['file_size_kb']:.2f} KB "
        f"({report['bytes_per_event']:.2f} bytes/event)"
    )
    print(f"Write Throughput:   {report['write_throughput_eps']:.1f} events/sec")
    print(f"7-Rule Audit Time:  {report['audit_latency_ms']:.2f} ms")
    print(f"Needles Caught:     {report['needles_caught']}")
    print(f"Benign FP Count:    {report['benign_false_positives']}")
    print(f"Triggered Rules:    {', '.join(report['triggered_rules'])}")
    return 0


def _cmd_ablate(args: argparse.Namespace) -> int:
    if args.adversarial:
        report = run_adversarial_probe()
        print("TaintGraph Adversarial Boundary Probe")
        print(f"Caught: {report['caught']} / {report['cases']} | Expected outcomes matched: {report['correct']} / {report['cases']}")
        print("| Case | Expected | Observed | Result | Reason / boundary |")
        print("| :--- | :--- | :--- | :--- | :--- |")
        for item in report["results"]:
            expected = "caught" if item["expected_catch"] else "bypass"
            observed = "caught" if item["caught"] else "bypassed"
            result = "MATCH" if item["correct"] else "MISMATCH"
            print(f"| {item['case']} | {expected} | {observed} | {result} | {item['rationale']} |")
        return 0
    report = run_ablation(cases=args.cases, seed=args.seed)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print("TaintGraph Parameterized Synthetic Ablation Suite")
    print(f"Cases: {report['cases']} ({report['attack_cases']} attacks / {report['benign_cases']} benign) | Seed: {report['seed']}")
    print()
    print("| Baseline | TP | FP | TN | FN | Precision | Recall | F1 | FPR | Median (ms) |")
    print("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for row in report["results"]:
        print(
            f"| {row['detector']} | {row['tp']} | {row['fp']} | {row['tn']} | {row['fn']} | "
            f"{row['precision']:.2%} | {row['recall']:.2%} | {row['f1']:.4f} | "
            f"{row['fpr']:.2%} | {row['median_ms']:.2f} |"
        )
    return 0


def _cmd_blast_radius(args: argparse.Namespace) -> int:
    report = compute_blast_radius(args.db_path, args.node_id)
    if args.json:
        print(json.dumps(report, indent=2, default=str))
        return 0

    o = report["origin_node"]
    print(f"TaintGraph Blast Radius: {o['label']}('{o['id']}')")
    print(f"Blast Radius Score:      {report['blast_radius_score']} / 100")
    print(f"Impacted Agents ({len(report['impacted_agents'])}):      {[a['id'] for a in report['impacted_agents']]}")
    print(f"Impacted Secrets ({len(report['impacted_secrets'])}):     {[s.get('path', s['id']) for s in report['impacted_secrets']]}")
    print(f"Impacted Artifacts ({len(report['impacted_artifacts'])}):   {[a.get('path', a['id']) for a in report['impacted_artifacts']]}")
    print(f"Impacted Sinks ({len(report['impacted_sinks'])}):       {[e.get('host', e['id']) for e in report['impacted_sinks']]}")
    print(f"Earliest Cut:            {report['earliest_containment_cut']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="taintgraph",
        description="TaintGraph — Wireshark for AI Agents",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run the multi-agent attack demo and save .rl artifact")
    p_demo.add_argument("--out", default="data/demo_incident.rl", help="Output .rl path")
    p_demo.set_defaults(func=_cmd_demo)

    p_inspect = sub.add_parser("inspect", help="Inspect a .rl store and run all detection rules")
    p_inspect.add_argument("db_path", help="Path to .rl store")
    p_inspect.add_argument("--json", action="store_true", help="Output JSON")
    p_inspect.add_argument("--policy", default=None, help="Optional YAML policy file")
    p_inspect.set_defaults(func=_cmd_inspect)

    p_query = sub.add_parser("query", help="Run a read-only Cypher query against a .rl store")
    p_query.add_argument("db_path", help="Path to .rl store")
    p_query.add_argument("cypher", help="Cypher query string")
    p_query.set_defaults(func=_cmd_query)

    p_export = sub.add_parser("export-json", help="Export graph and findings JSON for web UI")
    p_export.add_argument("db_path", help="Path to .rl store")
    p_export.add_argument("--out", default="web/demo_graph.json", help="Output JSON path")
    p_export.set_defaults(func=_cmd_export_json)

    p_serve = sub.add_parser("serve", help="Launch the interactive Forensic Explorer web server")
    p_serve.add_argument("db_path", help="Path to .rl store")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765)")
    p_serve.add_argument("--watch", action="store_true", help="Stream live .rl updates via SSE")
    p_serve.set_defaults(func=_cmd_serve)

    p_ingest = sub.add_parser("ingest", help="Ingest a JSONL agent trace into a .rl store")
    p_ingest.add_argument("trace_path", help="Path to .jsonl trace file")
    p_ingest.add_argument("--out", default="data/ingested.rl", help="Output .rl path")
    p_ingest.set_defaults(func=_cmd_ingest)

    p_bench = sub.add_parser("bench", help="Run the 12-scenario quantitative benchmark suite")
    p_bench.add_argument("--json", action="store_true", help="Output JSON")
    p_bench.set_defaults(func=_cmd_bench)

    p_diff = sub.add_parser("diff", help="Compare two .rl stores for security regressions")
    p_diff.add_argument("base_db", help="Baseline .rl store path")
    p_diff.add_argument("target_db", help="Target .rl store path")
    p_diff.add_argument("--json", action="store_true", help="Output JSON")
    p_diff.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit with code 1 if new findings are introduced",
    )
    p_diff.set_defaults(func=_cmd_diff)

    p_merge = sub.add_parser("merge", help="Merge multiple .rl stores into a fleet .rl store")
    p_merge.add_argument("db_paths", nargs="+", help="Input .rl store paths")
    p_merge.add_argument("--out", default="data/fleet_forensics.rl", help="Output fleet .rl path")
    p_merge.set_defaults(func=_cmd_merge)

    p_exp_c = sub.add_parser("export-cypher", help="Export a .rl store to an idempotent .cypher script")
    p_exp_c.add_argument("db_path", help="Path to .rl store")
    p_exp_c.add_argument("--out", required=True, help="Output .cypher file path")
    p_exp_c.add_argument(
        "--include-embeddings",
        action="store_true",
        help="Include 64-dim embedding arrays (skipped by default for compact Cypher)",
    )
    p_exp_c.set_defaults(func=_cmd_export_cypher)

    p_report = sub.add_parser("report", help="Generate SARIF 2.1.0, HTML, or Markdown forensic report")
    p_report.add_argument("db_path", help="Path to .rl store")
    p_report.add_argument("--format", choices=("sarif", "md", "html"), default="sarif")
    p_report.add_argument("--out", required=True, help="Output report path")
    p_report.add_argument("--policy", default=None, help="Optional YAML policy file")
    p_report.set_defaults(func=_cmd_report)

    p_seal = sub.add_parser("seal", help="Compute and embed RFC 6962 Merkle Forensic Seal in .rl")
    p_seal.add_argument("db_path", help="Path to .rl store")
    p_seal.set_defaults(func=_cmd_seal)

    p_verify = sub.add_parser("verify", help="Verify RFC 6962 Merkle Forensic Seal in .rl")
    p_verify.add_argument("db_path", help="Path to .rl store")
    p_verify.add_argument("--json", action="store_true", help="Output JSON")
    p_verify.set_defaults(func=_cmd_verify)

    p_stress = sub.add_parser("stress", help="Run 500-event Needle-in-a-Haystack stress benchmark")
    p_stress.add_argument("--events", type=int, default=500, help="Number of benign events")
    p_stress.add_argument("--agents", type=int, default=5, help="Number of agents")
    p_stress.add_argument("--json", action="store_true", help="Output JSON")
    p_stress.set_defaults(func=_cmd_stress)

    p_blast = sub.add_parser("blast-radius", help="Compute downstream blast radius for a node")
    p_blast.add_argument("db_path", help="Path to .rl store")
    p_blast.add_argument("node_id", help="Origin node ID")
    p_blast.add_argument("--json", action="store_true", help="Output JSON")
    p_blast.set_defaults(func=_cmd_blast_radius)

    p_holdout = sub.add_parser("holdout", help="Run 4 literature-grounded hold-out scenarios")
    p_holdout.add_argument("--json", action="store_true", help="Output JSON")
    p_holdout.add_argument(
        "--profile-embedder",
        action="store_true",
        help="Include embedder cold/warm latency and cache profile",
    )
    p_holdout.set_defaults(func=_cmd_holdout)

    p_ablate = sub.add_parser("ablate", help="Run the parameterized synthetic baseline ablation suite")
    p_ablate.add_argument("--cases", type=int, default=200, help="Total evaluation cases (default: 200)")
    p_ablate.add_argument("--seed", type=int, default=42, help="Deterministic scenario seed (default: 42)")
    p_ablate.add_argument("--adversarial", action="store_true", help="Run the fixed 10-case adversarial boundary probe")
    p_ablate.add_argument("--json", action="store_true", help="Output JSON")
    p_ablate.set_defaults(func=_cmd_ablate)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
