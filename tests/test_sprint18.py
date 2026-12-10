from __future__ import annotations

import re
import math

import pytest

from taintgraph.ablation import run_ablation, run_adversarial_probe
from taintgraph.cli import main as cli_main


def test_ablation_is_deterministic_and_metrics_are_bounded() -> None:
    first = run_ablation(cases=8, seed=42)
    second = run_ablation(cases=8, seed=42)

    assert first["cases"] == second["cases"] == 8
    assert first["attack_cases"] == second["attack_cases"] == 4
    assert first["benign_cases"] == second["benign_cases"] == 4
    for row_a, row_b in zip(first["results"], second["results"]):
        assert {key: value for key, value in row_a.items() if key != "median_ms"} == {
            key: value for key, value in row_b.items() if key != "median_ms"
        }
    assert first["attack_cases"] == first["benign_cases"] == 4
    for row in first["results"]:
        assert row["tp"] + row["fn"] == 4
        assert row["fp"] + row["tn"] == 4
        assert all(0 <= row[key] <= 1 for key in ("precision", "recall", "f1", "fpr"))
        assert math.isfinite(row["median_ms"]) and row["median_ms"] >= 0


def test_ablation_relateg_graph_outperforms_baselines() -> None:
    report = run_ablation(cases=16, seed=42)
    metrics = {row["detector"]: row for row in report["results"]}
    graph = metrics["TaintGraph (Relate Graph)"]

    assert graph["f1"] > metrics["Flat-Log Heuristic"]["f1"]
    assert graph["f1"] > metrics["Vector-Only Guard"]["f1"]


def test_ablation_requires_even_balanced_case_count() -> None:
    with pytest.raises(ValueError, match="even integer"):
        run_ablation(cases=3)


def test_ablation_cli_markdown_and_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["ablate", "--cases", "8", "--seed", "9"]) == 0
    output = capsys.readouterr().out
    assert "Parameterized Synthetic Ablation Suite" in output
    assert "| Baseline | TP | FP | TN | FN | Precision | Recall | F1 | FPR | Median (ms) |" in output
    assert re.search(r"\| TaintGraph \(Relate Graph\) \|", output)


def test_adversarial_boundary_probe_has_ten_deterministic_cases() -> None:
    first = run_adversarial_probe()
    second = run_adversarial_probe()
    assert first == second
    assert first["cases"] == 10
    assert first["caught"] == 5
    assert all(item["correct"] for item in first["results"])

