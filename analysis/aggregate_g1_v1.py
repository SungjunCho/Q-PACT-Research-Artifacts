"""Recompute the G1 v1 multi-seed summary from packaged seed JSON files."""
from __future__ import annotations

import json
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEEDS = [20261212, 20261213, 20261214, 20261215, 20261216]


def main() -> None:
    runs = [
        json.loads((ROOT / "results" / "advisory" / "g1_seeds" / f"g1_rba_external_seed{seed}.json").read_text(encoding="utf-8"))
        for seed in SEEDS
    ]
    keys = [k for k in runs[0]["results"] if "test_ato_recall" in runs[0]["results"][k]]
    summary = {}
    for key in keys:
        recall = [run["results"][key]["test_ato_recall"] for run in runs]
        friction = [run["results"][key]["test_benign_friction"] for run in runs]
        summary[key] = {
            "recall_mean": statistics.mean(recall),
            "recall_std": statistics.pstdev(recall),
            "friction_mean": statistics.mean(friction),
            "friction_std": statistics.pstdev(friction),
        }
    stored = json.loads((ROOT / "results" / "advisory" / "g1_v1_multiseed_summary.json").read_text(encoding="utf-8"))
    matches = True
    for key, values in summary.items():
        stored_row = stored["aggregate_test"][key]
        if abs(values["recall_mean"] - stored_row["recall_mean"]) > 1e-12:
            matches = False
    print("g1_v1_recall_means_match", matches)
    print("n_methods", len(summary))


if __name__ == "__main__":
    main()
