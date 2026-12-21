"""Recompute selected paper tables from packaged JSON files.

This script does not import the Q-PACT protocol engine.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(rel: str):
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


def table2():
    data = load("results/pqc/m5_b0_b5_scope_aligned.json")
    return data["b0_b5_summary"]


def table3():
    data = load("results/protocol/lab_protocol_eval.json")
    rows = []
    for mode_block in data["repeats"][0]["modes"]:
        lat = mode_block["benign"]["execute_latency_ms"]
        summary = mode_block["summary"]
        rows.append(
            {
                "mode": mode_block["mode"],
                "attack_blocked": summary["attack_blocked"],
                "attack_cases": summary["attack_cases"],
                "friction": mode_block["benign"]["friction_rate"],
                "p50": lat["p50"],
                "p95": lat["p95"],
            }
        )
    return rows


def first_repeat_contracts(rel: str):
    data = load(rel)
    rows = data["repeats"][0]["runs"]
    return [
        {
            "mode": row["mode"],
            "condition": row["condition"],
            "commits": row["commits"],
            "revokes": row["revokes"],
            "contract_match": row["contract_match"],
        }
        for row in rows
    ]


def table8():
    data = load("results/history_scaling/lab_b6_history_scale_eval.json")
    return data["history_phase"]["summary"], data["scale100_phase"]["summary"]


def mutation_score():
    data = load("results/security_assessment/lab_protocol_mutation_eval.json")
    rows = data.get("mutations") or []
    detected = sum(1 for row in rows if row.get("detected"))
    return {"detected": detected, "total": len(rows), "score": f"{detected}/{len(rows)}"}


def b3_b6_agreement():
    data = load("results/history_scaling/lab_b6_history_scale_eval.json")
    agreements = data["history_phase"]["agreements"] + data["scale100_phase"]["agreements"]
    return all(item["n_match"] == item["n_compared"] for item in agreements)


def main() -> None:
    print(json.dumps({"table2_B3": table2().get("B3_SELECTIVE") or table2()}, indent=2)[:500])
    print(json.dumps({"table3": table3()}, indent=2))
    print(json.dumps({"table5": first_repeat_contracts("results/mixed_scope/lab_mixed_scope_eval.json")}, indent=2))
    print(json.dumps({"table6": first_repeat_contracts("results/scope_precision/lab_scope_precision_eval.json")}, indent=2))
    print(json.dumps({"table7": first_repeat_contracts("results/reassessment/lab_b6_reassessment_eval.json")}, indent=2))
    history, scale = table8()
    print(json.dumps({"table8_history": history, "table8_scale": scale}, indent=2))
    print(json.dumps({"mutation": mutation_score()}, indent=2))
    print("agreements_all_match", b3_b6_agreement())
    print(
        "history_p50_mean_h10000_b3",
        next(r["latency_ms_p50"]["mean"] for r in history if r["extra_history"] == 10000 and r["mode"] == "B3"),
    )
    print("scale_b3_p50", next(r["latency_ms_p50"] for r in scale if r["mode"] == "B3"))


if __name__ == "__main__":
    main()
