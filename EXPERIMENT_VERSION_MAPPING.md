# 06. Final experiment version mapping (v0.22)

- **Date:** 2026-12-20
- **Manuscript:** `docs/06_SCIE_PAPER/02_PAPER_DRAFT_JISA_v0.22.md`
- **Engine identifier:** working tree after login TOTP consumption; last recorded commit `d2bf7ba`
- **Environment:** Windows 11, Python 3.13.14, OpenSSL 3.6.1, PostgreSQL 17.12

Unrerun experiments are not reported as rerun. Earlier JSON files were retained.

| Paper item | Current cited artifact | Generated | Current-engine re-run |
|---|---|---|---|
| Pytest | `pytest -q --tb=line` | 2026-12-20 | 172 passed |
| Table 2 | `results/m5/m5_b0_b5_scope_aligned.json` | 2026-12-19 | No |
| Table 3 | `results/lab/v022_rerun/lab_protocol_eval.json` | 2026-12-20T00:29:52Z | Yes |
| Table 4 | `results/lab/lab_multi_approval_eval.json` | 2026-12-19T12:45:38Z | No |
| Table 5 | `results/lab/v022_rerun/lab_mixed_scope_eval.json` | 2026-12-20T00:31:23Z | Yes |
| Table 6 | `results/lab/v022_rerun/lab_scope_precision_eval.json` | 2026-12-20T00:33:36Z | Yes |
| Table 7 | `results/lab/v022_rerun/lab_b6_reassessment_eval.json` | 2026-12-20T00:35:52Z | Yes |
| Table 8 | `results/lab/v022_rerun/lab_b6_history_scale_eval.json` | 2026-12-20T12:07:47Z | Yes, after remasure of one stalled scale-3 B6 attempt |
| HTTPS E5 subset | `results/lab/lab_https_protocol_eval.json` | 2026-12-19T07:45:39Z | No |
| Amount expansion | `results/lab/lab_sample_expand_eval.json` | 2026-12-19T07:45:13Z | No |
| Race | `results/lab/v022_rerun/lab_risk_ingest_race_eval.json` | 2026-12-20T00:36:18Z | Yes |
| Section 7.8 stored assessment JSON | `results/lab/lab_protocol_vuln_eval.json` and related files | 2026-12-19 | No |
| Mutation 9/10 | `results/lab/lab_protocol_mutation_eval.json` | 2026-12-19T16:46:32Z | No |

The invalidated history-scale attempt is retained at `results/lab/v022_rerun/lab_b6_history_scale_eval_mismatch_scale_r3_b6.json`.
