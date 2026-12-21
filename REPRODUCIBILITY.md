# Reproducibility

Two scopes are distinguished.

1. Result verification. Scripts under `analysis/` reload the packaged JSON
   files and recompute selected tables, Wilson intervals, G1 summaries, and
   B3/B6 agreement. This does not require the protocol engine.
2. Design-model verification. `verification/check_design_model.py` enumerates
   the finite-state model. TLC was not run.
3. End-to-end experiment re-execution. Re-running the live-gateway laboratory
   experiments requires the non-public protocol engine and is not provided.

Closed-lab inputs are generated at run time by the non-public laboratory
scripts. The stored JSON files are the measured outputs. Packaged copies
redact local project paths that appeared in stored tracebacks. Decision
fields, counts, and latency values are unchanged.
