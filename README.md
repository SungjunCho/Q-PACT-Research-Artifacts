# Q-PACT Research Artifacts

Upload staging package for GitHub and Zenodo.

This folder has not been uploaded. No GitHub URL or Zenodo DOI is claimed.

Included
- Stored laboratory result JSON cited by manuscript v0.23
- Per-seed public-login summaries used by the advisory tables
- Engine-independent analysis scripts
- Experiment catalogs and expected contracts
- Recorded execution environment and external-dataset preprocessing notes
- TLA+ specification and the Python BFS design-model checker

Not included
- Protocol engine, API server, database, crypto adapter, and deployment files
- Engine-calling laboratory runners and pytest modules
- Original external RBA/IDS archives
- Patent drafts, secrets, and internal review notes

The analysis scripts recompute reported tables from the stored JSON files.
They do not independently re-execute the live-gateway protocol experiments.
Closed-lab inputs were generated at run time. The catalogs record the
pre-registered cases and expected contracts.

No operational financial records or personally identifiable information are
included. License is not yet chosen; this staging package is not a public release.
