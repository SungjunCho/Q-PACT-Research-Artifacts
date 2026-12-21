# Q-PACT Research Artifacts

Research artifact package for the manuscript
"Q-PACT: Risk-State-Bound Post-Quantum Transaction Authorization with Selective Pre-Commit Revalidation".

Repository: https://github.com/SungjunCho/Q-PACT-Research-Artifacts

This repository currently holds the frozen staging package. The public release,
GitHub tag, and Zenodo DOI will be added at manuscript submission.

## Included
- Stored laboratory result JSON cited by manuscript v0.23
- Per-seed public-login summaries used by the advisory tables
- Engine-independent analysis scripts
- Experiment catalogs and expected contracts
- Recorded execution environment and external-dataset preprocessing notes
- TLA+ specification and the Python BFS design-model checker

## Not included
- Protocol engine, API server, database, crypto adapter, and deployment files
- Engine-calling laboratory runners and pytest modules
- Original external RBA/IDS archives
- Patent drafts, secrets, and internal review notes

The analysis scripts recompute reported tables from the stored JSON files.
They do not independently re-execute the live-gateway protocol experiments.
Closed-lab inputs were generated at run time. The catalogs record the
pre-registered cases and expected contracts.

No operational financial records or personally identifiable information are
included.

## License
- Software: MIT
- Data and documentation: CC BY 4.0

See `LICENSE` for the full terms.

## Citation
Please cite this package using `CITATION.cff`. The Zenodo DOI will be added
when the record is deposited.
