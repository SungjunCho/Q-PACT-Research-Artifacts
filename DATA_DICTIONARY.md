# Data dictionary

Each JSON file is a stored laboratory or advisory measurement.

- `generated_at`: UTC timestamp written by the experiment script
- `experiment_id`: laboratory experiment identifier
- contract fields such as `contract_match`, `commits`, and `revokes` are the
  decision evidence used by the manuscript tables
- latency fields are TestClient measurements on the laboratory host
- G1 files store seed-level public-login metrics, not raw login rows

Synthetic accounts and dynamically generated laboratory inputs were used.
Raw personal or operational banking records are absent.
