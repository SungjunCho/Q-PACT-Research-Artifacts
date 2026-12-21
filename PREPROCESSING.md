# External-dataset preprocessing notes

These notes restate the procedures already reported in the Supplementary Material.
The original archives are not redistributed.

Login RBA release
- Successful logins only; label = account takeover
- User-disjoint 60/20/20 split
- Exploratory seeds 20261212-20261216; confirmation seeds 20261217-20261221
- Features use only prior successful logins of the same user
- Thresholds frozen on validation

IDS releases
- UNSW-NB15 and CSE-CIC-IDS2018 are used only for advisory generalization
- They contain network flows, not pending approvals or ledger commits
