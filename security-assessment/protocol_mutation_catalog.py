"""Lab-only mutation catalog. The checked-in engine files are not modified."""
from __future__ import annotations

MUTATIONS: tuple[dict[str, str], ...] = (
    {"id": "M01", "target": "intent ownership", "detector": "P05"},
    {"id": "M02", "target": "Content-Digest", "detector": "P03"},
    {"id": "M03", "target": "cross-session verify", "detector": "P35"},
    {"id": "M04", "target": "approval expiry", "detector": "P16"},
    {"id": "M05", "target": "Risk Epoch revalidation", "detector": "P113"},
    {"id": "M06", "target": "Impact Scope always disjoint", "detector": "P101"},
    {"id": "M07", "target": "Impact Scope always intersects", "detector": "P102"},
    {"id": "M08", "target": "execute idempotency", "detector": "P86"},
    {"id": "M09", "target": "insufficient-funds atomicity", "detector": "P123"},
    {"id": "M10", "target": "ML advisory tighten-only", "detector": "B5-related-HIGH"},
)
