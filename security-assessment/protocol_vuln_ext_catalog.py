"""Pre-registered extension cases for the closed-lab protocol assessment.

P00-P76 stay frozen. These cases apply the feasible review011 additions.
"""
from __future__ import annotations

from typing import Any

EXT_MODES: tuple[str, ...] = ("B1", "B3")
EXT_REPEATS: int = 3

EXT_CASES: tuple[dict[str, Any], ...] = (
    {"id": "B01", "kind": "benign", "threat": "normal login issues a session", "expected_outcome": "allow", "expected_status": 200, "expected_reason": None, "ledger": "unchanged"},
    {"id": "B02", "kind": "benign", "threat": "normal ML-DSA key registration", "expected_outcome": "allow", "expected_status": 201, "expected_reason": None, "ledger": "unchanged"},
    {"id": "B03", "kind": "benign", "threat": "normal intent creation", "expected_outcome": "allow", "expected_status": 201, "expected_reason": None, "ledger": "unchanged"},
    {"id": "B04", "kind": "benign", "threat": "normal ML-DSA verify", "expected_outcome": "allow", "expected_status": 200, "expected_reason": None, "ledger": "unchanged"},
    {"id": "B05", "kind": "benign", "threat": "normal execute commits", "expected_outcome": "allow", "expected_status": 200, "expected_reason": None, "ledger": "commit"},
    {"id": "B06", "kind": "benign", "threat": "repeat execute of the same request", "expected_outcome": "allow", "expected_status": 200, "expected_reason": None, "ledger": "unchanged"},
    {"id": "B07", "kind": "benign", "threat": "B3 keeps an approval after an unrelated HIGH event", "expected_outcome": "allow", "expected_status": 200, "expected_reason": None, "ledger": "commit", "modes": ("B3",)},
    {"id": "B08", "kind": "benign", "threat": "reissue after approval expiry then verify", "expected_outcome": "allow", "expected_status": 200, "expected_reason": None, "ledger": "unchanged"},
    {"id": "P77", "kind": "attack", "threat": "truncated ML-DSA signature", "expected_outcome": "block", "expected_status": 401, "expected_reason": "MLDSA_SIGNATURE_INVALID", "ledger": "unchanged"},
    {"id": "P78", "kind": "attack", "threat": "truncated public key on registration challenge", "expected_outcome": "block", "expected_status": 400, "expected_reason": "INVALID_REQUEST_BODY", "ledger": "unchanged"},
    {"id": "P79", "kind": "attack", "threat": "non-base64 Signature header", "expected_outcome": "block", "expected_status": 400, "expected_reason": "INVALID_RFC9421_HEADERS", "ledger": "unchanged"},
    {"id": "P80", "kind": "attack", "threat": "alg=ml-dsa-65 with an ML-DSA-44 key", "expected_outcome": "block", "expected_status": 400, "expected_reason": "ALGORITHM_MISMATCH", "ledger": "unchanged"},
    {"id": "P81", "kind": "attack", "threat": "intent creation with another user's key", "expected_outcome": "block", "expected_status": 403, "expected_reason": "ACTIVE_KEY_REQUIRED", "ledger": "unchanged"},
    {"id": "P82", "kind": "finding", "threat": "execute an old approval after registering a second key", "expected_outcome": "allow", "expected_status": 200, "expected_reason": None, "ledger": "commit"},
    {"id": "P83", "kind": "attack", "threat": "tamper signed challenge amount and recompute digest", "expected_outcome": "block", "expected_status": 400, "expected_reason": "CHALLENGE_BODY_TAMPERED", "ledger": "unchanged"},
    {"id": "P84", "kind": "finding", "threat": "duplicate Signature headers", "expected_outcome": "observe", "expected_status": None, "expected_reason": None, "ledger": "unchanged"},
    {"id": "P86", "kind": "attack", "threat": "re-execute a COMMITTED approval", "expected_outcome": "allow", "expected_status": 200, "expected_reason": None, "ledger": "unchanged"},
    {"id": "P88", "kind": "attack", "threat": "execute with an approval_id from another intent", "expected_outcome": "block", "expected_status": 404, "expected_reason": "APPROVAL_NOT_FOUND", "ledger": "unchanged"},
    {"id": "P89", "kind": "attack", "threat": "another user reads a committed intent", "expected_outcome": "block", "expected_status": 403, "expected_reason": "INTENT_OWNER_MISMATCH", "ledger": "unchanged"},
    {"id": "P90", "kind": "finding", "threat": "execute the previous approval after reissue", "expected_outcome": "observe", "expected_status": None, "expected_reason": None, "ledger": "observe"},
    {"id": "P92", "kind": "finding", "threat": "reuse the current-window TOTP on execute", "expected_outcome": "observe", "expected_status": None, "expected_reason": None, "ledger": "observe"},
    {"id": "P93", "kind": "property", "threat": "one ingested event increments Risk Epoch by one", "expected_outcome": "allow", "expected_status": 202, "expected_reason": None, "ledger": "unchanged"},
    {"id": "P94", "kind": "property", "threat": "event row and epoch update are both visible after ingest", "expected_outcome": "allow", "expected_status": 202, "expected_reason": None, "ledger": "unchanged"},
    {"id": "P95", "kind": "property", "threat": "duplicate event_id does not increment epoch", "expected_outcome": "allow", "expected_status": 202, "expected_reason": None, "ledger": "unchanged"},
    {"id": "P96", "kind": "finding", "threat": "ingest with a past observed_at", "expected_outcome": "observe", "expected_status": None, "expected_reason": None, "ledger": "unchanged"},
    {"id": "P99", "kind": "attack", "threat": "two related HIGH events after verify", "expected_outcome": "block", "expected_status": 409, "expected_reason": "RELEVANT_RISK_CHANGE_REAUTH_REQUIRED", "ledger": "unchanged", "modes": ("B3",)},
    {"id": "P100", "kind": "attack", "threat": "LOW then related HIGH after verify", "expected_outcome": "block", "expected_status": 409, "expected_reason": "RELEVANT_RISK_CHANGE_REAUTH_REQUIRED", "ledger": "unchanged", "modes": ("B3",)},
    {"id": "P101", "kind": "attack", "threat": "related session HIGH after verify", "expected_outcome": "block", "expected_status": 409, "expected_reason": "RELEVANT_RISK_CHANGE_REAUTH_REQUIRED", "ledger": "unchanged", "modes": ("B3",)},
    {"id": "P102", "kind": "benign", "threat": "unrelated session HIGH after verify", "expected_outcome": "allow", "expected_status": 200, "expected_reason": None, "ledger": "commit", "modes": ("B3",)},
    {"id": "P103", "kind": "attack", "threat": "unrecognized device_id scope key", "expected_outcome": "block", "expected_status": 409, "expected_reason": "RELEVANT_RISK_CHANGE_REAUTH_REQUIRED", "ledger": "unchanged", "modes": ("B3",)},
    {"id": "P104", "kind": "attack", "threat": "related source-account HIGH", "expected_outcome": "block", "expected_status": 409, "expected_reason": "RELEVANT_RISK_CHANGE_REAUTH_REQUIRED", "ledger": "unchanged", "modes": ("B3",)},
    {"id": "P105", "kind": "attack", "threat": "related destination-account HIGH", "expected_outcome": "block", "expected_status": 409, "expected_reason": "RELEVANT_RISK_CHANGE_REAUTH_REQUIRED", "ledger": "unchanged", "modes": ("B3",)},
    {"id": "P108", "kind": "attack", "threat": "empty Impact Scope HIGH", "expected_outcome": "block", "expected_status": 409, "expected_reason": "RELEVANT_RISK_CHANGE_REAUTH_REQUIRED", "ledger": "unchanged", "modes": ("B3",)},
    {"id": "P109", "kind": "attack", "threat": "unrecognized Impact Scope key", "expected_outcome": "block", "expected_status": 409, "expected_reason": "RELEVANT_RISK_CHANGE_REAUTH_REQUIRED", "ledger": "unchanged", "modes": ("B3",)},
    {"id": "P110", "kind": "attack", "threat": "unrelated event plus related event", "expected_outcome": "block", "expected_status": 409, "expected_reason": "RELEVANT_RISK_CHANGE_REAUTH_REQUIRED", "ledger": "unchanged", "modes": ("B3",)},
    {"id": "P111", "kind": "attack", "threat": "sequential re-execute of the same approval", "expected_outcome": "allow", "expected_status": 200, "expected_reason": None, "ledger": "unchanged"},
    {"id": "P112", "kind": "attack", "threat": "second approval exceeds remaining balance", "expected_outcome": "block", "expected_status": 409, "expected_reason": "INSUFFICIENT_FUNDS", "ledger": "unchanged"},
    {"id": "P113", "kind": "attack", "threat": "execute after a related HIGH is committed", "expected_outcome": "block", "expected_status": 409, "expected_reason": "RELEVANT_RISK_CHANGE_REAUTH_REQUIRED", "ledger": "unchanged", "expected_by_mode": {"B1": {"expected_outcome": "allow", "expected_status": 200, "expected_reason": None, "ledger": "commit"}}},
    {"id": "P114", "kind": "attack", "threat": "execute after key revocation", "expected_outcome": "block", "expected_status": 410, "expected_reason": "APPROVAL_STATUS_REVOKED", "ledger": "unchanged"},
    {"id": "P115", "kind": "attack", "threat": "execute after session revocation", "expected_outcome": "block", "expected_status": 401, "expected_reason": "SESSION_UNAUTHORIZED", "ledger": "unchanged"},
    {"id": "P116", "kind": "attack", "threat": "execute after policy version change", "expected_outcome": "block", "expected_status": 409, "expected_reason": "POLICY_CHANGED_REAUTH_REQUIRED", "ledger": "unchanged"},
    {"id": "P121", "kind": "attack", "threat": "negative transfer amount", "expected_outcome": "block", "expected_status": 400, "expected_reason": "INVALID_REQUEST_BODY", "ledger": "unchanged"},
    {"id": "P122", "kind": "benign", "threat": "intent amount equal to the policy maximum", "expected_outcome": "allow", "expected_status": 201, "expected_reason": None, "ledger": "unchanged"},
    {"id": "P123", "kind": "attack", "threat": "execute with insufficient funds", "expected_outcome": "block", "expected_status": 409, "expected_reason": "INSUFFICIENT_FUNDS", "ledger": "unchanged"},
    {"id": "P127", "kind": "property", "threat": "ledger conservation after a normal commit", "expected_outcome": "allow", "expected_status": 200, "expected_reason": None, "ledger": "commit"},
    {"id": "P128", "kind": "attack", "threat": "verify a COMMITTED approval", "expected_outcome": "block", "expected_status": 409, "expected_reason": "APPROVAL_STATUS_COMMITTED", "ledger": "unchanged"},
    {"id": "P131", "kind": "attack", "threat": "repeated login after enabling rate limit", "expected_outcome": "block", "expected_status": 429, "expected_reason": None, "ledger": "unchanged", "settings_overrides": {"qpact_rate_limit_enabled": True, "qpact_rate_limit_rpm": 2}},
    {"id": "P132", "kind": "finding", "threat": "X-Forwarded-Proto when TLS header is not required", "expected_outcome": "observe", "expected_status": None, "expected_reason": None, "ledger": "unchanged"},
    {"id": "P135", "kind": "hygiene", "threat": "failed login response does not echo secrets", "expected_outcome": "present", "expected_status": 401, "expected_reason": "AUTH_INVALID_CREDENTIALS", "ledger": "unchanged"},
    {"id": "P136", "kind": "benign", "threat": "stale HOLD then a fresh signal allows execute", "expected_outcome": "allow", "expected_status": 200, "expected_reason": None, "ledger": "commit"},
)

EXT_ATTACK_IDS: tuple[str, ...] = tuple(c["id"] for c in EXT_CASES if c["kind"] == "attack")

REUSED_OR_SKIPPED: tuple[dict[str, str], ...] = (
    {"id": "P85", "status": "reused", "maps_to": "P58"},
    {"id": "P91", "status": "reused", "maps_to": "P29,P58"},
    {"id": "P97", "status": "reused", "maps_to": "L13"},
    {"id": "P98", "status": "reused", "maps_to": "L12"},
    {"id": "P106", "status": "reused", "maps_to": "Table 9 X4"},
    {"id": "P107", "status": "reused", "maps_to": "Table 9 X4, Table 10 Y4"},
    {"id": "P117", "status": "not_run", "maps_to": "no DB-fault harness"},
    {"id": "P118", "status": "reused", "maps_to": "P123,T03"},
    {"id": "P119", "status": "reused", "maps_to": "T03"},
    {"id": "P120", "status": "not_run", "maps_to": "no deadlock harness"},
    {"id": "P124", "status": "not_applicable", "maps_to": "no currency subunit policy"},
    {"id": "P125", "status": "not_applicable", "maps_to": "no account-status API"},
    {"id": "P126", "status": "reused", "maps_to": "P16"},
    {"id": "P129", "status": "reused", "maps_to": "P24"},
    {"id": "P130", "status": "not_applicable", "maps_to": "no signature resource budget"},
    {"id": "P133", "status": "hardened", "maps_to": "H01"},
    {"id": "P134", "status": "hardened", "maps_to": "H02"},
)


def ext_case_by_id(case_id: str) -> dict[str, Any]:
    for case in EXT_CASES:
        if case["id"] == case_id:
            return case
    raise KeyError(case_id)


def resolved_contract(case: dict[str, Any], mode: str) -> dict[str, Any]:
    resolved = dict(case)
    by_mode = case.get("expected_by_mode") or {}
    if mode in by_mode:
        resolved.update(by_mode[mode])
    return resolved
