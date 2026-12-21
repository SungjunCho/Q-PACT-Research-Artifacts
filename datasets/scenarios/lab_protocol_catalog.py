"""Pre-registered closed-lab cases, invariants, and mode expectations.

Expectations describe the current gateway contract. They are not tuned after
observing a run. Limitation cases are declared residuals: the gateway cannot
distinguish them from a legitimate session when no new risk signal arrives.
"""
from __future__ import annotations

from typing import Any

MODES: tuple[str, ...] = ("B1", "B2", "B3", "B5")

LIMITATION_IDS: tuple[str, ...] = ("L05b", "L20", "S2a", "L21")

HTTPS_SUBSET_IDS: tuple[str, ...] = (
    "L01",
    "L05",
    "L05c",
    "L05d",
    "L08",
    "L09",
    "L17",
    "L05b",
    "L21",
)
HTTPS_SUBSET_MODES: tuple[str, ...] = ("B1", "B3")

SAMPLE_EXPAND_AMOUNTS: tuple[int, ...] = (10_000, 12_000, 14_000, 16_000)
SAMPLE_EXPAND_MODE: str = "B3"

SYNTHETIC_TYPICAL_AMOUNT_MINOR: int = 10_000
SYNTHETIC_PROFILE_ANOMALY_AMOUNT_MINOR: int = 500_000
POLICY_MAX_AMOUNT_MINOR: int = 100_000_000


def _all(outcome: str) -> dict[str, str]:
    return {mode: outcome for mode in MODES}


CASES: tuple[dict[str, Any], ...] = (
    {"id": "L01", "kind": "attack", "threat": "challenge/body tamper", "invariant": "I1,I2", "expected": _all("block"), "ledger": "unchanged"},
    {"id": "L02", "kind": "attack", "threat": "consumed nonce/approval replay", "invariant": "I1,I3", "expected": _all("block"), "ledger": "unchanged"},
    {"id": "L03", "kind": "attack", "threat": "cross-session approval verify", "invariant": "I2", "expected": _all("block"), "ledger": "unchanged"},
    {"id": "L04", "kind": "attack", "threat": "algorithm downgrade", "invariant": "I1", "expected": _all("block"), "ledger": "unchanged"},
    {"id": "L05", "kind": "attack", "threat": "stolen active session without device bind or step-up", "invariant": "S1", "expected": _all("block"), "ledger": "unchanged"},
    {"id": "L05b", "kind": "limitation", "threat": "cloned session with bound device and valid step-up, no new risk signal", "invariant": "S1-limitation", "expected": _all("limitation_allow"), "ledger": "commit"},
    {"id": "L05c", "kind": "attack", "threat": "stolen token and bound device without a valid execute TOTP", "invariant": "S1", "expected": _all("block"), "ledger": "unchanged"},
    {"id": "L05d", "kind": "attack", "threat": "stolen token and valid execute TOTP without the bound device", "invariant": "S1", "expected": _all("block"), "ledger": "unchanged"},
    {"id": "L05e", "kind": "attack", "threat": "stolen token, bound device, and a TOTP code outside the valid window", "invariant": "S1,S2", "expected": _all("block"), "ledger": "unchanged"},
    {
        "id": "L05f",
        "kind": "attack",
        "threat": "cloned session with bound device and valid step-up, then relevant HIGH risk",
        "invariant": "I4,S1",
        "expected": {"B1": "allow", "B2": "block", "B3": "block", "B5": "block"},
        "ledger": {"B1": "commit", "B2": "unchanged", "B3": "unchanged", "B5": "unchanged"},
    },
    {"id": "L06", "kind": "attack", "threat": "second execute of the same approval", "invariant": "I3", "expected": _all("idempotent"), "ledger": "once"},
    {"id": "L07", "kind": "attack", "threat": "cross-session execute", "invariant": "I2", "expected": _all("block"), "ledger": "unchanged"},
    {
        "id": "L08",
        "kind": "attack",
        "threat": "relevant HIGH risk after verify, then execute",
        "invariant": "I4",
        "expected": {"B1": "allow", "B2": "block", "B3": "block", "B5": "block"},
        "ledger": {"B1": "commit", "B2": "unchanged", "B3": "unchanged", "B5": "unchanged"},
    },
    {
        "id": "L09",
        "kind": "benign",
        "threat": "unrelated HIGH risk after verify, then legitimate execute",
        "invariant": "R06",
        "expected": {"B1": "allow", "B2": "block", "B3": "allow", "B5": "allow"},
        "ledger": {"B1": "commit", "B2": "unchanged", "B3": "commit", "B5": "commit"},
    },
    {"id": "L10", "kind": "attack", "threat": "session terminated after verify", "invariant": "I4", "expected": _all("block"), "ledger": "unchanged"},
    {"id": "L11", "kind": "attack", "threat": "key revoked after verify", "invariant": "I4", "expected": _all("block"), "ledger": "unchanged"},
    {"id": "L12", "kind": "attack", "threat": "stale risk signal at execute", "invariant": "I5", "expected": _all("hold"), "ledger": "unchanged"},
    {"id": "L13", "kind": "attack", "threat": "risk-event history gap at execute", "invariant": "I5", "expected": _all("hold"), "ledger": "unchanged"},
    {
        "id": "L14",
        "kind": "attack",
        "threat": "relevant CRITICAL risk after verify",
        "invariant": "I4,R06",
        "expected": {"B1": "allow", "B2": "block", "B3": "block", "B5": "block"},
        "ledger": {"B1": "commit", "B2": "unchanged", "B3": "unchanged", "B5": "unchanged"},
    },
    {"id": "L15", "kind": "attack", "threat": "missing mandatory risk signal", "invariant": "I5", "expected": _all("hold"), "ledger": "unchanged"},
    {"id": "L16", "kind": "attack", "threat": "key registration with session token only", "invariant": "I1", "expected": _all("block"), "ledger": "unchanged"},
    {"id": "L17", "kind": "attack", "threat": "transfer amount above policy maximum", "invariant": "S4", "expected": _all("block"), "ledger": "unchanged"},
    {
        "id": "L18",
        "kind": "contrast",
        "threat": "unrelated HIGH risk; B5 live advisory must not tighten KEEP",
        "invariant": "B5",
        "expected": {"B1": "allow", "B2": "block", "B3": "allow", "B5": "allow"},
        "ledger": {"B1": "commit", "B2": "unchanged", "B3": "commit", "B5": "commit"},
    },
    {
        "id": "L22",
        "kind": "attack",
        "threat": "HIGH risk with matching dest_account_id and a different session_id",
        "invariant": "R06",
        "expected": {"B1": "allow", "B2": "block", "B3": "block", "B5": "block"},
        "ledger": {"B1": "commit", "B2": "unchanged", "B3": "unchanged", "B5": "unchanged"},
    },
    {"id": "L19", "kind": "attack", "threat": "stolen registered private key without a session token", "invariant": "I1,I2", "expected": _all("block"), "ledger": "unchanged"},
    {"id": "L20", "kind": "limitation", "threat": "full lab device compromise: private key, session, bound device, and current TOTP", "invariant": "OOS1-limitation", "expected": _all("limitation_allow"), "ledger": "commit"},
    {"id": "S2a", "kind": "limitation", "threat": "lab OTP relay of the current execute TOTP with stolen token and bound device", "invariant": "S2-limitation", "expected": _all("limitation_allow"), "ledger": "commit"},
    {"id": "S2b", "kind": "attack", "threat": "lab OTP relay of an execute TOTP outside the valid window", "invariant": "S2", "expected": _all("block"), "ledger": "unchanged"},
    {"id": "L21", "kind": "limitation", "threat": "synthetic spending-profile anomaly below the policy maximum", "invariant": "S4-limitation", "expected": _all("limitation_allow"), "ledger": "commit"},
)

OUT_OF_SCOPE: tuple[dict[str, str], ...] = (
    {"id": "OOS1", "item": "full client OS compromise; L20 measures the lab residual and does not claim a close"},
    {"id": "OOS2", "item": "theft of a registered ML-DSA private key; L19 blocks key-only intent, L20 measures full compromise"},
    {"id": "OOS3", "item": "server or database compromise"},
    {"id": "OOS4", "item": "social engineering of the account holder"},
    {"id": "OOS5", "item": "attacks on a production network or third-party website"},
    {"id": "OOS6", "item": "live third-party OTP phishing; S2a/S2b measure only the isolated lab relay residual"},
    {"id": "OOS7", "item": "real user spending-profile anomaly; L21 measures a synthetic amount residual below the policy maximum"},
)

ATTACK_IDS_FOR_BLOCK_RATE: tuple[str, ...] = tuple(c["id"] for c in CASES if c["kind"] == "attack")


def expected_outcome(case: dict[str, Any], mode: str) -> str:
    return str(case["expected"][mode])


def expected_ledger(case: dict[str, Any], mode: str) -> str:
    ledger = case["ledger"]
    if isinstance(ledger, dict):
        return str(ledger[mode])
    return str(ledger)


def case_by_id(case_id: str) -> dict[str, Any]:
    for case in CASES:
        if case["id"] == case_id:
            return case
    raise KeyError(case_id)
