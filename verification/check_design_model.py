"""Enumerate the Q-PACT design-model state space and check I1-I5.

This script mirrors models/tla/QPACT.tla. It does not import the protocol engine.
TLC was not run.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, replace


@dataclass(frozen=True)
class State:
    intent: str
    approval: str
    sig_valid: bool
    context_match: bool
    key_active: bool
    sess_active: bool
    signal_fresh: bool
    risk_relevant: bool
    ml_elevated: bool
    ledger_count: int


def _next_states(s: State) -> list[tuple[str, State]]:
    out: list[tuple[str, State]] = []
    if s.intent == "NONE":
        out.append(("CreateIntent", replace(s, intent="CREATED", approval="ISSUED")))
    if s.approval == "ISSUED" and s.key_active and s.sess_active:
        out.append(("VerifyApproval", replace(s, approval="VERIFIED", sig_valid=True, context_match=True)))
    if s.key_active:
        out.append(("RevokeKey", replace(s, key_active=False)))
    if s.sess_active:
        out.append(("TerminateSession", replace(s, sess_active=False)))
    if s.signal_fresh:
        out.append(("SignalDegrade", replace(s, signal_fresh=False)))
    if not s.risk_relevant:
        out.append(("IngestRelevantRisk", replace(s, risk_relevant=True)))
    if not s.ml_elevated:
        out.append(("TriggerMLAdvisory", replace(s, ml_elevated=True)))
    if (
        s.approval == "VERIFIED"
        and s.sig_valid
        and s.context_match
        and s.key_active
        and s.sess_active
        and s.signal_fresh
        and not s.risk_relevant
        and not s.ml_elevated
        and s.ledger_count == 0
    ):
        out.append(("ExecuteCommit", replace(s, approval="COMMITTED", ledger_count=s.ledger_count + 1)))
    if (
        s.approval == "VERIFIED"
        and (not s.key_active or not s.sess_active or s.risk_relevant or s.ml_elevated)
        and s.signal_fresh
    ):
        out.append(("ExecuteBlockedRevoke", replace(s, approval="REVOKED")))
    if s.approval == "VERIFIED" and s.key_active and s.sess_active and not s.signal_fresh:
        out.append(("ExecuteBlockedHold", s))
    return out


def enumerate_states() -> tuple[int, int]:
    init = State(
        intent="NONE",
        approval="NONE",
        sig_valid=False,
        context_match=False,
        key_active=True,
        sess_active=True,
        signal_fresh=True,
        risk_relevant=False,
        ml_elevated=False,
        ledger_count=0,
    )
    visited: set[State] = {init}
    queue: deque[State] = deque([init])
    commit_transitions = 0
    while queue:
        state = queue.popleft()
        if state.approval == "COMMITTED" or state.ledger_count > 0:
            assert state.sig_valid, f"I1 violated: {state}"
            assert state.context_match, f"I2 violated: {state}"
        assert state.ledger_count <= 1, f"I3 violated: {state}"
        assert (state.ledger_count == 1) == (state.approval == "COMMITTED"), f"I3 state mismatch: {state}"
        for action, nxt in _next_states(state):
            if action == "ExecuteCommit":
                commit_transitions += 1
                assert state.key_active and state.sess_active and not state.risk_relevant and not state.ml_elevated
                assert state.signal_fresh
            if nxt not in visited:
                visited.add(nxt)
                queue.append(nxt)
    return len(visited), commit_transitions


def main() -> None:
    n_states, n_commits = enumerate_states()
    print("reachable_states", n_states)
    print("commit_transitions", n_commits)
    if n_states != 158:
        raise SystemExit(f"expected 158 reachable states, got {n_states}")


if __name__ == "__main__":
    main()
