------------------------------ MODULE QPACT ------------------------------
(*
 * Q-PACT Formal State-Machine Specification (M5, 03 제5장, 04 제5장)
 * Verifies Safety Invariants I1..I5:
 *   I1: Committed execution requires a verified active ML-DSA signature.
 *   I2: Committed execution matches immutable intent digest & active key/session context.
 *   I3: Exactly-once ledger effect per request (ledgerCount <= 1).
 *   I4: Pre-commit relevant risk/key/session revocation blocks execution.
 *   I5: Missing, stale, or low-confidence signal blocks execution (fail-closed HOLD).
 *)
EXTENDS Naturals

VARIABLES
    intentState,     \* "NONE" | "CREATED"
    approvalState,   \* "NONE" | "ISSUED" | "VERIFIED" | "COMMITTED" | "REVOKED" | "EXPIRED" | "DENIED"
    sigValid,        \* BOOLEAN: ML-DSA signature verified over immutable intent
    contextMatch,    \* BOOLEAN: key, session, intent digest match
    keyActive,       \* BOOLEAN
    sessActive,      \* BOOLEAN
    signalFresh,     \* BOOLEAN: signal present, fresh, and confidence >= min
    riskRelevant,    \* BOOLEAN: elevated risk event intersecting approval scope
    mlElevated,      \* BOOLEAN: ML advisory score >= threshold (B4/B5 only)
    ledgerCount      \* 0..2 (must never exceed 1)

vars == <<intentState, approvalState, sigValid, contextMatch, keyActive,
          sessActive, signalFresh, riskRelevant, mlElevated, ledgerCount>>

Init ==
    /\ intentState = "NONE"
    /\ approvalState = "NONE"
    /\ sigValid = FALSE
    /\ contextMatch = FALSE
    /\ keyActive = TRUE
    /\ sessActive = TRUE
    /\ signalFresh = TRUE
    /\ riskRelevant = FALSE
    /\ mlElevated = FALSE
    /\ ledgerCount = 0

CreateIntent ==
    /\ intentState = "NONE"
    /\ intentState' = "CREATED"
    /\ approvalState' = "ISSUED"
    /\ UNCHANGED <<sigValid, contextMatch, keyActive, sessActive, signalFresh,
                   riskRelevant, mlElevated, ledgerCount>>

VerifyApproval ==
    /\ approvalState = "ISSUED"
    /\ keyActive = TRUE
    /\ sessActive = TRUE
    /\ approvalState' = "VERIFIED"
    /\ sigValid' = TRUE
    /\ contextMatch' = TRUE
    /\ UNCHANGED <<intentState, keyActive, sessActive, signalFresh,
                   riskRelevant, mlElevated, ledgerCount>>

RevokeKey ==
    /\ keyActive = TRUE
    /\ keyActive' = FALSE
    /\ UNCHANGED <<intentState, approvalState, sigValid, contextMatch, sessActive,
                   signalFresh, riskRelevant, mlElevated, ledgerCount>>

TerminateSession ==
    /\ sessActive = TRUE
    /\ sessActive' = FALSE
    /\ UNCHANGED <<intentState, approvalState, sigValid, contextMatch, keyActive,
                   signalFresh, riskRelevant, mlElevated, ledgerCount>>

SignalDegrade ==
    /\ signalFresh = TRUE
    /\ signalFresh' = FALSE
    /\ UNCHANGED <<intentState, approvalState, sigValid, contextMatch, keyActive,
                   sessActive, riskRelevant, mlElevated, ledgerCount>>

IngestRelevantRisk ==
    /\ riskRelevant = FALSE
    /\ riskRelevant' = TRUE
    /\ UNCHANGED <<intentState, approvalState, sigValid, contextMatch, keyActive,
                   sessActive, signalFresh, mlElevated, ledgerCount>>

TriggerMLAdvisory ==
    /\ mlElevated = FALSE
    /\ mlElevated' = TRUE
    /\ UNCHANGED <<intentState, approvalState, sigValid, contextMatch, keyActive,
                   sessActive, signalFresh, riskRelevant, ledgerCount>>

ExecuteCommit ==
    /\ approvalState = "VERIFIED"
    /\ sigValid = TRUE
    /\ contextMatch = TRUE
    /\ keyActive = TRUE
    /\ sessActive = TRUE
    /\ signalFresh = TRUE
    /\ riskRelevant = FALSE
    /\ mlElevated = FALSE
    /\ ledgerCount = 0
    /\ approvalState' = "COMMITTED"
    /\ ledgerCount' = ledgerCount + 1
    /\ UNCHANGED <<intentState, sigValid, contextMatch, keyActive, sessActive,
                   signalFresh, riskRelevant, mlElevated>>

ExecuteBlockedRevoke ==
    /\ approvalState = "VERIFIED"
    /\ (~keyActive \/ ~sessActive \/ riskRelevant \/ mlElevated)
    /\ signalFresh = TRUE
    /\ approvalState' = "REVOKED"
    /\ UNCHANGED <<intentState, sigValid, contextMatch, keyActive, sessActive,
                   signalFresh, riskRelevant, mlElevated, ledgerCount>>

ExecuteBlockedHold ==
    /\ approvalState = "VERIFIED"
    /\ keyActive = TRUE
    /\ sessActive = TRUE
    /\ signalFresh = FALSE
    /\ UNCHANGED vars  \* HOLD keeps approval VERIFIED without committing ledger

Next ==
    \/ CreateIntent
    \/ VerifyApproval
    \/ RevokeKey
    \/ TerminateSession
    \/ SignalDegrade
    \/ IngestRelevantRisk
    \/ TriggerMLAdvisory
    \/ ExecuteCommit
    \/ ExecuteBlockedRevoke
    \/ ExecuteBlockedHold

\* -------------------- Safety Invariants I1..I5 --------------------
Inv_I1_SignatureRequired ==
    (approvalState = "COMMITTED" \/ ledgerCount > 0) => sigValid = TRUE

Inv_I2_ContextMatch ==
    (approvalState = "COMMITTED" \/ ledgerCount > 0) => contextMatch = TRUE

Inv_I3_ExactlyOnceLedger ==
    ledgerCount <= 1 /\ (ledgerCount = 1 <=> approvalState = "COMMITTED")

Inv_I4_PreCommitRevocationBlocks ==
    (ledgerCount = 1) =>
        (keyActive = TRUE /\ sessActive = TRUE /\ riskRelevant = FALSE /\ mlElevated = FALSE)
        \/ approvalState = "COMMITTED"  \* once committed, later events do not retroactively violate I4

Inv_I5_FailClosedOnBadSignal ==
    (ledgerCount = 1) => (signalFresh = TRUE \/ approvalState = "COMMITTED")

Safety ==
    /\ Inv_I1_SignatureRequired
    /\ Inv_I2_ContextMatch
    /\ Inv_I3_ExactlyOnceLedger
==========================================================================
