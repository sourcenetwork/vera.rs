---- MODULE HandoverCutConfirmation ----
EXTENDS Naturals

\* Models the interaction between:
\*   1. NodeSizing::EMBEDDED channel burst limits on CERTIFICATE_CHANNEL when a
\*      solo validator (quorum = 1) emits Notarization(cut) and Finalization(cut)
\*      within the same sub-millisecond rate-limit window, and
\*   2. Handover cut confirmation while ProposalHold suppresses block cut + 1 and
\*      the backup handles Message::Query(asking) on TERM_CHANNEL.

CONSTANTS
    BurstSize,          \* Token bucket burst on CERTIFICATE_CHANNEL (1 vs >= 8)
    HintOnQuery,        \* TRUE when backup calls marshal.hint_finalized on Query
    AllowExternalDrop,  \* TRUE to model non-rate-limit packet loss of Finalization(cut)
    CheckSameTerm       \* TRUE when backup guards hint_finalized on matching term

ASSUME /\ BurstSize \in Nat \ {0}
       /\ HintOnQuery \in BOOLEAN
       /\ AllowExternalDrop \in BOOLEAN
       /\ CheckSameTerm \in BOOLEAN

Phases == {"Proposing", "Settled", "Confirmed"}
FinalizationStates == {"Pending", "Delivered", "Dropped"}
Replies == {"None", "Behind", "AtCut"}

VARIABLES
    phase,
    certTokens,
    notarizationSent,
    finalizationState,
    droppedByRateLimit,
    backupHead,
    queryInFlight,
    statusReply,
    hintIssued,
    crossTermHinted

vars == <<
    phase,
    certTokens,
    notarizationSent,
    finalizationState,
    droppedByRateLimit,
    backupHead,
    queryInFlight,
    statusReply,
    hintIssued,
    crossTermHinted
>>

Init ==
    /\ phase = "Proposing"
    /\ certTokens = BurstSize
    /\ notarizationSent = FALSE
    /\ finalizationState = "Pending"
    /\ droppedByRateLimit = FALSE
    /\ backupHead = 0
    /\ queryInFlight = FALSE
    /\ statusReply = "None"
    /\ hintIssued = FALSE
    /\ crossTermHinted = FALSE

\* Active solo validator (quorum = 1) emits Notarization(cut) on CERTIFICATE_CHANNEL,
\* consuming one token from the per-millisecond token bucket.
EmitNotarization ==
    /\ phase = "Proposing"
    /\ ~notarizationSent
    /\ certTokens > 0
    /\ notarizationSent' = TRUE
    /\ certTokens' = certTokens - 1
    /\ UNCHANGED <<phase, finalizationState, droppedByRateLimit, backupHead,
                   queryInFlight, statusReply, hintIssued, crossTermHinted>>

\* Microseconds later (same sub-millisecond window, no token refill), active emits
\* Finalization(cut) on CERTIFICATE_CHANNEL.
\* With BurstSize = 1, certTokens = 0 and LimitedSender silently drops it.
EmitFinalization ==
    /\ phase = "Proposing"
    /\ notarizationSent
    /\ finalizationState = "Pending"
    /\ IF certTokens = 0 THEN
           /\ finalizationState' = "Dropped"
           /\ droppedByRateLimit' = TRUE
           /\ UNCHANGED <<certTokens, backupHead>>
       ELSE
           \/ /\ certTokens' = certTokens - 1
              /\ finalizationState' = "Delivered"
              /\ backupHead' = 1
              /\ UNCHANGED droppedByRateLimit
           \/ /\ AllowExternalDrop
              /\ certTokens' = certTokens - 1
              /\ finalizationState' = "Dropped"
              /\ UNCHANGED <<droppedByRateLimit, backupHead>>
    /\ UNCHANGED <<phase, notarizationSent, queryInFlight, statusReply,
                   hintIssued, crossTermHinted>>

\* Host calls hand_over(): ProposalHold settles at cut and suppresses block cut + 1,
\* so no future finalization arrives on CERTIFICATE_CHANNEL to wake marshal repair.
SettleHandover ==
    /\ phase = "Proposing"
    /\ finalizationState /= "Pending"
    /\ phase' = "Settled"
    /\ UNCHANGED <<certTokens, notarizationSent, finalizationState,
                   droppedByRateLimit, backupHead, queryInFlight,
                   statusReply, hintIssued, crossTermHinted>>

\* Active polls Message::Query(standing) on TERM_CHANNEL during confirmed().
SendQuery ==
    /\ phase = "Settled"
    /\ ~queryInFlight
    /\ statusReply = "None"
    /\ queryInFlight' = TRUE
    /\ UNCHANGED <<phase, certTokens, notarizationSent, finalizationState,
                   droppedByRateLimit, backupHead, statusReply, hintIssued,
                   crossTermHinted>>

\* Backup receives Message::Query(asking) in the same term:
\* replies with Status and, when HintOnQuery holds and backupHead < cut,
\* invokes marshal.hint_finalized(cut, [validator]).
BackupHandleQuery ==
    /\ queryInFlight
    /\ queryInFlight' = FALSE
    /\ statusReply' = IF backupHead = 1 THEN "AtCut" ELSE "Behind"
    /\ hintIssued' = IF HintOnQuery /\ backupHead = 0 THEN TRUE ELSE hintIssued
    /\ UNCHANGED <<phase, certTokens, notarizationSent, finalizationState,
                   droppedByRateLimit, backupHead, crossTermHinted>>

\* A peer from a different term sends Query(asking) while backup is behind:
\* backup must never call marshal.hint_finalized across terms.
BackupHandleCrossTermQuery ==
    /\ backupHead = 0
    /\ ~crossTermHinted
    /\ crossTermHinted' = IF HintOnQuery /\ ~CheckSameTerm THEN TRUE ELSE FALSE
    /\ UNCHANGED <<phase, certTokens, notarizationSent, finalizationState,
                   droppedByRateLimit, backupHead, queryInFlight, statusReply,
                   hintIssued>>

\* Once marshal receives HintFinalized(cut, [validator]), backfill fetches
\* Finalization(cut) and block cut over BACKFILL_CHANNEL and advances backupHead.
MarshalBackfill ==
    /\ hintIssued
    /\ backupHead = 0
    /\ backupHead' = 1
    /\ UNCHANGED <<phase, certTokens, notarizationSent, finalizationState,
                   droppedByRateLimit, queryInFlight, statusReply, hintIssued,
                   crossTermHinted>>

\* Active handles Status reply in confirmed().
ActiveHandleStatus ==
    /\ phase = "Settled"
    /\ statusReply /= "None"
    /\ phase' = IF statusReply = "AtCut" THEN "Confirmed" ELSE "Settled"
    /\ statusReply' = "None"
    /\ UNCHANGED <<certTokens, notarizationSent, finalizationState,
                   droppedByRateLimit, backupHead, queryInFlight, hintIssued,
                   crossTermHinted>>

Next ==
    \/ EmitNotarization
    \/ EmitFinalization
    \/ SettleHandover
    \/ SendQuery
    \/ BackupHandleQuery
    \/ BackupHandleCrossTermQuery
    \/ MarshalBackfill
    \/ ActiveHandleStatus

Fairness ==
    /\ WF_vars(EmitNotarization)
    /\ WF_vars(EmitFinalization)
    /\ WF_vars(SettleHandover)
    /\ WF_vars(SendQuery)
    /\ WF_vars(BackupHandleQuery)
    /\ WF_vars(MarshalBackfill)
    /\ WF_vars(ActiveHandleStatus)

Spec == Init /\ [][Next]_vars /\ Fairness

TypeOK ==
    /\ phase \in Phases
    /\ certTokens \in 0..BurstSize
    /\ notarizationSent \in BOOLEAN
    /\ finalizationState \in FinalizationStates
    /\ droppedByRateLimit \in BOOLEAN
    /\ backupHead \in {0, 1}
    /\ queryInFlight \in BOOLEAN
    /\ statusReply \in Replies
    /\ hintIssued \in BOOLEAN
    /\ crossTermHinted \in BOOLEAN

\* Safety: CERTIFICATE_CHANNEL never drops Finalization(cut) due to rate-limiter burst.
NoRateLimiterDrop == ~droppedByRateLimit

\* Safety: backup never hints marshal on a Query from a different term.
NoCrossTermHint == ~crossTermHinted

\* Liveness: handover confirmation always reaches Confirmed rather than
\* livelocking in Query -> Status(Behind) until ANSWER_TIMEOUT -> SuccessorNotCurrent.
HandoverEventuallyConfirms == <>(phase = "Confirmed")

====
