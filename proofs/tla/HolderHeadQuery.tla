---- MODULE HolderHeadQuery ----
EXTENDS Naturals

\* Models the backup <-> holder HolderHeadQuery / WitnessQuery protocol on the
\* unreliable TERM_CHANNEL (`crates/vera-node/src/term/actor.rs`):
\*   1. Backup keeps at most one open query `(challenge, term, holder, witness)`
\*      in `head_query`, sends it (tolerating local backpressure / drops), and
\*      periodically retransmits while open.
\*   2. The unreliable channel may drop initial sends, retransmitted requests,
\*      or replies.
\*   3. The holder transiently holds back (`asking` during a wake probe) and
\*      silently drops queries received while holding back (and when held or
\*      demoted). For WitnessQuery, the holder spawns its single async signing
\*      task, ignores duplicate queries while signing is active, and emits the
\*      reply only if it still holds the same term and is not holding back when
\*      signing completes.
\*   4. While `head_query` is open, `reply.closed()` reclaims a cancelled slot
\*      immediately; durable authority changes (Accept::Follow / Accept::TakeOver
\*      / voided notice) clear `followed_holder` and fail the open query with
\*      `TermRefusal::Holder`; TermGuard advances fail the open query on
\*      reconciliation; and an authenticated reply from `followed_holder`
\*      matching `query.challenge` with a mismatched term fails fast with
\*      `TermRefusal::Holder` without modifying local term state.
\*
\* Fairness boundary:
\*   - Liveness assumes finitely many packet drops (`MaxDrops`) and transient
\*     holder `asking` windows (`MaxAskings`) that eventually clear
\*     (`WF_vars(HolderClearAsking)`).
\*   - Persistent hold-back (e.g. a permanently stale idle wake gate for passive
\*     HolderHeadQuery, a contested deployment, or a demoted/handed-over holder)
\*     is not assumed to clear; those queries are bounded by caller deadlines.

CONSTANTS
    Retransmit,              \* TRUE when backup periodically retransmits while open
    CheckReplyMatch,         \* TRUE when backup requires peer, term, and challenge match
    CheckHolderGuard,        \* TRUE when holder refuses to answer while holding back
    CancelOnChange,          \* TRUE when backup fails fast on authority/term invalidation
    FailOnTermMismatch,      \* TRUE when backup fails fast on mismatched-term reply from holder
    MaxDrops,                \* Finite bound on send/network drops (fairness of delivery)
    MaxAskings,              \* Finite bound on transient holder asking windows
    AllowAuthorityChange,    \* TRUE to allow durable follow/takeover or TermGuard advance
    AllowHolderTermAdvance,  \* TRUE to allow holder to advance term independently of backup
    AllowCallerCancel        \* TRUE to allow caller to drop its reply oneshot

ASSUME /\ Retransmit \in BOOLEAN
       /\ CheckReplyMatch \in BOOLEAN
       /\ CheckHolderGuard \in BOOLEAN
       /\ CancelOnChange \in BOOLEAN
       /\ FailOnTermMismatch \in BOOLEAN
       /\ MaxDrops \in Nat
       /\ MaxAskings \in Nat
       /\ AllowAuthorityChange \in BOOLEAN
       /\ AllowHolderTermAdvance \in BOOLEAN
       /\ AllowCallerCancel \in BOOLEAN

Peers == {"h1", "h2"}
Holders == {"none", "h1", "h2"}
Terms == {1, 2}
Challenges == {1, 2}
Kinds == {"head", "witness"}
CallerStates == {"idle", "waiting", "answered", "refused", "cancelled"}

VARIABLES
    \* Backup state
    backupTerm,
    followedHolder,
    slotOpen,
    queryKind,
    queryChallenge,
    queryTerm,
    queryHolder,
    callerState,
    secondStarted,
    \* Recorded answer (when callerState = "answered")
    answeredPeer,
    answeredTerm,
    answeredChallenge,
    \* Holder (h1) state
    holderTerm,
    holderAsking,
    holderSigning,
    signingTerm,
    signingChallenge,
    emittedWhileHoldingBack,
    \* Network and disruption budgets
    reqPending,         \* 0 if no request frame on wire, else challenge id
    reqKind,            \* "head" or "witness"
    replyPending,       \* TRUE if a genuine reply from h1 is on wire
    replyTerm,
    replyChallenge,
    dropsUsed,
    askingsUsed

vars == <<
    backupTerm,
    followedHolder,
    slotOpen,
    queryKind,
    queryChallenge,
    queryTerm,
    queryHolder,
    callerState,
    secondStarted,
    answeredPeer,
    answeredTerm,
    answeredChallenge,
    holderTerm,
    holderAsking,
    holderSigning,
    signingTerm,
    signingChallenge,
    emittedWhileHoldingBack,
    reqPending,
    reqKind,
    replyPending,
    replyTerm,
    replyChallenge,
    dropsUsed,
    askingsUsed
>>

Init ==
    /\ backupTerm = 1
    /\ followedHolder = "h1"
    /\ slotOpen = FALSE
    /\ queryKind \in Kinds
    /\ queryChallenge = 0
    /\ queryTerm = 0
    /\ queryHolder = "none"
    /\ callerState = "idle"
    /\ secondStarted = FALSE
    /\ answeredPeer = "none"
    /\ answeredTerm = 0
    /\ answeredChallenge = 0
    /\ holderTerm = 1
    /\ holderAsking = FALSE
    /\ holderSigning = FALSE
    /\ signingTerm = 0
    /\ signingChallenge = 0
    /\ emittedWhileHoldingBack = FALSE
    /\ reqPending = 0
    /\ reqKind = "head"
    /\ replyPending = FALSE
    /\ replyTerm = 0
    /\ replyChallenge = 0
    /\ dropsUsed = 0
    /\ askingsUsed = 0

QueryStale ==
    followedHolder /= queryHolder \/ backupTerm /= queryTerm

\* Backup accepts Command::HolderHead into its empty slot and sends the first
\* frame (which may also be lost to local backpressure via DropRequest).
StartQuery ==
    /\ callerState = "idle"
    /\ ~slotOpen
    /\ followedHolder = "h1"
    /\ slotOpen' = TRUE
    /\ queryChallenge' = 1
    /\ queryTerm' = backupTerm
    /\ queryHolder' = followedHolder
    /\ callerState' = "waiting"
    /\ reqPending' = 1
    /\ reqKind' = queryKind
    /\ UNCHANGED <<backupTerm, followedHolder, queryKind, secondStarted,
                   answeredPeer, answeredTerm, answeredChallenge,
                   holderTerm, holderAsking, holderSigning, signingTerm,
                   signingChallenge, emittedWhileHoldingBack,
                   replyPending, replyTerm, replyChallenge,
                   dropsUsed, askingsUsed>>

\* After a caller cancels, a new Command::HolderHead reconciles any closed slot
\* and installs the next query immediately.
StartSecondQueryAfterCancel ==
    /\ AllowCallerCancel
    /\ callerState = "cancelled"
    /\ ~secondStarted
    /\ followedHolder = "h1"
    /\ secondStarted' = TRUE
    /\ slotOpen' = TRUE
    /\ queryChallenge' = 2
    /\ queryTerm' = backupTerm
    /\ queryHolder' = followedHolder
    /\ callerState' = "waiting"
    /\ reqPending' = 2
    /\ reqKind' = queryKind
    /\ UNCHANGED <<backupTerm, followedHolder, queryKind,
                   answeredPeer, answeredTerm, answeredChallenge,
                   holderTerm, holderAsking, holderSigning, signingTerm,
                   signingChallenge, emittedWhileHoldingBack,
                   replyPending, replyTerm, replyChallenge,
                   dropsUsed, askingsUsed>>

\* Caller cancels by dropping its oneshot receiver.
CallerCancel ==
    /\ AllowCallerCancel
    /\ callerState = "waiting"
    /\ slotOpen
    /\ ~secondStarted
    /\ callerState' = "cancelled"
    /\ UNCHANGED <<backupTerm, followedHolder, slotOpen, queryKind,
                   queryChallenge, queryTerm, queryHolder,
                   secondStarted, answeredPeer, answeredTerm, answeredChallenge,
                   holderTerm, holderAsking, holderSigning, signingTerm,
                   signingChallenge, emittedWhileHoldingBack,
                   reqPending, reqKind, replyPending, replyTerm, replyChallenge,
                   dropsUsed, askingsUsed>>

\* Immediate slot cleanup via `query.reply.closed()` in `actor::run`.
CancelCleanup ==
    /\ slotOpen
    /\ callerState = "cancelled"
    /\ slotOpen' = FALSE
    /\ UNCHANGED <<backupTerm, followedHolder, queryKind, queryChallenge,
                   queryTerm, queryHolder, callerState, secondStarted,
                   answeredPeer, answeredTerm, answeredChallenge,
                   holderTerm, holderAsking, holderSigning, signingTerm,
                   signingChallenge, emittedWhileHoldingBack,
                   reqPending, reqKind, replyPending, replyTerm, replyChallenge,
                   dropsUsed, askingsUsed>>

\* Periodic retry timer (`retry_head_query()`): reconciles closed caller or
\* stale term/holder first; retransmits only if still valid.
RetryTick ==
    /\ slotOpen
    /\ IF callerState = "cancelled" THEN
           /\ slotOpen' = FALSE
           /\ UNCHANGED <<callerState, reqPending, reqKind>>
       ELSE IF CancelOnChange /\ QueryStale THEN
           /\ slotOpen' = FALSE
           /\ callerState' = "refused"
           /\ UNCHANGED <<reqPending, reqKind>>
       ELSE
           /\ Retransmit
           /\ reqPending = 0
           /\ reqPending' = queryChallenge
           /\ reqKind' = queryKind
           /\ UNCHANGED <<slotOpen, callerState>>
    /\ UNCHANGED <<backupTerm, followedHolder, queryKind, queryChallenge,
                   queryTerm, queryHolder, secondStarted,
                   answeredPeer, answeredTerm, answeredChallenge,
                   holderTerm, holderAsking, holderSigning, signingTerm,
                   signingChallenge, emittedWhileHoldingBack,
                   replyPending, replyTerm, replyChallenge,
                   dropsUsed, askingsUsed>>

\* Local send backpressure or unreliable TERM_CHANNEL drops a request frame.
DropRequest ==
    /\ reqPending /= 0
    /\ dropsUsed < MaxDrops
    /\ reqPending' = 0
    /\ dropsUsed' = dropsUsed + 1
    /\ UNCHANGED <<backupTerm, followedHolder, slotOpen, queryKind,
                   queryChallenge, queryTerm, queryHolder, callerState,
                   secondStarted, answeredPeer, answeredTerm,
                   answeredChallenge, holderTerm, holderAsking,
                   holderSigning, signingTerm, signingChallenge,
                   emittedWhileHoldingBack, reqKind, replyPending, replyTerm,
                   replyChallenge, askingsUsed>>

\* Unreliable TERM_CHANNEL drops an in-flight reply frame.
DropReply ==
    /\ replyPending
    /\ dropsUsed < MaxDrops
    /\ replyPending' = FALSE
    /\ dropsUsed' = dropsUsed + 1
    /\ UNCHANGED <<backupTerm, followedHolder, slotOpen, queryKind,
                   queryChallenge, queryTerm, queryHolder, callerState,
                   secondStarted, answeredPeer, answeredTerm,
                   answeredChallenge, holderTerm, holderAsking,
                   holderSigning, signingTerm, signingChallenge,
                   emittedWhileHoldingBack, reqPending, reqKind,
                   replyTerm, replyChallenge, askingsUsed>>

\* Holder transiently enters `asking` (e.g. during a held wake probe).
HolderEnterAsking ==
    /\ ~holderAsking
    /\ askingsUsed < MaxAskings
    /\ holderAsking' = TRUE
    /\ askingsUsed' = askingsUsed + 1
    /\ UNCHANGED <<backupTerm, followedHolder, slotOpen, queryKind,
                   queryChallenge, queryTerm, queryHolder, callerState,
                   secondStarted, answeredPeer, answeredTerm,
                   answeredChallenge, holderTerm, holderSigning, signingTerm,
                   signingChallenge, emittedWhileHoldingBack,
                   reqPending, reqKind, replyPending, replyTerm, replyChallenge,
                   dropsUsed>>

\* Holder exits `asking` once its probe completes.
HolderClearAsking ==
    /\ holderAsking
    /\ holderAsking' = FALSE
    /\ UNCHANGED <<backupTerm, followedHolder, slotOpen, queryKind,
                   queryChallenge, queryTerm, queryHolder, callerState,
                   secondStarted, answeredPeer, answeredTerm,
                   answeredChallenge, holderTerm, holderSigning, signingTerm,
                   signingChallenge, emittedWhileHoldingBack,
                   reqPending, reqKind, replyPending, replyTerm, replyChallenge,
                   dropsUsed, askingsUsed>>

\* Holder receives HolderHeadQuery: drops silently while holding back (when
\* CheckHolderGuard is TRUE), otherwise answers immediately with holderTerm.
HolderHandleHeadQuery ==
    /\ reqPending /= 0
    /\ reqKind = "head"
    /\ reqPending' = 0
    /\ IF CheckHolderGuard /\ holderAsking THEN
           UNCHANGED <<replyPending, replyTerm, replyChallenge,
                      emittedWhileHoldingBack>>
       ELSE
           /\ replyPending' = TRUE
           /\ replyTerm' = holderTerm
           /\ replyChallenge' = reqPending
           /\ emittedWhileHoldingBack' = (emittedWhileHoldingBack \/ holderAsking)
    /\ UNCHANGED <<backupTerm, followedHolder, slotOpen, queryKind,
                   queryChallenge, queryTerm, queryHolder, callerState,
                   secondStarted, answeredPeer, answeredTerm,
                   answeredChallenge, holderTerm, holderAsking,
                   holderSigning, signingTerm, signingChallenge,
                   reqKind, dropsUsed, askingsUsed>>

\* Holder receives WitnessQuery: drops silently while holding back (when
\* CheckHolderGuard is TRUE) or already signing; otherwise spawns signing.
HolderHandleWitnessQuery ==
    /\ reqPending /= 0
    /\ reqKind = "witness"
    /\ reqPending' = 0
    /\ IF (CheckHolderGuard /\ holderAsking) \/ holderSigning THEN
           UNCHANGED <<holderSigning, signingTerm, signingChallenge>>
       ELSE
           /\ holderSigning' = TRUE
           /\ signingTerm' = holderTerm
           /\ signingChallenge' = reqPending
    /\ UNCHANGED <<backupTerm, followedHolder, slotOpen, queryKind,
                   queryChallenge, queryTerm, queryHolder, callerState,
                   secondStarted, answeredPeer, answeredTerm,
                   answeredChallenge, holderTerm, holderAsking,
                   emittedWhileHoldingBack, reqKind,
                   replyPending, replyTerm, replyChallenge,
                   dropsUsed, askingsUsed>>

\* Holder finishes async witness signing: emits HolderHead only if still on the
\* same term and (when CheckHolderGuard is TRUE) not holding back.
HolderFinishSigning ==
    /\ holderSigning
    /\ holderSigning' = FALSE
    /\ IF (~CheckHolderGuard \/ ~holderAsking) /\ signingTerm = holderTerm THEN
           /\ replyPending' = TRUE
           /\ replyTerm' = signingTerm
           /\ replyChallenge' = signingChallenge
           /\ emittedWhileHoldingBack' = (emittedWhileHoldingBack \/ holderAsking)
       ELSE
           UNCHANGED <<replyPending, replyTerm, replyChallenge,
                      emittedWhileHoldingBack>>
    /\ UNCHANGED <<backupTerm, followedHolder, slotOpen, queryKind,
                   queryChallenge, queryTerm, queryHolder, callerState,
                   secondStarted, answeredPeer, answeredTerm,
                   answeredChallenge, holderTerm, holderAsking,
                   signingTerm, signingChallenge, reqPending, reqKind,
                   dropsUsed, askingsUsed>>

Accepts(peer, term, ch) ==
    IF CheckReplyMatch THEN
        /\ peer = followedHolder
        /\ peer = queryHolder
        /\ ch = queryChallenge
        /\ term = queryTerm
        /\ term = backupTerm
    ELSE
        TRUE

MismatchedHolderTerm(peer, term, ch) ==
    /\ FailOnTermMismatch
    /\ CheckReplyMatch
    /\ peer = followedHolder
    /\ peer = queryHolder
    /\ ch = queryChallenge
    /\ (term /= queryTerm \/ term /= backupTerm)

\* Backup receives the genuine HolderHead reply from h1.
BackupReceiveGoodReply ==
    /\ replyPending
    /\ replyPending' = FALSE
    /\ IF ~slotOpen THEN
           UNCHANGED <<slotOpen, callerState, answeredPeer, answeredTerm, answeredChallenge>>
       ELSE IF callerState = "cancelled" THEN
           /\ slotOpen' = FALSE
           /\ UNCHANGED <<callerState, answeredPeer, answeredTerm, answeredChallenge>>
       ELSE IF CancelOnChange /\ QueryStale THEN
           /\ slotOpen' = FALSE
           /\ callerState' = "refused"
           /\ UNCHANGED <<answeredPeer, answeredTerm, answeredChallenge>>
       ELSE IF Accepts("h1", replyTerm, replyChallenge) THEN
           /\ slotOpen' = FALSE
           /\ callerState' = "answered"
           /\ answeredPeer' = "h1"
           /\ answeredTerm' = replyTerm
           /\ answeredChallenge' = replyChallenge
       ELSE IF MismatchedHolderTerm("h1", replyTerm, replyChallenge) THEN
           /\ slotOpen' = FALSE
           /\ callerState' = "refused"
           /\ UNCHANGED <<answeredPeer, answeredTerm, answeredChallenge>>
       ELSE
           UNCHANGED <<slotOpen, callerState, answeredPeer, answeredTerm, answeredChallenge>>
    /\ UNCHANGED <<backupTerm, followedHolder, queryKind, queryChallenge,
                   queryTerm, queryHolder, secondStarted,
                   holderTerm, holderAsking, holderSigning, signingTerm,
                   signingChallenge, emittedWhileHoldingBack,
                   reqPending, reqKind, replyTerm, replyChallenge,
                   dropsUsed, askingsUsed>>

\* Backup receives a delayed, wrong-challenge, stale-term, or foreign-peer
\* HolderHead frame from the network.
BackupReceiveMismatchedReply(peer, term, ch) ==
    /\ slotOpen
    /\ callerState = "waiting"
    /\ ~(peer = "h1" /\ term = queryTerm /\ term = backupTerm /\ ch = queryChallenge)
    \* Only genuine replies from h1 carry a matching challenge with a mismatched term
    \* (handled by BackupReceiveGoodReply when holderTerm actually advanced).
    /\ ~(peer = "h1" /\ ch = queryChallenge)
    /\ IF CancelOnChange /\ QueryStale THEN
           /\ slotOpen' = FALSE
           /\ callerState' = "refused"
           /\ UNCHANGED <<answeredPeer, answeredTerm, answeredChallenge>>
       ELSE IF Accepts(peer, term, ch) THEN
           /\ slotOpen' = FALSE
           /\ callerState' = "answered"
           /\ answeredPeer' = peer
           /\ answeredTerm' = term
           /\ answeredChallenge' = ch
       ELSE
           UNCHANGED <<slotOpen, callerState, answeredPeer, answeredTerm, answeredChallenge>>
    /\ UNCHANGED <<backupTerm, followedHolder, queryKind, queryChallenge,
                   queryTerm, queryHolder, secondStarted,
                   holderTerm, holderAsking, holderSigning, signingTerm,
                   signingChallenge, emittedWhileHoldingBack,
                   reqPending, reqKind, replyPending, replyTerm, replyChallenge,
                   dropsUsed, askingsUsed>>

\* Holder advances to a newer term independently while the backup has not yet
\* advanced its TermGuard or restarted.
HolderAdvanceTerm ==
    /\ AllowHolderTermAdvance
    /\ holderTerm = 1
    /\ slotOpen
    /\ holderTerm' = 2
    /\ UNCHANGED <<backupTerm, followedHolder, slotOpen, queryKind,
                   queryChallenge, queryTerm, queryHolder, callerState,
                   secondStarted, answeredPeer, answeredTerm, answeredChallenge,
                   holderAsking, holderSigning, signingTerm, signingChallenge,
                   emittedWhileHoldingBack, reqPending, reqKind,
                   replyPending, replyTerm, replyChallenge,
                   dropsUsed, askingsUsed>>

\* Backup's TermGuard advances (e.g. vera-app applied a finalized block of term 2).
BackupAdvanceTerm ==
    /\ AllowAuthorityChange
    /\ backupTerm = 1
    /\ slotOpen
    /\ backupTerm' = 2
    /\ UNCHANGED <<followedHolder, slotOpen, queryKind, queryChallenge,
                   queryTerm, queryHolder, callerState,
                   secondStarted, answeredPeer, answeredTerm, answeredChallenge,
                   holderTerm, holderAsking, holderSigning, signingTerm,
                   signingChallenge, emittedWhileHoldingBack, reqPending,
                   reqKind, replyPending, replyTerm, replyChallenge,
                   dropsUsed, askingsUsed>>

\* Backup durably accepts a replacement/takeover/voiding certificate
\* (`Accept::Follow`, `Accept::TakeOver`, or `notice()` -> `store()`),
\* clearing `followedHolder` and failing any open query immediately.
BackupSupersedeAuthority ==
    /\ AllowAuthorityChange
    /\ followedHolder = "h1"
    /\ slotOpen
    /\ followedHolder' = "none"
    /\ IF CancelOnChange THEN
           /\ slotOpen' = FALSE
           /\ callerState' = IF callerState = "waiting" THEN "refused" ELSE callerState
       ELSE
           UNCHANGED <<slotOpen, callerState>>
    /\ UNCHANGED <<backupTerm, queryKind, queryChallenge,
                   queryTerm, queryHolder, secondStarted,
                   answeredPeer, answeredTerm, answeredChallenge,
                   holderTerm, holderAsking, holderSigning, signingTerm,
                   signingChallenge, emittedWhileHoldingBack, reqPending,
                   reqKind, replyPending, replyTerm, replyChallenge,
                   dropsUsed, askingsUsed>>

Next ==
    \/ StartQuery
    \/ StartSecondQueryAfterCancel
    \/ CallerCancel
    \/ CancelCleanup
    \/ RetryTick
    \/ DropRequest
    \/ DropReply
    \/ HolderEnterAsking
    \/ HolderClearAsking
    \/ HolderHandleHeadQuery
    \/ HolderHandleWitnessQuery
    \/ HolderFinishSigning
    \/ BackupReceiveGoodReply
    \/ \E p \in Peers, t \in Terms, c \in Challenges :
           BackupReceiveMismatchedReply(p, t, c)
    \/ HolderAdvanceTerm
    \/ BackupAdvanceTerm
    \/ BackupSupersedeAuthority

Fairness ==
    /\ WF_vars(StartQuery)
    /\ WF_vars(CancelCleanup)
    /\ WF_vars(RetryTick)
    /\ WF_vars(HolderClearAsking)
    /\ WF_vars(HolderHandleHeadQuery)
    /\ WF_vars(HolderHandleWitnessQuery)
    /\ WF_vars(HolderFinishSigning)
    /\ WF_vars(BackupReceiveGoodReply)

Spec == Init /\ [][Next]_vars /\ Fairness

TypeOK ==
    /\ backupTerm \in Terms
    /\ followedHolder \in Holders
    /\ slotOpen \in BOOLEAN
    /\ queryKind \in Kinds
    /\ queryChallenge \in {0} \cup Challenges
    /\ queryTerm \in {0} \cup Terms
    /\ queryHolder \in Holders
    /\ callerState \in CallerStates
    /\ secondStarted \in BOOLEAN
    /\ answeredPeer \in Holders
    /\ answeredTerm \in {0} \cup Terms
    /\ answeredChallenge \in {0} \cup Challenges
    /\ holderTerm \in Terms
    /\ holderAsking \in BOOLEAN
    /\ holderSigning \in BOOLEAN
    /\ signingTerm \in {0} \cup Terms
    /\ signingChallenge \in {0} \cup Challenges
    /\ emittedWhileHoldingBack \in BOOLEAN
    /\ reqPending \in {0} \cup Challenges
    /\ reqKind \in Kinds
    /\ replyPending \in BOOLEAN
    /\ replyTerm \in {0} \cup Terms
    /\ replyChallenge \in {0} \cup Challenges
    /\ dropsUsed \in 0..MaxDrops
    /\ askingsUsed \in 0..MaxAskings

\* Safety: an accepted HolderHead reply always matches the live query's
\* followed holder, term, and challenge.
AnswerMatchesQuery ==
    callerState = "answered" =>
        /\ answeredPeer = queryHolder
        /\ answeredPeer = followedHolder
        /\ answeredTerm = queryTerm
        /\ answeredTerm = backupTerm
        /\ answeredChallenge = queryChallenge
        /\ queryHolder = "h1"

\* Safety: the holder never emits a HolderHead reply while holding back.
NoAnswerWhileHoldingBack ==
    ~emittedWhileHoldingBack

\* Safety: once a query is answered or refused, the single slot is free.
SlotFreeWhenSettled ==
    callerState \in {"answered", "refused"} => ~slotOpen

\* Liveness: every started query eventually settles (answered, refused on
\* authority/term change or holder term mismatch, or cancelled by caller).
QueryEventuallySettles ==
    [](callerState = "waiting" => <>(callerState \in {"answered", "refused", "cancelled"}))

\* Liveness: a cancelled caller's slot is reclaimed even if no subsequent query
\* arrives (or immediately replaced when a second query arrives).
CancelledSlotEventuallyFrees ==
    []((slotOpen /\ callerState = "cancelled") => <>(~slotOpen \/ (callerState = "waiting" /\ queryChallenge = 2)))

====
