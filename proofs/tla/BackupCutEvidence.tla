---- MODULE BackupCutEvidence ----
\* A restarted backup knows its certificate but has already passed the cut.
\* Each signed announcement can supply a lost opportunity to ask its holder.
CONSTANTS Ask, CheckReply, StoreFirst
VARIABLES phase, requested, saved, served, restarted
vars == <<phase, requested, saved, served, restarted>>

Init == /\ phase = "starting" /\ requested = FALSE
        /\ saved = "none" /\ served = "none" /\ restarted = FALSE

\* The holder eventually becomes reachable and can supply a verified reply.
Connect == /\ phase = "starting" /\ phase' = "connected"
           /\ UNCHANGED <<requested, saved, served, restarted>>
Announce == /\ Ask /\ saved = "none" /\ requested' = TRUE
            /\ UNCHANGED <<phase, saved, served, restarted>>

\* A reply from another peer, for another cut or with invalid proofs cannot install.
Reply(proof) ==
    /\ requested /\ requested' = FALSE
    /\ IF CheckReply /\ proof # "verified"
          THEN UNCHANGED <<saved, served>>
          ELSE IF StoreFirst THEN saved' = proof /\ UNCHANGED served
                             ELSE served' = proof /\ UNCHANGED saved
    /\ UNCHANGED <<phase, restarted>>
GoodReply == phase = "connected" /\ Reply("verified")
LateReply == phase = "starting" /\ Reply("stale")

\* Publishing follows the durable write. Starting again reads only that write.
Publish == /\ saved # "none" /\ served' = saved
           /\ UNCHANGED <<phase, requested, saved, restarted>>
Restart == /\ ~restarted /\ restarted' = TRUE /\ requested' = FALSE
           /\ served' = saved /\ phase' = "starting" /\ UNCHANGED saved
Next == Connect \/ Announce \/ GoodReply \/ LateReply \/ Publish \/ Restart \/ UNCHANGED vars
Spec == Init /\ [][Next]_vars /\ WF_vars(Connect) /\ WF_vars(Announce)
        /\ WF_vars(GoodReply) /\ WF_vars(Publish)
Verified == saved # "stale"
Durable == served = "none" \/ served = saved
Recovered == <>[](served = "verified")
====
