---- MODULE ReceiptEpoch ----
(* The receipt verifier and header stream share a schedule. The committee
   evidence and signed receipt are valid. Installation publishes one
   authenticated successor. The old path checks the schedule a second time
   to decide whether the first failure needs recovery. *)
CONSTANT Reverify
VARIABLES header, trusted, receipt
vars == <<header, trusted, receipt>>

Init == /\ header = "ready"
        /\ trusted = FALSE
        /\ receipt = "ready"

ObserveHeader == /\ header = "ready"
                 /\ header' = IF trusted THEN "done" ELSE "refresh"
                 /\ UNCHANGED <<trusted, receipt>>

Install == /\ header = "refresh"
           /\ header' = "done"
           /\ trusted' = TRUE
           /\ UNCHANGED receipt

Verify == /\ receipt = "ready"
          /\ receipt' = IF trusted THEN "verified" ELSE "unknown"
          /\ UNCHANGED <<header, trusted>>

Recover == /\ receipt = "unknown"
           /\ receipt' = IF ~trusted THEN "refresh" ELSE IF Reverify THEN "ready" ELSE "failed"
           /\ UNCHANGED <<header, trusted>>

Refresh == /\ receipt = "refresh"
           /\ trusted' = TRUE
           /\ receipt' = "ready"
           /\ UNCHANGED header

Next == ObserveHeader \/ Install \/ Verify \/ Recover \/ Refresh
NoStaleError == receipt # "failed"
VerifiedUnderTrust == receipt = "verified" => trusted
====
