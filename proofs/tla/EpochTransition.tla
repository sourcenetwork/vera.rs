---- MODULE EpochTransition ----
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Old, Successor, EpochLength, ActivationEpoch, Cut, MaxHeight,
          VerifyScheme, FenceSuccessorEpoch

ASSUME /\ Old # Successor
       /\ EpochLength \in Nat \ {0}
       /\ ActivationEpoch \in Nat \ {0}
       /\ Cut \in 1..MaxHeight
       /\ (Cut + 1) % EpochLength = 0
       /\ ActivationEpoch <= (Cut + 1) \div EpochLength
       /\ Cut < MaxHeight

Devices == {Old, Successor}
Schemes == {"BLS", "ML-DSA"}
Epoch(height) == height \div EpochLength
Scheme(height) == IF Epoch(height) < ActivationEpoch THEN "BLS" ELSE "ML-DSA"

VARIABLES chain, certified, term, verified
vars == <<chain, certified, term, verified>>

Init ==
    /\ chain = <<>>
    /\ certified = FALSE
    /\ term = 0
    /\ verified = [device \in Devices |-> 0]

\* The device verifies the next committee through the authenticated boundary.
VerifyNext(device) ==
    /\ verified[device] < Epoch(Len(chain) + 1)
    /\ verified' = [verified EXCEPT ![device] = @ + 1]
    /\ UNCHANGED <<chain, certified, term>>

\* Account authorization fixes the holder and the cut. The handoff model
\* checks that authorization independently.
Certify ==
    /\ ~certified
    /\ Len(chain) >= Cut
    /\ certified' = TRUE
    /\ UNCHANGED <<chain, term, verified>>

Activate ==
    /\ certified
    /\ term = 0
    /\ verified[Successor] >= Epoch(Cut + 1)
    /\ chain' = SubSeq(chain, 1, Cut)
    /\ term' = 1
    /\ UNCHANGED <<certified, verified>>

Commit(device, scheme) ==
    LET height == Len(chain) + 1 IN
    /\ height <= MaxHeight
    /\ verified[device] >= Epoch(height)
    /\ VerifyScheme => scheme = Scheme(height)
    /\ (term = 0 => device = Old)
    /\ (term = 1 /\ FenceSuccessorEpoch => device = Successor)
    /\ chain' = Append(chain,
                       [holder |-> device, signature |-> scheme, term |-> term])
    /\ UNCHANGED <<certified, term, verified>>

Next ==
    \/ \E device \in Devices : VerifyNext(device)
    \/ Certify
    \/ Activate
    \/ \E device \in Devices, scheme \in Schemes : Commit(device, scheme)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ term \in 0..1
    /\ certified \in BOOLEAN
    /\ verified \in [Devices -> 0..Epoch(MaxHeight + 1)]
    /\ Len(chain) <= MaxHeight
    /\ chain \in Seq([holder : Devices, signature : Schemes, term : 0..1])

EveryCertificateUsesItsEpochScheme ==
    \A height \in DOMAIN chain : chain[height].signature = Scheme(height)

SuccessorEpochFenced ==
    \A height \in DOMAIN chain :
        chain[height].term = 1 => chain[height].holder = Successor

CutPreserved ==
    term = 1 => certified /\ Len(chain) >= Cut
                /\ \A height \in DOMAIN chain :
                      chain[height].term = IF height <= Cut THEN 0 ELSE 1

NoSuccessorEpochCommit == ~(term = 1 /\ Len(chain) > Cut)
====
