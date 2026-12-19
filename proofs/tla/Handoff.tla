---- MODULE Handoff ----
EXTENDS Naturals

CONSTANTS Old, Successor, Cut, CheckAuthorization, FenceOldHolder
ASSUME Old # Successor /\ Cut \in Nat

Devices == {Old, Successor}
Proposal == [holder : Devices, cut : 0..Cut, authorized : BOOLEAN]
Expected(p) == p.authorized /\ p.holder = Successor /\ p.cut = Cut

VARIABLES proposed, certified, running, term, legacyKeys, finalizers,
          stoppedBoth, installedCut
vars == <<proposed, certified, running, term, legacyKeys, finalizers,
          stoppedBoth, installedCut>>

Init ==
    /\ proposed = {}
    /\ certified = {}
    /\ running = {Old}
    /\ term = 0
    /\ legacyKeys = {Old}
    /\ finalizers = {}
    /\ stoppedBoth = FALSE
    /\ installedCut = {}

Propose(p) ==
    /\ proposed = {}
    /\ certified = {}
    /\ proposed' = {p}
    /\ UNCHANGED <<certified, running, term, legacyKeys, finalizers, stoppedBoth, installedCut>>

Certify(p) ==
    /\ p \in proposed
    /\ certified = {}
    /\ CheckAuthorization => Expected(p)
    /\ certified' = {p}
    /\ UNCHANGED <<proposed, running, term, legacyKeys, finalizers, stoppedBoth, installedCut>>

Stop(device) ==
    /\ device \in running
    /\ running' = running \ {device}
    /\ stoppedBoth' = (stoppedBoth \/ (term = 0 /\ running' = {}))
    /\ UNCHANGED <<proposed, certified, term, legacyKeys, finalizers, installedCut>>

Restart(device) ==
    /\ device \notin running
    /\ running' = running \cup {device}
    /\ UNCHANGED <<proposed, certified, term, legacyKeys, finalizers, stoppedBoth, installedCut>>

Activate ==
    /\ term = 0
    /\ \E p \in certified :
        /\ p.holder \in running
        /\ installedCut' = {p.cut}
    /\ term' = 1
    /\ UNCHANGED <<proposed, certified, running, legacyKeys, finalizers, stoppedBoth>>

Finalize(device) ==
    /\ term = 1
    /\ device \in running
    /\ FenceOldHolder => \E p \in certified : p.holder = device
    /\ finalizers' = finalizers \cup {device}
    /\ UNCHANGED <<proposed, certified, running, term, legacyKeys, stoppedBoth, installedCut>>

Next ==
    \/ \E p \in Proposal : Propose(p) \/ Certify(p)
    \/ \E d \in Devices : Stop(d) \/ Restart(d) \/ Finalize(d)
    \/ Activate

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ proposed \subseteq Proposal
    /\ certified \subseteq Proposal
    /\ running \subseteq Devices
    /\ term \in 0..1
    /\ legacyKeys \subseteq Devices
    /\ finalizers \subseteq Devices
    /\ stoppedBoth \in BOOLEAN
    /\ installedCut \subseteq 0..Cut

AuthorizationBound == \A p \in certified : Expected(p)
OldHolderFenced == Old \notin finalizers
NoStoppedSuccessorFinalization == ~(stoppedBoth /\ Successor \in finalizers)
KeysStayLocal == legacyKeys = {Old}
ActivationCertified == term = 1 => installedCut = {Cut} /\ certified # {}
====
