---- MODULE Handoff ----
EXTENDS Naturals

CONSTANTS Old, Successor, Cut, CheckAuthorization, FenceOldHolder, CopySecrets
ASSUME Old # Successor /\ Cut \in Nat

Devices == {Old, Successor}
Proposal == [holder : Devices, cut : 0..Cut, authorized : BOOLEAN]
Expected(p) == p.authorized /\ p.holder = Successor /\ p.cut = Cut

VARIABLES proposed, certified, running, term, legacyKeys, finalizers,
          observed, stoppedBoth, installedCut
vars == <<proposed, certified, running, term, legacyKeys, finalizers,
          observed, stoppedBoth, installedCut>>

Init ==
    /\ proposed = {}
    /\ certified = {}
    /\ running = Devices
    /\ term = 0
    /\ legacyKeys = {Old}
    /\ finalizers = {}
    /\ observed = {}
    /\ stoppedBoth = FALSE
    /\ installedCut = {}

Propose(p) ==
    /\ proposed = {}
    /\ certified = {}
    /\ proposed' = {p}
    /\ UNCHANGED <<certified, running, term, legacyKeys, finalizers, observed, stoppedBoth, installedCut>>

Certify(p) ==
    /\ p \in proposed
    /\ certified = {}
    /\ CheckAuthorization => Expected(p)
    /\ certified' = {p}
    /\ UNCHANGED <<proposed, running, term, legacyKeys, finalizers, observed, stoppedBoth, installedCut>>

Stop(device) ==
    /\ device \in running
    /\ running' = running \ {device}
    /\ stoppedBoth' = (stoppedBoth \/ (certified # {} /\ term = 0 /\ running' = {}))
    /\ UNCHANGED <<proposed, certified, term, legacyKeys, finalizers, observed, installedCut>>

Restart(device) ==
    /\ device \notin running
    /\ running' = running \cup {device}
    /\ UNCHANGED <<proposed, certified, term, legacyKeys, finalizers, observed, stoppedBoth, installedCut>>

Learn(device) ==
    /\ certified # {}
    /\ device \in running
    /\ observed' = observed \cup {device}
    /\ UNCHANGED <<proposed, certified, running, term, legacyKeys, finalizers, stoppedBoth, installedCut>>

Activate ==
    /\ Successor \in observed
    /\ term = 0
    /\ \E p \in certified :
        /\ p.holder \in running
        /\ installedCut' = {p.cut}
    /\ term' = 1
    /\ legacyKeys' = IF CopySecrets THEN Devices ELSE legacyKeys
    /\ UNCHANGED <<proposed, certified, running, observed, finalizers, stoppedBoth>>

Finalize(device) ==
    /\ term = 1
    /\ device \in running
    /\ device \in observed => device = Successor
    /\ FenceOldHolder => \E p \in certified : p.holder = device
    /\ finalizers' = finalizers \cup {device}
    /\ UNCHANGED <<proposed, certified, running, term, legacyKeys, observed, stoppedBoth, installedCut>>

Next ==
    \/ \E p \in Proposal : Propose(p) \/ Certify(p)
    \/ \E d \in Devices : Learn(d) \/ Stop(d) \/ Restart(d) \/ Finalize(d)
    \/ Activate

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ proposed \subseteq Proposal
    /\ certified \subseteq Proposal
    /\ observed \subseteq Devices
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
