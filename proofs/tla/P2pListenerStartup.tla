---- MODULE P2pListenerStartup ----
EXTENDS Naturals

\* Models embedded and daemon Vera P2P listener startup against a concurrent
\* external process competing for loopback ports:
\*   - HandOffBoundListener = TRUE: ReservedListener + PreboundNetwork binds
\*     the OS socket once and transfers that bound listener directly to
\*     Commonware's listener actor with zero release-and-rebind window.
\*   - WaitForListenerClaim = TRUE: run_node_with_options waits until
\*     Commonware's listener actor has claimed the bound listener before
\*     exposing RPC and reporting ready.
\*   - BindBeforeDurableMutation = TRUE: listener binding succeeds before
\*     durable role/rewind mutations (settle_role / rewind), so an occupied
\*     explicit port leaves durable state untouched.
\*   - AllowExplicitFallback = FALSE: an explicit non-zero listen port never
\*     silently falls back to another port when occupied.
\*   - AllowPreClaimFault = TRUE: allows sibling actor exit before listener
\*     claim and host cancellation before ready, proving clean termination and
\*     socket release.

CONSTANTS
    HandOffBoundListener,
    WaitForListenerClaim,
    BindBeforeDurableMutation,
    AllowExplicitFallback,
    AllowPreClaimFault

ASSUME /\ HandOffBoundListener \in BOOLEAN
       /\ WaitForListenerClaim \in BOOLEAN
       /\ BindBeforeDurableMutation \in BOOLEAN
       /\ AllowExplicitFallback \in BOOLEAN
       /\ AllowPreClaimFault \in BOOLEAN

Ports == {1, 2}
ExplicitPort == 1
PortModes == {"ephemeral", "explicit"}
Phases == {
    "Init",
    "RoleSettled",
    "Reserved",
    "StorageReady",
    "Released",
    "ActorsSpawned",
    "FailedBind",
    "StoppedPreClaim",
    "Cancelled",
    "CrashedBind"
}
ListenerStates == {"Unbound", "Bound", "Panicked"}

VARIABLES
    portMode,
    contenderPort,
    nodePort,
    chosenPort,
    durableMutated,
    phase,
    listenerState,
    reportedReady

vars == <<
    portMode,
    contenderPort,
    nodePort,
    chosenPort,
    durableMutated,
    phase,
    listenerState,
    reportedReady
>>

Init ==
    /\ portMode \in PortModes
    /\ contenderPort \in {0} \cup Ports
    /\ nodePort = 0
    /\ chosenPort = 0
    /\ durableMutated = FALSE
    /\ phase = "Init"
    /\ listenerState = "Unbound"
    /\ reportedReady = FALSE

\* An external process binds any port not currently held by the node.
ContenderAcquire(p) ==
    /\ contenderPort = 0
    /\ p # nodePort
    /\ contenderPort' = p
    /\ UNCHANGED <<portMode, nodePort, chosenPort, durableMutated, phase,
                   listenerState, reportedReady>>

\* The external process closes its socket.
ContenderRelease ==
    /\ contenderPort # 0
    /\ contenderPort' = 0
    /\ UNCHANGED <<portMode, nodePort, chosenPort, durableMutated, phase,
                   listenerState, reportedReady>>

\* Initial OS bind: port 0 chooses any free ephemeral port; an explicit port
\* binds only ExplicitPort unless broken fallback is enabled.
BindInitial ==
    /\ IF BindBeforeDurableMutation THEN phase = "Init" ELSE phase = "RoleSettled"
    /\ LET nextPhase == IF BindBeforeDurableMutation THEN "Reserved" ELSE "StorageReady"
       IN IF portMode = "ephemeral" THEN
              \E p \in Ports :
                  /\ p # contenderPort
                  /\ nodePort' = p
                  /\ chosenPort' = p
                  /\ phase' = nextPhase
          ELSE IF ExplicitPort # contenderPort THEN
              /\ nodePort' = ExplicitPort
              /\ chosenPort' = ExplicitPort
              /\ phase' = nextPhase
          ELSE IF AllowExplicitFallback THEN
              \E p \in Ports \ {ExplicitPort} :
                  /\ p # contenderPort
                  /\ nodePort' = p
                  /\ chosenPort' = p
                  /\ phase' = nextPhase
          ELSE
              /\ phase' = "FailedBind"
              /\ UNCHANGED <<nodePort, chosenPort>>
    /\ UNCHANGED <<portMode, contenderPort, durableMutated, listenerState, reportedReady>>

\* Durable role/rewind writes (settle_role / rewind) and storage initialization.
MutateDurableRole ==
    /\ IF BindBeforeDurableMutation THEN phase = "Reserved" ELSE phase = "Init"
    /\ durableMutated' = TRUE
    /\ phase' = IF BindBeforeDurableMutation THEN "StorageReady" ELSE "RoleSettled"
    /\ UNCHANGED <<portMode, contenderPort, nodePort, chosenPort, listenerState, reportedReady>>

\* Legacy reservation release before Commonware's listener actor binds.
ReleasePort ==
    /\ ~HandOffBoundListener
    /\ phase = "StorageReady"
    /\ nodePort' = 0
    /\ phase' = "Released"
    /\ UNCHANGED <<portMode, contenderPort, chosenPort, durableMutated,
                   listenerState, reportedReady>>

\* p2p.start() spawns Commonware's network and listener actor asynchronously.
SpawnActors ==
    /\ IF HandOffBoundListener
           THEN phase = "StorageReady"
           ELSE phase = "Released"
    /\ phase' = "ActorsSpawned"
    /\ UNCHANGED <<portMode, contenderPort, nodePort, chosenPort, durableMutated,
                   listenerState, reportedReady>>

\* Commonware's listener::Actor runs connection::bind(address).
ListenerBind ==
    /\ phase = "ActorsSpawned"
    /\ listenerState = "Unbound"
    /\ IF HandOffBoundListener THEN
           /\ listenerState' = "Bound"
           /\ UNCHANGED <<nodePort, phase>>
       ELSE IF chosenPort # contenderPort THEN
           /\ nodePort' = chosenPort
           /\ listenerState' = "Bound"
           /\ UNCHANGED phase
       ELSE
           /\ listenerState' = "Panicked"
           /\ phase' = "CrashedBind"
           /\ UNCHANGED nodePort
    /\ UNCHANGED <<portMode, contenderPort, chosenPort, durableMutated, reportedReady>>

\* A sibling startup actor exits before listener::Actor claims its socket;
\* PreboundSlot::clear() releases any unclaimed listener cleanly.
ActorExitBeforeClaim ==
    /\ AllowPreClaimFault
    /\ phase = "ActorsSpawned"
    /\ listenerState = "Unbound"
    /\ ~reportedReady
    /\ nodePort' = 0
    /\ phase' = "StoppedPreClaim"
    /\ UNCHANGED <<portMode, contenderPort, chosenPort, durableMutated,
                   listenerState, reportedReady>>

\* Caller cancels/drops start() before ready; cleanup drops the listener.
HostCancel ==
    /\ AllowPreClaimFault
    /\ ~reportedReady
    /\ phase \in {"Reserved", "RoleSettled", "StorageReady", "Released", "ActorsSpawned"}
    /\ nodePort' = 0
    /\ phase' = "Cancelled"
    /\ UNCHANGED <<portMode, contenderPort, chosenPort, durableMutated,
                   listenerState, reportedReady>>

\* run_node_with_options exposes RPC and signals ready.
ReportReady ==
    /\ phase = "ActorsSpawned"
    /\ ~reportedReady
    /\ WaitForListenerClaim => listenerState = "Bound"
    /\ reportedReady' = TRUE
    /\ UNCHANGED <<portMode, contenderPort, nodePort, chosenPort, durableMutated,
                   phase, listenerState>>

\* Explicit terminal self-loop so non-terminal deadlocks are never masked.
Terminal ==
    /\ (reportedReady \/ phase \in {"FailedBind", "StoppedPreClaim", "Cancelled", "CrashedBind"})
    /\ UNCHANGED vars

Next ==
    \/ (\E p \in Ports : ContenderAcquire(p))
    \/ ContenderRelease
    \/ BindInitial
    \/ MutateDurableRole
    \/ ReleasePort
    \/ SpawnActors
    \/ ListenerBind
    \/ ActorExitBeforeClaim
    \/ HostCancel
    \/ ReportReady
    \/ Terminal

Spec ==
    /\ Init
    /\ [][Next]_vars
    /\ WF_vars(BindInitial)
    /\ WF_vars(MutateDurableRole)
    /\ WF_vars(ReleasePort)
    /\ WF_vars(SpawnActors)
    /\ WF_vars(ListenerBind)
    /\ WF_vars(ReportReady)

TypeOK ==
    /\ portMode \in PortModes
    /\ contenderPort \in {0} \cup Ports
    /\ nodePort \in {0} \cup Ports
    /\ chosenPort \in {0} \cup Ports
    /\ durableMutated \in BOOLEAN
    /\ phase \in Phases
    /\ listenerState \in ListenerStates
    /\ reportedReady \in BOOLEAN
    \* OS kernel mutual exclusion: node and contender never hold the same port.
    /\ (nodePort = 0 \/ contenderPort # nodePort)

\* Reporting ready guarantees the listener actor owns the bound socket and
\* no external process holds the announced port.
ReadyImpliesListenerBound ==
    reportedReady =>
        /\ listenerState = "Bound"
        /\ chosenPort # 0
        /\ nodePort = chosenPort
        /\ contenderPort # chosenPort

\* Commonware's listener::Actor never panics with BindFailed.
NoBindPanic ==
    /\ listenerState # "Panicked"
    /\ phase # "CrashedBind"

\* An explicit non-zero port never silently binds a different port.
ExplicitPortExactOrRefused ==
    (portMode = "explicit" /\ reportedReady) => chosenPort = ExplicitPort

\* Failing to bind an occupied port never leaves durable role/rewind mutations.
NoDurableMutationOnBindFailure ==
    phase = "FailedBind" => ~durableMutated

\* Failed, aborted, or cancelled startup releases any bound socket.
StoppedReleasesSocket ==
    (phase \in {"FailedBind", "StoppedPreClaim", "Cancelled"}) => nodePort = 0

\* Startup always reaches ready or a clean typed refusal/stop (never CrashedBind).
StartupEventuallyTerminates ==
    <>(reportedReady \/ phase \in {"FailedBind", "StoppedPreClaim", "Cancelled"})

\* Without pre-claim faults, every ephemeral (port 0) start eventually reports
\* ready with a bound listener.
EphemeralStartEventuallyReady ==
    portMode = "ephemeral" => <>(reportedReady /\ listenerState = "Bound")

====
