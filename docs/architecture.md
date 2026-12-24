# Vera architecture

Vera is a replicated authorization and coordination service. Independent Rust
processes agree on ordered revisions, execute the same access-control rules, and
return results that clients can verify. Operators control consensus membership.
DefraDB stores application documents; Vera stores policies, relationships,
identities, coordination records, and their certified history.

This describes the native implementation. Source-bound recovery, consumer and
workload results are recorded in the [qualification report](native-qualification-20261014.md)
and [operating envelope](storage-resource-envelope.md). Those finite local results
do not establish a release's behavior across every deployment or a WAN.

The [causal authorization design](causal-authorization.md) records the agreed
direction for offline policy and document histories, existing function boundaries,
and the unresolved revocation rules. That design is not yet an enabled ACP feature.

## Service boundaries

```mermaid
flowchart TB
    App[Application]
    Defra[DefraDB · Rust<br/>Documents and queries]
    Orbis[Orbis · Rust<br/>Application signing and encryption]
    subgraph Vera[Vera consensus group · Rust]
        V1[Member A]
        V2[Member B]
        V3[Member C]
        V4[Member D]
        V1 <-->|Simplex| V2
        V2 <--> V3
        V3 <--> V4
        V4 <--> V1
    end
    App --> Defra
    App -->|Native requests and verified evidence| Vera
    Defra -->|Native client: ACP and certified state| Vera
    Defra -->|Threshold service client| Orbis
    Orbis -->|ACP, ring records, bulletin| Vera
    Defra --- Documents[(Regolith document storage)]
    classDef service fill:#e8f1ff,stroke:#526c94,color:#142d50
    classDef storage fill:#e6f4ee,stroke:#527a68,color:#173d2c
    class Defra,Orbis,V1,V2,V3,V4 service
    class Documents storage
```

The consensus links are illustrative; they do not prescribe a ring topology.
Clients sign native requests themselves, or a relay worker signs them under an
operator-approved grant; see [delegated policies](delegated-policies.md). A relay
gateway is a separate service, never part of consensus. Orbis uses Vera's bulletin
directly. Application signing and encryption remain Orbis services used by their
own clients.

## Inside one member

```mermaid
flowchart TB
    RPC[Native RPC] --> Admission[Bounded admission and pending requests]
    Admission --> Gossip[Authenticated peer transport]
    Gossip --> Consensus[Commonware Simplex]
    Consensus <-->|Propose and verify| Execute[Deterministic execution]
    Execute --> Modules[ACP · identity · bulletin<br/>membership · threshold records]
    Execute --> QMDB[(Commonware QMDB<br/>authenticated state)]
    Consensus --> Finalize[Durable finalization]
    Finalize --> QMDB
    Finalize --> History[(History and receipts<br/>Regolith)]
    Finalize --> Views[Published query state]
    Views --> Evidence[Read proofs and certified receipts]
    QMDB --> Evidence
    History --> Evidence
    Evidence --> RPC
    Membership[Finalized committee selections] --> DKG[Commonware DKG and resharing]
    DKG -->|Epoch signing material| Consensus
    Modules --> Membership
    classDef service fill:#e8f1ff,stroke:#526c94,color:#142d50
    classDef storage fill:#e6f4ee,stroke:#527a68,color:#173d2c
    class Consensus,Execute,DKG,Modules service
    class QMDB,History,Views storage
```

ACP policy semantics and evaluation come from acp-rs's `acp` crate; Vera's ACP
module implements the operations on top of it. See [ACP v1 operations, authority and compatibility](acp-v1.md).
All members re-execute proposals against isolated state before accepting
them. Durable finalization precedes publication of query results.

## Code boundaries

Every package under `crates/` uses the `vera-` prefix. `vera-identity`
originated in DefraDB; its original licenses and provenance remain in the
repository. Rust imports use `vera_identity` and `vera_test_infra`. Vera has not been deployed
live; the release starts with fresh state and uses these package names directly.

| Location | Responsibility |
| --- | --- |
| `acp` (acp-rs, package `sourcenetwork-acp`) | Policy language, processing and IDs, relationship form and evaluation |
| [`vera-identity`](../crates/vera-identity/src/lib.rs) | DID types and validation |
| [`vera-modules/src/acp`](../crates/vera-modules/src/acp/mod.rs) | ACP commands, ownership, relationships, decisions, stored records, work accounting and the store acp evaluates over |
| [`vera-permission`](../crates/vera-permission/src/lib.rs) | Authenticate read evidence and replay the shared ACP evaluator for consumers |
| [`vera-executor/src/dispatch/acp`](../crates/vera-executor/src/dispatch/acp.rs) | Decode commands, charge execution work, call ACP methods and encode outcomes |
| [`vera-test-infra`](../crates/vera-test-infra/src/lib.rs) | Process, port and log helpers for tests |

The `dispatch` shims decode a native request's ABI-encoded call, charge its
work and call the module.
`vera-permission` verifies authenticated records and evaluates the same rules as
the service. It does not implement a separate policy-mutation engine. Record and
prefix evidence there also serves identity and bulletin consumers.

```mermaid
flowchart LR
    Request[Native signed request] --> Executor[vera-executor<br/>authentication and rollback]
    Executor --> Dispatch[dispatch/acp<br/>decode and work budget]
    Dispatch --> Module[vera-modules/acp<br/>business rules and records]
    Module --> Engine[acp<br/>shared evaluator]
    Evidence[vera-permission<br/>authenticated client evidence] --> Engine
```

Operator-managed membership is the PoA policy surrounding Commonware Simplex.
[`vera/administration.rs`](../crates/vera-modules/src/vera/administration.rs)
checks operator approvals and selects the membership ACP policy.
[`dispatch/validator_registry.rs`](../crates/vera-executor/src/dispatch/validator_registry.rs)
decodes registry calls; `vera-modules/validator_registry` authorizes and
executes them on records in the vera partition. The executor records epoch rosters
through [`vera/membership.rs`](../crates/vera-modules/src/vera/membership.rs).
[`participants.rs`](../crates/vera-node/src/participants.rs) supplies finalized
rosters to Commonware DKG/resharing, and
[`node.rs`](../crates/vera-node/src/node.rs) starts the Simplex orchestrator.
Successful resharing determines when a selected roster becomes the voting
committee. See [consensus membership](consensus-membership.md) for the cutoff and
effective-epoch rules.

QMDB commits four persistent partitions: ACP, bulletin, Vera records, and native
signer sequences. A coordinated commitment binds the
native state root to their selected operation-log targets. Regolith stores finalized
**history**; it does not replace QMDB's authenticated state. Query module
views currently materialize live records in memory, so dataset growth still
affects memory use. See [storage](history-storage.md).

## Write, confirmation, and retry

A member reannounces locally submitted transactions while they remain in its
bounded pending pool. Peer-received transactions do not enter this retry queue.
Every 250 milliseconds, at most 16 due requests and 12 MiB + 4 KiB of signed request
bytes are selected in round-robin order. Local tracking starts before awaiting the
initial send. The first retry is due after two seconds; later retry selections are
at least two seconds apart. The largest valid request fits a fresh allowance.
A full 4,096-request queue needs up to 256 ticks (64 seconds) for one sweep after
its initial two-second delay when the count limit dominates. Byte limits and
runtime scheduling can delay a sweep further. Pruning removes retry tracking;
already queued network sends can still complete. This is best-effort delivery,
not durable admission or a confirmation deadline, and admission checks are unchanged.

```mermaid
sequenceDiagram
    participant Caller
    participant Gateway as Relay gateway
    participant Member as Vera member
    participant Group as Consensus group
    Caller->>Caller: Persist operation ID and exact request
    Caller->>Gateway: Authenticated mutation
    Gateway->>Gateway: Verify identity, limits, and relay scope
    Gateway->>Gateway: Journal signed submission and signer sequence
    Gateway->>Member: Submit native request
    Member->>Group: Gossip admitted request
    Group->>Group: Order, re-execute, finalize, persist
    Gateway->>Member: Request receipt and operation evidence
    Member-->>Gateway: Certified result
    Gateway->>Gateway: Verify evidence with vera-client
    Gateway-->>Caller: Original result and certified revision
    opt Response lost or confirmation uncertain
        Caller->>Gateway: Recover using the same operation ID and request
        Gateway->>Member: Read certified outcome or retry authorized request
        Member-->>Gateway: Original completed outcome, when retained
        Gateway-->>Caller: Verified result or explicit uncertainty
    end
```

Admission is not confirmation. A timeout does not establish failure. Supported
delegated ACP operations bind the caller's operation ID and exact arguments to
their result; authorized retries return the original successful outcome without
reapplying its effects. Expired IDs cannot execute again. See
[operation identities](operation-identities.md).

Native Vera still enforces sequences per signing identity. Independent gateway
signers provide concurrent submission lanes; their durable journals prevent
sequence reuse after restart. Fee provisioning is unnecessary for this native
path. Reads and local policy validation do not allocate a submission lane.

Proposal construction and verification enforce a shared execution budget. A
request must fit its full allowance before dispatch; successful execution
charges its actual reported cost, a refused native request is charged what it
used (at least 5,000) and an exhausted allowance its full limit. The failed
receipt names the refusal's module and kind. See
[execution limits](execution-limits.md) for sequence, rollback and
resource-accounting semantics.

## ACP reads

```mermaid
sequenceDiagram
    participant Client as Client or gateway
    participant Member as Vera member
    participant Verify as Local Rust verifier
    Client->>Member: Permission query and minimum revision
    Member->>Member: Capture one finalized state and bounded evidence
    Member-->>Client: Revision certificate and complete ACP evidence
    Client->>Verify: Independently configured trust and evidence
    Verify->>Verify: Verify certificate, state root, records and completeness
    Verify->>Verify: Evaluate the Rust ACP policy
    Verify-->>Client: Allowed or denied at the certified revision
```

A remote permission boolean alone is insufficient. A permission read describes
the selected revision; it does not reserve future authority. Mutations check
authorization during execution. Stored access decisions have explicit issuance
and expiry semantics. See [permission proofs](permission-proofs.md) and
[access decisions](access-decisions.md).

A deployment can anchor a finalized revision in another deployment, which
verifies its certificate and keeps the latest anchor per deployment in order.
A policy captured at that revision then travels as a self-contained snapshot
that a reader verifies with the anchoring deployment's finality alone. See
[anchored policy snapshots](anchoring.md).

## Pipelined term handoffs

Every deployment uses Commonware's scheduled round-robin elector with bounded
leader terms. The incoming leader may prepare and relay a candidate before its
parent certifies. Vera returns `Handoff::Stage`, so its notarize vote still waits
for the parent certificate. Preparing a block uses isolated execution batches;
its policies, receipts and worker sequences remain unpublished until finalization.

The startup readiness guard covers both preparation and ordinary proposals. The
Commonware reshare wrapper leaves epoch boundaries and reserved dealer-log
inclusion to ordinary proposals. Blocks carry no consensus randomness, so
verification depends only on the block, its parent and the node's term record.

## Operator-managed membership (PoA)

PoA describes who may join the consensus group. Commonware Simplex supplies
Byzantine fault-tolerant agreement within that group. Operator approval authority,
ACP permission to manage membership, and consensus signing shares are distinct.

```mermaid
flowchart TD
    Operators[Configured operator approval quorum]
    Operators --> Policy[Initialize membership-management ACP policy]
    Policy --> Request[Authorized register, deactivate, or remove request]
    Request --> Receipt[Certified registry update]
    Receipt --> Cutoff[End of epoch e: record roster for e + 3]
    Cutoff --> Announce[End of e + 1: publish lookahead selection]
    Announce --> Reshare[Distributed resharing]
    Reshare --> Outcome{Ceremony succeeds?}
    Outcome -->|Yes| Effective[New committee becomes effective]
    Outcome -->|No| Retain[Prior signing output retained]
    Effective --> Verify[Verify effective committee and current share readiness]
```

A registry receipt alone does not prove admission. Operators must verify the
effective committee and the incoming process's current signing readiness before
reducing the existing quorum. Epoch length also limits committee size; the
registry's protocol cap is 64 entries. See [membership](consensus-membership.md).

## Two separate threshold systems

| System | Purpose | Authority and secrets |
|---|---|---|
| Commonware consensus DKG | Generate consensus shares and reshare across membership changes | Consensus group; local consensus secret store |
| Orbis application protocols | Application signing, encrypted secret recovery, participant replacement | Application rings; ACP permissions; separate application shares |

The bulletin carries authorized coordination messages. Vera also records ring,
participant, controller, and report state. Orbis executes the application
protocols. Commonware's DKG primitives do not supply those protocols wholesale;
consensus secrets must never serve as application keys. See
[threshold capabilities](threshold-capabilities.md).

## Post-quantum finality and transport

Finality uses the BLS threshold scheme until an operator-approved activation
epoch and ML-DSA-65 attributable certificates after it; marshal holds both
and each epoch's Simplex runs on its own scheme. Committees after activation
are published in state and verified one epoch at a time from an
independently provisioned pin. Peers authenticate with SAKE V2 in a
classical (X25519, Ed25519) or hybrid (X-Wing, ML-DSA-65) suite that each
tracked peer set registers per peer from the certified transport directory
of its epoch, so the suites change one epoch at a time; devices use their own enrolled
ML-DSA-65 transport keys. Node status reports the suite of every peer, so an
operator sees which validators are still classical. An embedded
single-validator deployment finalizes from genesis with one ML-DSA-65
signature by a device voter key its epoch's committee record lists; each
device keeps its own keys, and a term certificate names the device that
votes. Enrolled native signers send hybrid commands, signed with BLS and
ML-DSA-65 over one genesis-bound message
([hybrid native commands](hybrid-native-commands.md)), and bulletin posts
can be sealed to the reader keys of listed devices
([sealed bulletin](sealed-bulletin.md)). Vera coordinates DKG and epoch
recovery in `vera-epoch` using Commonware 2026.12.0. Its storage formats
differ from Commonware 2026.10. See
[post-quantum](post-quantum.md).

With [on-demand proposals](post-quantum.md#on-demand-proposals), a read can
renew freshness at an unchanged certified height. A committee client gathers
distinct voter responses. In a home, the certified holder signs the response,
including when a backup forwards the challenge. The first revision above a
handoff cut establishes the new holder before the home can pause again.

## Snapshot recovery

```mermaid
flowchart LR
    Trust[Provisioned genesis and peers] --> Probe[Discover certified epoch and floor]
    Probe --> Transfer[Transfer authenticated QMDB state]
    Transfer --> History[Recover history at selected state revision]
    History --> Hydrate[Hydrate and validate query state]
    Hydrate --> Ready[Publish service readiness]
    Transfer -. Needs newer finalized targets when peers prune .-> Progress[Consensus and epoch progress]
    Probe --> Reshare[Resharing with certified boundary rosters]
    Reshare --> Progress
    Progress --> Transfer
```

Resharing runs during database initialization so epoch progress can supply newer
transfer targets when peers prune. Before execution rosters are available, the
membership provider reads the requested selection from a finalized epoch boundary
in the consensus archive and validates its height and selected epoch. Admission
and RPC still wait for database and history recovery. Startup supervision and a
configurable deadline bound failures; successful recovery still depends on peer
availability and retention.
Proposals are skipped and verification remains pending until execution state is
ready, before either can request speculative DKG artifacts.
A stale target whose floor has aged out of peer retention can stop marshal's
finalized dispatches; startup watches that progress and, after a configured
stall, re-floors marshal from the newest stored gossiped finalization so
dispatches resume from a retained anchor. It does not re-floor while marshal
holds the next block, while it repairs a gap from the top down, or while the
handoff imports history: those pauses are the sync working, and a higher floor
would skip heights the reshare actor has not applied. The sync completes at its reached
target and settles on the newest one at the first update lull, converging
without requiring network quiescence.
See [snapshot recovery](snapshot-recovery.md) and [history storage](history-storage.md).

## Implementation map

| Concern | Source |
|---|---|
| Actor assembly and startup supervision | [`vera-node`](../crates/vera-node/src/node.rs) |
| Committee selection | [`participants.rs`](../crates/vera-node/src/participants.rs) |
| Proposal execution and finalized state | [`vera-app`](../crates/vera-app/src), [`vera-executor`](../crates/vera-executor/src) |
| Product rules | [`vera-modules`](../crates/vera-modules/src) |
| Native requests and verified reads | [`vera-client`](../crates/vera-client/src) |
| Per-epoch finality scheme and activation | [`runtime_scheme.rs`](../crates/vera-node/src/runtime_scheme.rs), [`activation.rs`](../crates/vera-node/src/activation.rs), [`checkpoint_capture.rs`](../crates/vera-node/src/checkpoint_capture.rs) |
| Hybrid peer transport | [`validator_transport.rs`](../crates/vera-node/src/validator_transport.rs), [`peer_kem.rs`](../crates/vera-node/src/peer_kem.rs) |

For deployment and diagnostics, start with [operating](operating.md). Performance
claims must distinguish submission capacity, finality latency, certified receipt
latency, and completed application workflows; see [workloads](native-workload.md).

See the [native integration baseline](native-integration.md) for exact tested
consumer revisions, build features and reproducible process checks.
