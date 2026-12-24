# Operating a validator

Deployment, recovery, monitoring and limits for a `verad` validator. Protocol
behaviour is documented in the linked pages; this one covers the operational
surface.

See [architecture and flows](architecture.md) for service boundaries and the
relationship between consensus, operator-managed membership, and ACP.

## Deployment

Use the [candidate checklist](release-qualification.md#final-integration-run)
for current consumer checks. The [October source set](native-qualification-20261014.md#native-consumer-checks)
reproduces the earlier measurements. Its evidence and outstanding gates are
explicit; green integration checks alone do not establish production readiness.

A network needs one `genesis.json` shared by all nodes, one validator key and
epoch-0 BLS share per node, and a `peers.json` listing every participant's
dialable address. Two paths produce that material:

- `verad genesis --peers peers.json` runs the distributed epoch-0 DKG across
  the participants and is the production path.
- `verad --chain-id <id> testnet --nodes 4 --init-only ...` generates
  trusted-dealer material locally; see [wan-gates.md](wan-gates.md) for a
  worked multi-host example.

`testnet` and `devnet` write one chain ID into the genesis and every node
configuration. A built-in genesis takes `--chain-id`; a genesis read from
`--genesis`, or the one a devnet stored on its first run, keeps its own, and a
different `--chain-id` is rejected before anything is written. `devnet` treats
a `chain_id` written in its `--config` file the same way when the flag is
absent; `testnet` writes its own node configurations and does not read one.
Explicit `--base-p2p-port` and `--base-rpc-port` ranges must fit below port
65536 and must not overlap each other; system-chosen ports avoid an explicit
range.

`verad client` signs for the top-level `--chain-id`, which `--client-chain-id`
may repeat but not contradict. Without either flag it uses `VERA_CHAIN_ID`,
then 9001.

Set the shared genesis `timestamp` to a nonzero Unix time near network launch.
It is recorded in the genesis block and must remain unchanged for restarts.
Nodes reject a zero timestamp or an existing genesis record that differs from
the configuration. The local testnet and devnet commands set this timestamp
when they create a network; devnet persists its generated configuration.

A block timestamp must be at least its parent's and can advance by at most five
seconds per block. A validator waits when a candidate is more than 15 seconds
ahead of its local clock. After a long outage, block time may therefore take
several blocks to catch up. Operators should synchronize validator clocks.

Run a node with:

```sh
verad --config nodeN/config.toml --data-dir nodeN \
     --chain-id <id> validator --peers peers.json
```

`peers.json` is rejected when a `participants` entry is not a hexadecimal key
string or when a key is listed twice. Block beneficiaries come from the
validator entries of `genesis.json`, not from the order of `peers.json`.

`--leader-timeout-ms`, `--notarization-timeout-ms` and `--nullify-retry-ms`
must satisfy 0 < leader < notarization and retry > 0. When the genesis selects
pipelining, the notarization timeout must also be below its `stall_timeout_ms`.
A node given other values stops before opening storage.

`verad genesis` replaces `genesis.json` through a synced temporary file and a
rename, so an interrupted ceremony leaves the original document or the
completed one.

### Commonware revision and fresh state

Vera 0.3.0 uses [Commonware 2026.12.0](post-quantum.md#commonware-pin)
from crates.io. Its QMDB, journal, proof and
handshake formats differ from Commonware 2026.10. A data directory written by
a 2026.10 build is not readable by this one, and a 2026.10 peer or consumer cannot exchange
state ranges, proofs or handshakes with this one. Start deployments on fresh
state and move the daemon, embedded nodes and every proof-verifying consumer
to the same revision together.

For the earlier 0.3.0 candidate on `d7c10151`, keep the data directories
but [restart the entire validator set together](post-quantum.md#upstream-migration).
The first start rebuilds the block lookup index from retained history.

### Stage a validator finality key

Run the staging command on the destination that will hold the ML-DSA-65
voting key. Use the existing Vera data directory, the authenticated genesis
identifier, and the validator identity and admission from the certified
registry. The operator sequence is the one reserved for key enrollment.

```sh
verad --data-dir "$VERA_DATA_DIR" stage-voter-key \
  --genesis "$GENESIS_ID" --identity "$VALIDATOR_IDENTITY" \
  --admission "$VALIDATOR_ADMISSION" --operator-sequence "$OPERATOR_SEQUENCE"
```

The command creates an owner-only seed under
`mldsa65-voters/<key-id>.seed` and prints the public key, key ID and
enrollment proof. Send the proof to the operator for
`EnrollMldsa65ValidatorKey` and keep the seed on the destination. If the
operator sequence changes, repeat with the new sequence and `--key-id`
to sign a fresh proof using the same seed. The operator still approves
enrollment and publishes the successor checkpoint before the new key can vote.

### Hybrid transport from genesis

For a fresh deployment that requires hybrid validator transport, generate a
dedicated ML-DSA-65 transport key on each validator before running DKG.

```sh
verad --config nodeN/config.toml generate-transport-key > nodeN-transport.json
```

The command writes the private seed to the validator's local
`mldsa65-transport/<public-key-digest>.seed` directory and prints only the
public binding. Share the public JSON with the operator coordinating launch.
Place exactly one binding per validator in the shared genesis document's
`validator_transport` array. Review the same genesis file on each validator
before starting `verad genesis`. Each node requires its matching private seed
and the directory must match the ceremony roster. A missing or mismatched
seed stops the node before discovery.

Bootstrap handshakes authenticate the launch configuration before the DKG
output exists. Validator handshakes after DKG bind the genesis block ID,
under either suite. Omitting the field selects the existing
classical bootstrap path. The setting does not change the BLS DKG or the
epoch-zero finality signature suite.

### Moving a running deployment to hybrid transport

1. Each validator generates its transport key with
   `verad generate-transport-key` and keeps the seed in its data directory.
2. Operators approve each binding with `EnrollMldsa65TransportKey`. The
   directory of epoch `A` lists the approved keys; its digest is the
   commitment of the pin.
3. Each validator, one at a time, stops, receives the pin as
   `transport-activation.json` (`activation_epoch` `A`, `commitment`; with
   `archive_url` naming a node that holds the evidence once `A` has passed)
   and its seed, and starts again. The other validators keep finalizing.
   An embedded deployment takes the same file in its data directory.
4. During epoch `A - 2`, operators publish the directory with
   `PublishMldsa65TransportCheckpoint`. Each validator holding the pin
   captures it at the boundary.

From epoch `A`, validators holding their seed and the directory reach each
other under the hybrid suite. The upgrade does not need every validator at
once. During epoch `A` a validator still without its seed or the directory
is reached over the classical suite, through the peer set of the epoch
before; a validator restarted during epoch `A` registers that set too. From
epoch `A + 1` its peers refuse its classical connections: it is cut off until
it installs its seed and the directory (a restart with the pin, or the
archive refresh of a pin with an archive source). The old suite is accepted
for exactly one epoch after a change; this is not configurable. A node that
learns of the directory after it started in epoch `A`, or that skipped to
epoch `A`, also keeps the set of epoch `A - 1`; one that starts in or skips
to a later epoch does not admit the classical suite again.

A validator cut off before it finalized the last block of epoch `A` has no
share of epoch `A + 1`. After it upgrades it follows the chain at once and
votes from the first epoch whose dealing it observed, so keep enough
validators upgraded to hold a quorum while the others rejoin.

A validator the directory does not name stays classical, and its peers
accept it classically for as long as directories leave it out. Full
post-quantum transport needs a directory naming every validator.
`vera_nodeStatus` reports, under `transport`, the suite each peer of the
node's newest peer set is registered under (`suite`), the suite of the
session open with it (`connected`), and whether the node itself signs the
hybrid suite (`hybridSigner`). A validator listed with `suite` or
`connected` `classical` is still classical; a device listed with no `suite`
has no certified binding and is admitted only until the set of the epoch
before the change is evicted.

During the epoch of a change the node also names, in `cutOffAt`, the epoch
from which it stops admitting a peer: a device without a certified binding
(listed with no `suite`), and a validator or device registered hybrid whose
only session is still classical, which has not moved to the hybrid suite.
`TransportStatus::cut_off` lists them. Each peer is listed once; a validator
that is also a secondary peer of the set (a player of the next epoch) is
listed as a validator. The node logs a warning for each
once two samples a second apart find it (`device has no certified transport
binding and is cut off from epoch N`, or `peer is connected only over the
classical transport suite and is cut off from epoch N`), naming the peer.
Before the epoch of the change nothing is named, and a validator that is
not connected is not named: the node cannot tell whether it moved. A
validator a later directory names for the first time is named the same way
during that directory's epoch.

A validator whose own transport key changes in a successor directory signs
only with its new key from that epoch. A peer that has not yet installed the
successor directory still expects the old key and reaches the validator
once it does.

A backup on a hybrid deployment needs a certified device transport binding
before opening its first connection. Pair the device under its Ed25519
identity, then have the operator approve its ML-DSA-65 possession proof
for that admission. Supply the verified record evidence as
`device-transport-proof.json` in the backup's data directory. The local
seed lives in `mldsa65-transport/<public-key-digest>.seed` under owner-only
permissions. Keep the seed on the device.

The backup authenticates the proof under the deployment's finality policy
and checks the genesis ID, device name, and its local execution height.
When restarting with later local history, supply evidence at or above
that height. Once the backup has reached the proof's revision, recovered
state must still authorize exactly that binding. A confirmed removal or
key change retires the local connection credentials.

For a deployment with device switching, enroll each device's separate
transport key and stage its local seed before enabling hybrid term probes.
The active device announces under the validator identity. Its wake and
ancestry probes use its own device identity. Once the proposal freshness
window expires, a device holds proposals when its probe credentials are
unavailable or retired. Switching approvals still use the deployment's
existing term signature rules.

`validator.key` and `secrets.json` in the data directory are the node's
identity: they are created owner-only and must never be regenerated for an
existing participant identity. Validator key creation rejects existing paths,
including symlinks; testnet initialization cannot replace a retained key. On Unix,
creation syncs the key and its parent directory before success. A failed initial
write may leave a file that needs inspection; do not remove or replace an existing
identity to retry initialization. Automatic key creation also stops if the key
is missing alongside retained `secrets.json`, `native-genesis.bin` or `history/`,
including dangling links. Restore the original identity with its retained state;
the node does not generate a replacement key for that directory.

Existing validator keys must contain exactly 32 bytes. The reader consumes at
most 33 bytes and rejects oversized or truncated material without resizing or
regenerating the retained key.

## Linux build artifacts

The Linux checks job bundles its normal release daemon after the native ring
lifecycle tests pass. Download `verad-x86_64-unknown-linux-gnu-regolith` from the
workflow run for the intended source. It contains a tarball and `SHA256SUMS`:

```sh
sha256sum --check SHA256SUMS
tar -xzf verad-x86_64-unknown-linux-gnu-regolith.tar.gz
```

The archive contains only `verad` and `build.json`. The manifest records the
actual checked-out source commit and tree (a merge commit on pull-request runs),
lockfile and toolchain-file hashes, compiler, target, release build command,
empty feature selection, Regolith history backend, binary hash and required shared
library names. Builds use the locked dependency graph and explicitly disable
default features; fault injection is excluded. Confirm the source against the independently selected revision.
Checksums detect corruption; they do not authenticate the publisher.

This artifact targets Linux x86-64 GNU on Ubuntu 24.04. It is dynamically linked;
use a compatible runtime with the required system libraries. It does not include
configuration, genesis, keys or validator state. Every node build uses Regolith
history. Incompatible development data is unsupported.
Archive timestamps, owners and member ordering are fixed, so packaging the same
binary and provenance produces the same bytes. Packaging alone does not establish
reproducible compilation or qualify an older runtime environment.

The release comparison verifier reads only the two canonical USTAR members,
checking each header before its payload. It bounds the executable to 512 MiB
and the manifest to 64 KiB, rejects links, extension records and extra entries,
and hashes executable bytes without extracting or loading the whole binary.
These checks enforce the bundle format; they do not authenticate its publisher.

[Reproducibility run 38134444674](https://github.com/sourcenetwork/vera.rs/actions/runs/38134444674)
compiled candidate `9d5c2b9` on two separate Ubuntu 24.04 hosted runners with
Rust 1.98.0, absent target directories and no restored build caches. Both normal
Regolith release compilations produced identical daemon bytes, matching the
executable already exercised by core CI 38124358657. Downloaded artifact,
archive and inner-binary checksums and build provenance were verified. The two
archives also match; their source, compiler, lockfile, features, source path and
recorded OS/package environment agree. This qualifies the recorded environment
and source path, not compilation across different toolchains or environments.
A successful Linux job does not replace the other release gates.

## Filesystem layout

| Path | Contents |
|------|----------|
| `config.toml` | Node, network, RPC, execution and pruning configuration |
| `genesis.json` | Shared deployment definition and epoch-0 key material |
| `peers.json` | Participant addresses for the authenticated network |
| `validator.key` | Ed25519 consensus identity (32 bytes, owner-only) |
| `secrets.json` | BLS shares and DKG state (owner-only, atomic writes) |
| `history/` | Durable execution and finalization records |
| `native-genesis.bin` | Published after all four partitions first seal |

`config.toml` and `genesis.json` reject keys they do not define, so a misspelled
section fails at startup instead of selecting its default. `genesis.json` must
list at least one registry validator, each with a distinct address and consensus
key.

Retain `validator.key` and `secrets.json` together with independently provisioned
genesis, configuration, and peer material. Recovering the remaining state depends
on reachable peers and available authenticated state and history. A delayed
snapshot catch-up re-floors from stored gossiped finalizations when processing
stalls and converges without network quiescence, though it still exits at its
deadline if peers cannot serve any retained target; a secret backup alone does
not establish that a restore will succeed. Exercise restores before relying on this recovery path.

## Stopped-validator backup and restore

Stop the validator and confirm its process has exited before copying its entire
data directory. Retain the validator key, DKG secrets, all Commonware journals,
native genesis record and history together. A copy of only the application state
or keys is not a complete checkpoint. Store the backup in an owner-only directory
on protected storage; keep independently provisioned genesis, peers, configuration
and the exact node build alongside it. Verify the copy before removing the source.
Never run two processes with the same restored validator identity.

Restore into an empty directory using the same history backend and compatible
node build. Preserve key permissions and update explicit configuration paths if
the directory moves. Restore the participant's latest durable signing state:
an older backup must not replace journals from later signing activity. If those
journals are lost, use operator-authorized member replacement with a fresh
identity rather than assuming a stale backup is safe. The validator must remain
stopped between capture and restore for the qualification scenario below.

DKG material updates run on the blocking pool and are awaited before success.
Writers serialize through file and parent-directory synchronization; cached
readers keep the previous durable view until the replacement completes. A write
failure stops the caller before it can acknowledge the update.

A signing share must belong to this validator's position in the selected
committee and match its public sharing. Startup checks the genesis committee;
resharing registration checks the new committee. A valid share copied from
another member is rejected before the certificate provider is updated.

After startup, independently verify a certified revision and the expected policy
and revocation state at the current checkpoint. RPC availability alone does not
prove that the member has caught up or holds the current voting share. Exercise
a certified write requiring that member's quorum contribution before relying on
it for service availability. Peer retention and network reachability still bound
how far an offline member can recover.

The focused `cold_replay` case
`stopped_backup_restores_revocations_and_rejoins_pipelined_consensus` captures a
full stopped directory after a certified grant, commits its revocation on the
remaining replicas, discards the original directory and restores the backup.
The existing recovery assertions check historical receipts, policy and nonce
state, certified revocation denial, a current epoch share and a subsequent write
after stopping another voter. It uses four validators, normal timing, pipelined
Simplex and 192-revision epochs. Linux CI exercises the Regolith deployment
through the lifecycle job.

[Merged-main lifecycle job 115674428227](https://github.com/sourcenetwork/vera.rs/actions/runs/38509474343/job/115674428227)
passed this case at `bc4c876b275f552c7501a40ce2ce02a66a927a93`.
The official case artifact records this source
and the passing stopped-backup case. This qualifies the described stopped-process
filesystem-copy scenario; it does not establish live filesystem snapshot
consistency, stale-signing-state rollback safety, backup encryption, physical
media failure or power-loss behavior. Those require deployment-specific validation.

## Recovery behaviour

- **Restart after clean stop** — startup aligns all journals to the durable
  anchor, rebuilds query indexes from durable history, then serves.
- **Restart after crash** — the same path: interrupted snapshot
  synchronization resumes from durable metadata; partially applied revisions
  rewind to the last durable anchor before execution continues.
- **Pruned peers** — a node joining late fetches a recent authenticated
  snapshot plus retained history; it does not need genesis-era data when
  pruning is configured (see [snapshot-recovery.md](snapshot-recovery.md)).
- **Reported persistence failures** — a write or synchronization error during
  finalization stops the node before acknowledgement. An error can leave a
  complete batch visible; startup reconciles stored history with the durable
  anchor. The [history storage qualification](history-storage.md) distinguishes
  reported errors from silent corruption, failed-device and power-loss behavior.
- **Local state read failures** — a reported storage, poisoned-lock or state-root
  computation failure during candidate processing stops the validator rather
  than marking the candidate invalid. Inspect and repair the local storage before
  restarting. Other execution errors still require separate classification.

Do not delete `history/` or the genesis record to "reset" a node: a missing
genesis record alongside finalized history is rejected. Restore a complete compatible backup or use authenticated recovery.

## Configuration knobs operators own

- **Pruning** (`[pruning]`): `retained_consensus_revisions` bounds marshal
  archive retention; `retained_state_revisions = 0` prunes state snapshots
  aggressively. Retention must cover a complete DKG epoch. Memory retained by
  the archive window is bounded by retention divided by the section size —
  size deployments accordingly.
- **Snapshot catch-up** (`[snapshot]`): opt-in for newly admitted members;
  `record_bytes`, `peer_timeout_ms`, and `initialization_timeout_ms` must be positive.
  Initialization defaults to a five-minute deadline. Exceeding it stops the
  process; restart is not a guarantee of convergence. `floor_stall_seconds`
  (default 15, zero disables) bounds the quiet period before startup re-floors
  a stalled initialization from the newest stored gossiped finalization; a
  pause while marshal holds the next block, repairs a gap or the handoff
  imports history is not a stall.
- **Finality watchdog** (`watchdog_stall_seconds`, default 600, `0` disables):
  a node that has finalized before exits with code 83 when it finalizes nothing
  for this long while it holds authenticated connections to enough peers to form
  a voting quorum with them: two of the three peers for four validators. With
  fewer connections, or before the first connectivity sample, the stall does not
  count and the timer restarts when the quorum returns, so a deployment that
  has lost its quorum is not restarted in a loop. A deployment whose only
  validator is this node needs no peer. The quorum size comes from the
  validator count in `peers.json` at startup, not from the active set after
  operator changes. The check runs every 30 seconds. The timer starts after
  startup has validated finalized history, so the length of that scan does not
  count as a stall; journal alignment and query-state hydration that follow do.
  [On-demand proposals](post-quantum.md#on-demand-proposals) pause the stall
  timer when no request or transition is pending after activation. A flat
  height alone does not identify a failed node. Check pending requests,
  peer connectivity and the ability to refresh a verified head.
  Multi-validator stalls
  have been exercised in unit tests only, not qualified on a deployment. Snapshot
  initialization has its separate deadline; supervised restart does not guarantee recovery.
- **Peer discovery** (`[network.discovery]`): the consensus listener and the
  genesis DKG run Commonware's recommended discovery profile, with Commonware's
  values. Each setting below can be stated on its own; one left out keeps the
  recommended value. Unknown keys, zero durations or counts, and a handshake
  rate finer than one nanosecond per attempt fail startup. So does a duration
  longer than 365 days (31536000 seconds, 31536000000 ms), which for a
  handshake rate bounds `window_ms`: the listener's rate limiters cannot count
  past 584 years and would stop the node after startup.

  | Setting | Recommended | Meaning |
  | --- | --- | --- |
  | `allow_private_ips` | `false` | Dial and accept peers on private, loopback and link-local addresses |
  | `reconnect_cooldown_ms` | 60000 | Shortest time between two connection reservations for one peer |
  | `max_concurrent_handshakes` | 512 | Handshakes in progress at once |
  | `handshakes_per_ip` | `{ count = 1, window_ms = 5000 }` | Handshake attempts admitted from one IP address; `count` is also the burst |
  | `handshakes_per_subnet` | `{ count = 64, window_ms = 1000 }` | Handshake attempts admitted from one IP subnet |
  | `dial_interval_ms` | 1000 | Average time between two dial attempts across all peers |
  | `dial_failures_before_refresh` | 2 | Failed dials of a peer before its address is requested again |
  | `peer_gossip_interval_ms` | 50000 | Time between gossip rounds about known peers |
  | `block_duration_seconds` | 14400 | Time a peer blocked for invalid data stays refused |

  The recommended values are read from the Commonware release the node is
  built with (the pinned commonware-p2p revision, unchanged from 2026.10.0 for
  this table), not copied into Vera.

  State a setting when the deployment needs it:
  - Validators that reach each other on RFC 1918 or other non-global
    addresses, for example inside one VPC, set `allow_private_ips = true` on
    every node. Without it a bootstrapper or gossiped peer at such an address
    is never dialed.
  - Several validators behind one source address (one NAT gateway, one host)
    share the per-IP handshake allowance; raise `handshakes_per_ip` or they
    connect one every five seconds.
  - A lower `reconnect_cooldown_ms` shortens the wait before a restarted
    validator is dialed again. It also lets any peer reconnect that often.
  - `peer_gossip_interval_ms` should be the same on every validator: a node
    accepts one gossip message per half of its own interval and treats a
    faster sender as exceeding its rate.

  `verad testnet`, `verad devnet`, the e2e harness and the embedded node run
  several nodes on one address, or a listener on loopback, where the per-IP
  allowance and the cooldown would stall connection setup. They state the
  values of Commonware's local profile instead: private addresses allowed,
  1000 ms cooldown, 1024 concurrent handshakes, 16 handshakes per second per
  IP and 128 per subnet, 500 ms dial interval, one dial failure before a
  refresh, 5000 ms gossip interval and a one-hour block duration. `testnet`
  writes them into each `config.toml`; `devnet` applies them to whatever its
  `--config` leaves unstated. Remove the `[network.discovery]` tables before
  using generated configuration between separate hosts.

  Qualification limit: the recommended profile is covered by unit tests of the
  values applied to the listener. Its behaviour between separate hosts, in
  particular reconnection after a restart under the 60-second cooldown and
  the per-IP handshake allowance, has not been exercised; local clusters and
  the e2e gate run the local values. It belongs to the four-host WAN
  qualification.
- **History backend**: Regolith with synchronous writes in every build. There
  is no backend-selection feature. Foreign directory layouts are rejected before
  opening the store.
- **RPC exposure**: bind `http_addr` to an internal interface for validator
  operation; expose only through the intended client path. With `--config`,
  startup uses that address and port; `--rpc-port` changes only its port, preserving
  the interface. Without a config file, validators retain the indexed default
  port (`8545 + validator_index`); devnet defaults to 8545. Malformed listen
  addresses fail startup instead of falling back to a wildcard interface, and
  so does an RPC address that cannot be bound.
  The JSON-RPC server enforces its own batch, subscription and body-size limits (see
  [permission-proofs.md](permission-proofs.md) for proof-path budgets).
- **Browser origins** (`[rpc] allowed_origins`, default empty): pages served
  from these origins may call the RPC listener directly, without a same-origin
  proxy. Each entry is an origin exactly as a browser sends it in `Origin`: a
  lowercase scheme and host and an optional port, with no path, trailing
  slash, query or user information and without the scheme's default port
  (`["https://app.example", "http://localhost:5173"]`). An empty entry,
  `null` and anything else a browser never sends fail startup. `"*"` is
  accepted only as the single entry and admits every origin; every answer of
  the listener is public and verified by its client, and credentials are never
  allowed, so `"*"` lets any page read what any non-browser client already can.

  For a listed origin the node answers a CORS preflight (`OPTIONS` with
  `Access-Control-Request-Method`) itself with `204`,
  `Access-Control-Allow-Origin` echoing the origin, `Vary: Origin`,
  `Access-Control-Allow-Methods: POST`, `Access-Control-Allow-Headers:
  content-type` and `Access-Control-Max-Age: 600`, and adds
  `Access-Control-Allow-Origin` to its other responses. It never sends
  `Access-Control-Allow-Credentials`. With a non-empty list every response
  carries `Vary: Origin`, an unlisted origin gets no CORS header and its
  preflight stays refused (`405`), and a WebSocket upgrade that carries an
  unlisted `Origin` is refused with `403`; clients that send no `Origin`
  (non-browser clients) are unaffected. A preflight takes no connection, call
  or proof slot, and the batch, body, subscription, connection and timeout
  limits are unchanged. An empty list treats every origin as unlisted: no CORS
  headers, refused preflights, and a `403` for a WebSocket upgrade that
  carries any `Origin`. A browser sends `Origin` on every WebSocket
  handshake, also to its own origin, so a page behind a same-origin reverse
  proxy that opens a WebSocket needs its origin listed, or a proxy that drops
  the header. The embedded node takes the same list as
  `EmbeddedConfig::rpc_allowed_origins`.

## Resident memory and measured workloads

The [qualified storage envelope](storage-resource-envelope.md) records the fixed
and growing workload budgets, completion/latency gates, measured headroom and
repeatable CI resource gate.

Validators retain active module records and authenticated-state indexes in memory.

Execution receipts belong to their sealed proposal state. Dropping a discarded
execution releases its receipts once all clones are gone; the application keeps
no separate receipt map waiting for a later finalized height. Capture checks the
receipt commitment against the selected block before durable publication.

The runtime reserves 5,120 buffers in the 4 KiB storage size class: 4,096 for
the shared page cache and 1,024 for transient I/O. Buffers are allocated lazily;
cache construction fills its slots. Storage thread-local caches retain at most
one free buffer per size class per thread. The tracked page payload ceiling is
20 MiB; other storage classes, exhausted-pool fallback and allocator overhead
are separate. This is not a process-memory bound.

Sizing must account for live policies, objects, relationships and signer records,
as well as protocol queues, storage buffers and allocator retention. History-cache
limits do not bound total process memory.

The authenticated network derives its per-set capacity from the genesis epoch
length and leader term. If each committee supports at most `C` participants,
the tracked set permits `3 * C + 1` identities: disjoint dealers, current players
and next players, plus the local identity when it is outside those groups.
Bootstrap rejects a participant count beyond the epoch's committee capacity
before creating the network.

Commonware retains four tracked sets by default and separately counts distinct
configured remote bootstrappers. Every channel reserves one 64-message burst
per retained identity; the shared outbound queue adds the contributions from
all channels to its 1,024-message base. With 100-block epochs, 16-view leader
terms and three remote bootstrappers, the per-set limit is 13, the retained-peer
bound is 55, each inbound queue has 3,520 slots and the 16-channel outbound
queue has 57,344 slots. These are queue element limits, not allocated payload
bytes or a process-memory bound. A deployment supporting 64 participants per
committee needs a per-set limit of 193 to permit disjoint membership changes.

| Resident cache | Entry limit | Retained payload budget |
| --- | ---: | ---: |
| Execution revisions, transactions and receipts | 1,024 revisions | 64 MiB target |
| Finalization proofs | 1,024 records | 64 MiB |
| Epoch verifier material, including genesis | 128 records | 8 MiB |

The execution cache retains its newest revision even when that revision exceeds
the byte target. Readers can hold references after eviction. The proof budgets
count retained vector capacities; map metadata and externally held references
are additional memory. Evicted records remain available from durable history.

Consensus entry releases full threshold schemes for earlier epochs, retaining
the entered epoch and any staged future epochs. History lookups cannot advance
that retirement boundary. Recovered certificates use a separate verifier bound
to the deployment's fixed group key, so historical verification does not retain
private shares or old participant sets. A registration changing that group key
stops before publication. Running engines can retain their own scheme copies;
staged epochs can accumulate if consensus entry stalls. This is retirement with
consensus progress, not a hard process-memory bound or a key-zeroization claim.

The [October 14 growing-state workload](native-qualification-20261014.md#growing-state)
completed 90,000 distinct registrations at offered 50/s on four local validators,
with peak sampled RSS of 802.67–816.31 MiB per validator and successful restart inspection.
Its live dataset grows throughout the run. Use the recorded hardware, payloads,
allocator and sampling scope when assessing deployment headroom; this is not a
minimum RAM requirement or a hard memory bound for arbitrary policies.

RSS still grew by 154.31–182.30 MiB per validator during the final ten minutes.
The run used default glibc arenas and a growing set of objects and signer records.
Near its end, history block-cache use was 0.03–2.34 MiB; allocator free space
inside retained arenas was 200.15–237.70 MiB. Allocator and storage counters
overlap and cannot be summed as independent parts of RSS. Provision headroom for
the intended live dataset and workload rather than sizing from the history-cache
limit or interpreting this finite run as a stable memory ceiling.

## Admission under pressure

The pending queue accepts at most 4,096 requests and 64 MiB of wire payload.
Exhaustion rejects additional requests without evicting earlier admissions.
Queue capacity and startup readiness failures return `-32002` with
`{"retryable": true}`. Retry the same signed request with bounded backoff and
an overall deadline; signature and sequence validation failures remain permanent.
An admission response is not a certified outcome. If transport fails after
submission, check the existing request identity before creating another request.

The native admission workflow also has a `stalled-validator` selection. On Linux
it suspends one of four validators for at least 30 seconds while the remaining
three certify native writes across an epoch. After resuming the process, it
checks certified receipts, namespace ownership and sequences on every replica,
then removes another validator so the resumed member is required for quorum.
This is a bounded process-stall check; it does not establish a WAN latency limit
or a total memory bound.

The `delayed-validator` selection runs an explicitly enabled, otherwise ignored
Linux transport case on an isolated hosted runner. It identifies the managed
validator's established P2P sockets and applies a 100 ms packet delay and a
shared 20 Mbit/s rate using [netem](https://man7.org/linux/man-pages/man8/tc-netem.8.html),
with a 1,024-packet queue. Exact TCP flow filters cover both directions and leave
RPC traffic unshaped. The test requires every active socket to remain covered and advancing
fault-queue packet counters throughout its certified epoch-progress phase.
It restores only its own queue, checks all replica records and requires the
affected member for a subsequent quorum. This is local transport-fault coverage;
real WAN latency and capacity measurements still require separate hosts.

The ordered-state recovery unit test separately exercises all 16 durable
subsets of the four journals after an interrupted generation. It checks the
actual persisted targets, rejects unanchored state, recovers the selected anchor
before publishing query state, and verifies subsequent writes and reopening.
This models completed partition writes around a process exit; it does not
simulate the loss of unsynchronized filesystem writes during a power cut.

The native partition I/O test also checks all twelve combinations of four
partitions and write, truncated-write or synchronization failure. Every
partition starts with acknowledged data. A failed child must stop before
acknowledgement; recovery checks all four partitions against the retained anchor
before retrying and durably publishing the failed write. Injection is restricted
to the selected partition family, and each case checks its actual I/O witness.
This is injected I/O
failure coverage alongside the completed-partition recovery matrix.

## Monitoring

- `vera_nodeStatus` reports `finalizedHeight`, `finalizedEpoch` and
  `finalizedView` from one published execution revision, including restored
  durable history. They are null until observed. `snapshotRevision` separately
  records the recovered snapshot floor. Use height changes for progress alarms;
  `finalizedCount` counts callbacks in this process and is not a height.
  `headHeight` is the newest revision in the execution index that receipt,
  revision and proof reads are served from; `VeraClient::block_number` returns it.
- `peerCount` is the number of peers the node holds an authenticated connection
  to, sampled every ten seconds from the network's connection metric. It is null
  before the first sample and on a deployment with one validator. It counts
  connections, not validators that are voting.
- `currentView`, `isLeader` and `nullifiedCount` are null because
  this Commonware integration does not expose the corresponding live observations.
  Null does not mean no nullifications or a known non-leader.
  `validatorIndex` and `validatorCount` describe startup configuration, not the
  active membership after operator changes. Rust clients represent unavailable
  fields as `Option`; JSON consumers must accept null.
- `RUST_LOG=warn,vera_resource_diagnostics=debug` emits a resource snapshot every 30
  seconds (runtime metrics, resident execution index, cache occupancy,
  history-backend memory counters). Collection runs off the async executor and
  is opt-in. `vera_publication_diagnostics=debug` enables per-revision apply and
  publication times; `vera_diagnostics=debug` enables both kinds of diagnostics.
  Resource snapshots include `state_durability_wait_seconds` and
  `state_durability_completion_seconds` histograms, prefixed by the runtime
  context. They record successful state barriers from first poll and from entry
  to finalization, respectively. These measurements include the asynchronous
  durability wait omitted by Commonware's finalized-block timer. They exclude
  subsequent pruning and finalized-history publication; they are not individual
  filesystem sync timings. Shutdown, failed and cancelled barriers add no sample.
  Resource-only collection performs numeric observations without per-revision
  log events. All three diagnostic targets disabled returns the original barrier.
  When resource diagnostics are enabled at startup, Regolith also records
  process-local history write statistics: batch input bytes, completed WAL bytes
  and syncs, flush/compaction output bytes and admitted capacity-stall time.
  Disabling diagnostics leaves backend statistics disabled. These counters are
  sampled independently and reset on reopening; compare intervals within one
  process. They do not measure physical-device writes or individual sync latency.
- View-skip warnings at `warn` are normal during epoch transitions; sustained
  notarization timeouts are not. `floor not updated` can appear while snapshot
  startup re-floors a stalled initialization. Pruning does not set the marshal
  floor: the stateful actor prunes marshal from the same retention settings.

## Capacity reference

Size a deployment from a measured workload and its exact source, storage backend
and host configuration. The [October 6 hosted Linux baseline](performance.md#hosted-linux-baseline-on-october-6-2026)
at `04206bec` completed every operation in four 3,000-write runs offered at 50/s,
covering growing registrations and fixed-object updates with both history
backends. Each included certified permission checks, four-replica reconciliation
and a member restart with zero receipt or state mismatches. Those approximately
60-second runs on separate hosts establish that bounded load point, not maximum
throughput, a backend speed comparison or a sustained memory bound.

The [mixed-policy qualification](mixed-policy-workload.md#current-schema-local-qualification)
at `a1cbace6` records a four-validator release run with 512 workflows and 2,048
objects. All 3,075 submissions were certified successful, including revocation
and regrant checks; five verification phases covered all four replicas and a
hard restart. The timed workload offered 4 workflows/s for 129.988 seconds
including drain. Its offered load and short RSS sample do not establish maximum
capacity or sustained memory behavior.

Wide-area gate criteria are defined in [wan-gates.md](wan-gates.md); a qualified
WAN capacity result is still required. Re-baseline with `operation_baseline`
(local) and `wan_baseline` (remote) after material changes. Compare only matching
workloads and measurement boundaries.

## Security notes for operators

- `validator.key` and `secrets.json` are created with owner-only permissions.
  On Unix, startup rejects symlinks, non-regular files, hard links and group or
  other access to existing private material, and require its owner to match the
  daemon's effective user ID. On macOS, private files must also have no extended
  ACL, including ACLs inherited from the parent directory; secret writes reject
  an inherited ACL before writing material. These checks assume the filesystem
  enforces file ownership and permissions and the data directory is protected
  against modification by other users. Reads check the opened descriptor
  before decoding; they do not repair permissions. Restore independent files
  with owner-only permissions (`chmod 600`), and protect the data directory and
  its parents from other writers. Keep the data directory off shared storage.
- Peer messaging is authenticated (see `peers.json`); RPC traffic should be
  TLS-terminated or network-isolated as appropriate for the deployment.
- Certificate and proof endpoints apply fixed budgets; a client exceeding
  them receives retryable `-32002` errors and must back off, not reconnect
  harder.
- `vera_call`, which carries the Rust client's typed queries, shares four
  slots per node with `vera_simulateNativeCall`. Both are unauthenticated
  ([simulation.md](simulation.md#when-an-unauthenticated-read-is-acceptable)). Up to 64
  more callers wait at most two seconds for a slot; a caller beyond those, or
  one whose wait expires, receives the same retryable `-32002`. The client
  does not retry it.
- `vera_simulateNativeCall` dry-runs a module call as any DID the caller
  names, without a signature. It writes nothing and reads the committed module
  state that module queries read; it is not an access decision and authorizes
  nothing.
  See [simulation.md](simulation.md).

## Native consumer configuration

Use the [qualified consumer versions](native-qualification-20261014.md#native-consumer-checks)
together. The table records the validator, SDK, verifier and application sources
actually tested; sharing a release name does not establish compatibility.
Consensus trust must come from the operator's deployment configuration, independently
of the RPC endpoint.

| Service | Native selection | Required deployment material |
| --- | --- | --- |
| DefraDB | `--document-acp-type verars --vera-rs-address <url>` | `--vera-consensus-key <key>` and `--vera-deployment-id <id>`, with the configured keyring and persistent worker journal |
| Orbis | Native-only build with `native,redb,iroh` and the selected curve; start with `--vera-config <file>` | `consensus_key`, `deployment_root`, `deployment_id`, controller public key, encrypted node database and persistent native worker journal |

Orbis selects authorization and bulletin adapters
through the existing traits; its normal native images exclude diagnostic features.

For an existing home, follow the [storage compatibility checks](post-quantum.md#upgrading-a-persistent-02x-home).
For a new deployment, start with a separate directory.
Provision a new deployment identity and root, matching consensus trust, fresh worker
journals and the corresponding application state. Signed requests, ring state and
ciphertexts from development deployments are not release state. After deployment,
restore only from matching state, identities and journals, following the backup
requirements above.

Current permission evidence is bounded by freshness and the consumer's observed
revision. It cannot prove that the endpoint has disclosed every newer revocation.
Keep clocks accurate and configure the documented request and evidence-age limits;
offline authorization changes belong to the separate ACP v2 design.

## Certified read check

Use an independently provisioned consensus key, a known existing policy and a
positive finalized checkpoint to check the native read path:

```sh
verad client --url https://<rpc-host> --compact check-read \
  --policy-id <policy-id> --trusted-key <consensus-key-hex> \
  --minimum-revision <checkpoint> --max-age-seconds 30
```

The command verifies the finalization certificate, policy membership proof and
policy identity through the shared native client. It rejects certified absence,
revisions below the selected checkpoint, timestamps older than the configured age
and timestamps more than five seconds ahead of the local clock. Override the
future allowance with `--max-future-seconds`; keep the monitoring clock accurate.
Age is checked after the response has been verified, so request time counts.
Success prints only policy ID, verified revision, execution timestamp and check
time as JSON; failures exit unsuccessfully. The request uses the client's bounded
transport and ten-second HTTP deadline and does not retry.

Obtain the key, policy and checkpoint independently of the endpoint being checked.
Retain the highest accepted checkpoint in the monitoring system and advance the
configured minimum; the command does not persist it. This checks one certified
policy read. It does not prove permission for an actor, current voting membership,
connected peers, renewed quorum contribution, write availability or the latest
possible revision. Continue using the backup/rejoin quorum checks above for a
restored validator.

## CI test evidence

Extended, native-ring and recovery jobs keep command output and node directories
on the runner. Their artifacts contain a bounded JSON summary: checked source
revision, command exit code, reported test counts and locations in tracked Rust
source files. Keys, state, raw logs, panic messages and endpoint addresses are not
uploaded. Disk-full RPC failures additionally record an allowlisted recovery
phase, error class and replica index, with deduplication and a sixteen-entry limit;
remote error text and numeric request identities are not exported. The summary
records skipped unreadable inputs and truncation or item
limits; missing evidence is not a successful test result. Raw files are removed
in job cleanup. These summaries help locate a failure but do not explain its
runtime cause; investigate a reproducible failure with private diagnostics.
