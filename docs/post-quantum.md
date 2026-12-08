# Post-quantum finality and transport

The `post-quantum` feature (on by default in `vera-node`) adds ML-DSA-65
finality from an operator-approved epoch, hybrid validator and device
transport, certified device credentials and the device-approved hybrid term.
Hybrid native commands are described in
[hybrid native commands](hybrid-native-commands.md); sealed bulletin posts in
[sealed bulletin](sealed-bulletin.md). What each boundary trusts and checks
is reviewed in [post-quantum trust boundaries](post-quantum-trust-boundaries.md).
Both halves of a hybrid command sign one message that binds the genesis, so
neither half authenticates in another deployment. A sealed post's header
commits to its content key, so all its recipients read the same body, and a
reader key is listed only with the device's own Ed25519 proof that it
accepts the key.

This is a preview line. It runs on a temporary Commonware fork pin (see
[Commonware pin](#commonware-pin)); a release depends only on a published
Commonware.

## Finality schedule

A deployment finalizes with the BLS threshold certificate until an
activation epoch, and with ML-DSA-65 attributable certificates (one
signature per voter, Commonware `simplex::scheme::ml_dsa`) from that epoch
on. The scheme is chosen per epoch: marshal holds both under
`simplex::scheme::either`, and each epoch's Simplex engine runs on that
epoch's scheme (`runtime_scheme.rs`, `runtime_engine.rs`). Nullifications
and finalizations are lifted into the marshal's certificate type.

Activation is operator-approved and authenticated end to end:

1. Each validator stages its voting key on the destination with
   `verad stage-voter-key` and sends the possession proof; operators approve
   `EnrollMldsa65ValidatorKey`.
2. Operators publish the directory of the newest frozen roster with
   `PublishMldsa65Checkpoint` (digest of the exact directory), certified by
   the BLS quorum before activation.
3. Every node and verifier holds an `Mldsa65ActivationPin` (activation epoch,
   committee scheme and the checkpoint commitment) from an independent
   channel, as
   `mldsa65-activation.json` in the data directory or
   `EmbeddedConfig::finality_pin`. A pin that differs from the one on disk
   stops startup; evidence on disk without a pin stops it too.
4. Each later committee is published with `PublishMldsa65Successor` and
   verified under the committee before it, so a verifier extends trust one
   epoch at a time (`Mldsa65TransitionTrust`).

A joining or restarting node that needs committees it has not executed
fetches the checkpoint evidence from the pin's `archive` RPC source and
verifies it against the pin; the source establishes no trust. The pin's
`through_epoch` is only the minimum fetched at startup: a node that meets
evidence certified in a later epoch (a backup's device proof, a snapshot
taken after the deployment moved on, a snapshot of an epoch's last block)
fetches the missing committees from the archive source, or a backup's proof
RPC, and retries. It waits up to 30 seconds for a source that has not
archived the epoch yet, and stops only when the committee cannot be obtained
or does not verify, with an error naming the epoch. History recovery binds
its cursor to the schedule's root (`Mldsa65TransitionTrust::root_commitment`),
so it stays valid as later committees are added. Retirement of
an outgoing voter is armed explicitly and takes effect at a certified
successor boundary (`voter_retirement.rs`).

Every checkpoint names the signature scheme of its committee
(`CommitteeScheme`, one byte in the checkpoint and successor records and in
the committee commitment; `"scheme": "ml-dsa-65"` in the pin). ML-DSA-65 is
the only value this release knows; a record, pin or certificate of another
value is refused (`UnknownCommitteeScheme`). An unchanged successor (a
32-byte digest) keeps its predecessor's scheme, so a later scheme such as
Falcon-512 is activated by a full successor directory naming it, without
another format change. The portable verifier and the node's per-epoch engine
both dispatch on the checkpoint's scheme.

ML-DSA epochs keep the epoch's DKG and resharing: the BLS share still exists
but no longer signs finality. Certificates grow with the committee (3,309
bytes per signature plus the signer bitmap).

### Home committees

A single-validator deployment ("home") can finalize under the home rule
(`CommitteeScheme::HomeMlDsa65`, byte 2, `"home-ml-dsa-65"`): the home is one
voter, every listed device has its own ML-DSA-65 voter key
([device voter keys](consensus-membership.md#device-voter-keys)), the
epoch's record lists every device voter key that counts, and one signature
by any listed key finalizes. The signature is the key's index in the record
(one byte) and its ML-DSA-65 signature over the finalize message, 3,310
bytes, so every signature names the device that made it.

- Records: genesis writes the committee of epoch 0 from the genesis
  devices' voter keys (`VeraModule::seed_home_committee`) under the
  finality checkpoint key. At the last block of each epoch `E` the
  deployment writes the committee of `E + 1` from the devices listed with a
  voter key at that block, under the successor key of `E + 1`: the full
  record when it changed, its 32-byte digest when it did not. A device
  enrolled during `E` counts from `E + 1`; a removed device is dropped from
  the record of `E + 1`.
- Node: `home_scheme.rs` implements Commonware's certificate scheme for a
  home: one participant, quorum one, `is_attributable` true. Each
  post-quantum epoch's scheme is `either<ML-DSA committee, home>`, chosen by
  the epoch's record, so the runtime scheme nests three ways
  (`either<BLS, either<ML-DSA, home>>`) and stored certificates decode by
  epoch. A node started as the validator signs with its own voter key and
  accepts only that key; any other node accepts every listed key. Every node
  refuses, from the block that removed it, a device its state holds as
  removed.
- Verifiers: `Mldsa65TransitionTrust` accepts a home certificate by any
  listed key; `finalized_artifacts_signed` and
  `FinalityTrust::finalized_block_signed` return the device and the term of
  the block it signed (`HomeSigner`), and `HomeSigner::check_holder`
  refuses another device (`LightBlockError::NotTermHolder`). The light
  client's header sync refuses a home revision of the term whose
  certificate it holds unless the term's holder signed it, and so do
  `VeraClient`'s certified reads for the term it holds
  (`VeraClient::hold_term`, or the newest certificate it verified);
  `VeraClient::verify_signed_revision` returns the signer
  ([active term](active-term.md#the-signer-of-a-homes-revision)).

Trust: a verifier that holds no term information accepts a block finalized
by any device the epoch's record lists: `Mldsa65TransitionTrust` alone and a
`VeraClient` that holds no term. A stolen listed device can finalize
a fork that such a verifier accepts until a term change moves the holder
and the device is removed; each such signature names the device's key.

Measured certificate and command sizes, dissemination load and the
batching comparison are in [post-quantum measurements](post-quantum-measurements.md).

### Anchored ML-DSA deployments

A deployment that anchors another ([anchoring.md](anchoring.md)) holds the
anchored deployment's committee records: the first one at registration (a
home's genesis record, or the activation record of a deployment that
finalized with BLS before), and each later one from the same successor
evidence a verifier reads, submitted with `advanceCommittee`, at most eight
epochs per request. An anchor, fork report or term change verifies under the
record of its block's epoch. A deployment registered without a BLS key is
named by its genesis block and the commitment of its first record. For a
home, the anchor records which device key signed it, an anchor of a recorded
term by any other device is refused, and its term certificates are approved
by a majority of the devices of the cut's record. A reader of a snapshot of
such a deployment trusts only the anchoring deployment's finality, which may
itself be BLS or ML-DSA.

## Verification

`vera_domain::Mldsa65Checkpoint`, `Mldsa65EpochTrust` and
`Mldsa65TransitionTrust` verify ML-DSA certificates;
`verify_before_mldsa65_activation` keeps BLS verification for earlier
revisions. `vera_permission::mldsa65` verifies the activation record and each
successor from record evidence; the client and light client
(`ProofClient::with_transition`, `with_live_finality`,
`with_followed_schedule`) use it.

`vera-domain`, `vera-permission` and `vera-light-client` build for
`wasm32-unknown-unknown` with the feature, and the light client runs there
with its own networking: `BrowserTransport` calls the node with the host's
`fetch` and follows `vera_subscribeHeaders` over its `WebSocket`, under the
native response limits, envelope checks and ten-second deadlines. A browser
client verifies BLS and ML-DSA-65 finality, validator and home committees
alike, with the same code as a native one, under a fixed schedule (`with_transition`) or a `FollowedSchedule`, which
fetches each missing successor committee from the node, verifies it under the
committee before it and keeps it in memory. `Mldsa65LiveFinality` and
`with_live_finality` stay native: they keep evidence in files and fetch through
`vera-client`, which does not build for WebAssembly, so a browser does not sign
or submit requests. A page on another origin reaches the node's RPC when the
node lists that origin in `[rpc] allowed_origins` (see
[operating.md](operating.md#configuration-knobs-operators-own)); without it the
node sends no CORS headers and a page needs the same origin, for instance
through a reverse proxy. Commonware enables `getrandom`'s JavaScript backend on
`wasm32`, so the application needs no `getrandom` feature of its own.

CI builds the three crates for `wasm32-unknown-unknown`, runs strict Clippy on
the light client there, and runs `vera-light-client`'s
`tests/memory_transport.rs` under Node.js 22 with `wasm-bindgen-test`: header
following, freshness under a supplied clock, response limits, record and
absence reads, BLS and ML-DSA-65 finality across the activation, and a
followed schedule across a committee rotation, a home certificate by
either listed device (a misnamed, unlisted or out-of-range signer refused),
against an in-memory node whose
record proofs come from native QMDB storage. See
[the light client's README](../crates/vera-light-client/README.md#in-a-browser)
for what works in a browser and what does not.

## Validator transport

Peers authenticate with SAKE V2 over Commonware's `sake::Multi`. Two suites:

| Suite | Key exchange | Identity | SAKE V2 scheme byte |
| --- | --- | --- | --- |
| Classical | X25519 | Ed25519 validator key | 0 |
| Hybrid | X-Wing (X25519 + ML-KEM-768) | dedicated ML-DSA-65 transport key | 1 |

X-Wing (`peer_kem.rs`) keeps a session secret while either X25519 or
ML-KEM-768 holds; Commonware ships ML-KEM-768 alone and no combiner. The
transport key is separate from the finality and command keys. Discovery
records stay signed by the Ed25519 identity, so a peer set can name a peer
before its transport key is certified.

A fresh deployment selects hybrid transport from genesis: each validator runs
`verad generate-transport-key`, and the public bindings go into genesis
`validator_transport`. Without the field the deployment starts classical. A
running deployment moves to hybrid by operator commands:
`EnrollMldsa65TransportKey`, then `PublishMldsa65TransportCheckpoint` for a
frozen epoch, with `PublishMldsa65TransportSuccessor` for replacements.

Both suites of a network run under one namespace that binds the genesis
block ID (`/runtime/v1/`), or the launch configuration during the genesis
ceremony (`/bootstrap/v1/`); SAKE V2 commits each suite's scheme byte, which
separates them, and a listener accepts either under the one namespace. The
classical handshake is therefore bound to the genesis too: a peer of another
deployment fails either suite.

### Suites per peer

Every tracked peer set registers a suite per peer with Commonware's
`track_suites` (`transport_suites.rs`, `ValidatorUpgrader::suites`). The set
of an epoch registers:

| Peer | Suite |
| --- | --- |
| Named by the certified directory in effect at the epoch | Hybrid, under its directory key |
| A validator the directory does not name, or any peer before the first directory | Classical |
| A device with a certified transport binding, under a directory | Hybrid, under its device key |
| A device without one, under a directory | Not admitted |
| Any peer, while this node cannot sign the hybrid suite (no seed) | Classical |

Discovery dials a peer under the suite of the newest set that names it and
accepts it under any suite a tracked set still registers; a newer set's
suite replaces an existing connection. When the suites change, the set of
the epoch before the change stays tracked for one epoch and is evicted with
the next epoch's set (`DeviceList::refresh`), and Commonware closes the
connections made under it. The old suite is accepted for exactly one epoch;
the window is not configurable. So during the activation epoch a validator
that has not installed its seed or the directory is still reached over the
classical suite; from the epoch after it, a classical dial is refused and the
validator is cut off until it installs both. A peer that offers the classical
suite where only its hybrid suite is registered is refused. A node whose
first set after a start is of the epoch of a change registers the set of the
epoch before it as well, so a restart during the activation epoch keeps the
old suite for the rest of that epoch, as a node that ran through the
boundary does. So does a node that skips to the epoch of a change, and one
that learns of the directory only after its first set of that epoch (from
the archive or on replay). Only the set of the epoch just before the newest
keeps old suites: a node that starts in or skips to a later epoch does not
admit them again.

During the epoch of a change the node names the peers the next epoch cuts
off (`transport_cutoff.rs`): a device the newest set does not admit while
the set before still does, and a peer registered hybrid whose only session
is classical. `vera_nodeStatus.transport` gives the epoch in each peer's
`cutOffAt`; an embedded host reads the same through
`EmbeddedNode::transport_cut_offs` and `transport_cut_off_watch`; the node
logs a warning naming the peer and the epoch once two samples a second apart
find it.

A validator a directory does not name stays classical and is accepted
classically. Full post-quantum transport needs a directory naming every
validator. `vera_nodeStatus` reports under `transport` the suite of each peer
of the newest set, the suite of the session open with it and whether the
node signs the hybrid suite (`TransportStatus::classical_validators` lists
the validators still classical).

A set of an epoch more than one before the newest directory the node holds,
as a node that restarts or joins behind registers, takes the newest
directory: its peers have moved past both (`SuitePlan::effective`).

Installing a directory or the node's own key registers the retained sets
again; no session is cancelled. A node signs the classical suite with its
Ed25519 identity from the start and adds its ML-DSA-65 key once a directory
names it and its seed is present. See
[operating](operating.md#moving-a-running-deployment-to-hybrid-transport).

## Device credentials

An embedded backup or switching device authenticates with its own ML-DSA-65
transport key, enrolled per admission with `EnrollDeviceTransportKey` (a
possession proof binding deployment, operator sequence, Ed25519 device
identity and admission). Removal deletes the active record and keeps a key
assignment, so a retired key is not enrolled again. A validator likewise
stages again only its current finality or transport key: a key a rotation
or the validator's removal retired is refused. A backup verifies its
`device-transport-proof.json` under the deployment's finality before its
first connection, and a removed or rotated binding closes the device's
sessions. Wake and ancestry probes authenticate with the device's key.

## Hybrid term certificate

`HybridTermCertificate` approves a term change with the Ed25519 and
ML-DSA-65 signatures of a majority of the devices listed at the cut, each
under its admission, at most `MAX_HYBRID_APPROVALS` (16) approvals within
`MAX_HYBRID_TERM_CERTIFICATE_BYTES` (128 KiB). Its evidence carries the
device list at the cut. Once every listed device holds a transport key,
devices approve only hybrid certificates (`TermError::HybridDevices`), and
after a hybrid term a classical certificate is accepted only from the
operators, the account key (`TermError::AfterHybridTerm` for devices). Nodes
serve the certified certificate
and the holder's evidence over `vera_getHybridTermCertificate`,
`vera_getHybridTermEvidence` and `vera_answerHybridTermQuery`;
`HybridRpcRoute` authenticates a holder's RPC endpoint to a fresh challenge.
See [active term](active-term.md#hybrid-term-certificates).

## Validator custody

Every device's private keys stay on the device that made them. A device
that replaces the validator generates its own ML-DSA-65 voter key and
validator transport key, keeps its Ed25519 device key as its consensus and
network identity, and never receives or loads the outgoing validator's
Ed25519 key or consensus share. Historical keys, certificates and
checkpoints stay public verification material.

### The switch

1. The device that takes over nominates itself
   (`EmbeddedNode::nominate`, `vera_modules::vera::solo_successor`): it
   stores a new voter seed in `mldsa65-voters/` of its directory and signs a
   `SoloSuccessor` with its device key (the new identity, which must equal
   the nominated device), the voter key, the validator transport key and its
   certified device transport key. The nomination names the outgoing
   identity, the holder term, the device's admission and the first epoch it
   votes in.
2. The operator policy (the account key) approves `StageSoloSuccessor`.
   The deployment refuses it unless the epoch is at least
   `SOLO_SUCCESSOR_LEAD` (3) after the one executing it, the registry's only
   active member is the outgoing identity, no other nomination is pending
   and the keys were never enrolled; it reserves both keys for the device.
   Membership commands wait while a nomination is pending.
3. The deployment publishes the nomination itself
   (`VeraModule::close_membership_epoch`): the rosters of epochs `E` and
   `E + 1` (frozen at the last blocks of `E - 3` and `E - 2`) name the
   device; at the last block of `E - 1` the registry replaces its only member
   with the device under a new admission, and the finality directory of `E`
   (and the transport directory, when the deployment has one) names the
   device's keys. The outgoing committee certifies that block, so every
   verifier learns the new committee as it learns any successor.
4. A term certificate whose cut is that boundary block moves the active
   role ([active term](active-term.md#a-keyless-switch)): the outgoing device
   hands over and follows, the device calls `EmbeddedNode::succeed` and
   restarts as `DeviceRole::Successor`. From `E` the outgoing identity and
   voter key are in no committee: its votes verify nowhere and it refuses to
   start as validator (`TermRefusal::NotInCommittee`).

From ML-DSA activation a single-validator deployment deals nothing in its
resharing ceremonies (`NodeSecretStore::silent_from`): a committee of one
holds the group secret in its share, and a ceremony dealing to another device
would hand that device the secret. Every later ceremony fails and carries the
public output forward. A device that validates by committee runs the
observer store, which panics rather than keep a share. Deployments of several
validators deal and reshare as before.

A keyless switch needs ML-DSA-65 finality: before activation the only way to
validate is the genesis share, which does not move. The host-held
`SoloDeployment` (genesis validator key and share in the host's keystore)
stays for the device that created the deployment.

### Liveness

The outgoing validator is the only voter of every epoch before `E`: it must
finalize the block executing the nomination and every block up to the
boundary, at least three epochs (768 blocks at 256 blocks per epoch). If it
stops after the boundary block reached the successor, the account key
certifies the term change (a two-device home needs both devices for a
device-approved change) and the successor takes over. If it stops earlier,
no block finalizes and nothing in this release moves the vote: recovering a
lost solo voter needs an authority over finality that no device holds alone,
which is an open decision.

## Commonware pin

Every `commonware-*` crate pins `https://github.com/iverc/commonware-upstream`
branch `vera/pq-glue-v2` by revision `d3966e7189`. That is Commonware's
post-quantum stack (`commonwarexyz/monorepo` #6026 to #6041 with #6048 to
#6050, head `df32e88326`, package version 2026.11.0) plus four Glue commits
Vera needs and upstream does not carry yet:

| Upstream stack | Fork commits (Glue only) |
| --- | --- |
| SAKE V2, `sake::Multi`, per-peer suites, connection replacement, discovery on `sake::Multi` | each epoch's engine started by an application function |
| ML-DSA and Falcon certificate schemes, aws-lc with a RustCrypto fallback | probe finalizations verified under their epoch's scheme |
| `either` marshal across two schemes, scoped certificate decoding | state-sync plans opened with a supplied certificate codec |
| | a boundary served from marshal while the plan never reached it |

The fork changes no wire or storage format. `deny.toml` allows only this git
source.

The stack's storage formats differ from Commonware 2026.10: QMDB operations
share one tag table, the authenticated journal no longer stores Merkle
digests, and SAKE V2 commits both names and the scheme byte. A directory,
an operation-log or state proof, or a peer of a 2026.10 build is not
readable by this one and the reverse. `verad`, embedded nodes and every
consumer that verifies Vera proofs (`vera-backend`, `vera-permission`,
`vera-light-client`, Backbone, DefraDB, Orbis, Gents) move to the same
revision together, on fresh state.

## Limits

- A validator whose own transport key changes keeps one ML-DSA-65 signer,
  its new key: a peer that still registers the old key reaches it only after
  installing the successor directory.
- A validator that is not connected during the epoch of a change is not
  named as about to be cut off: the node cannot tell whether it moved.
- A validator cut off at the eviction before it finalized the last block of
  the activation epoch has no share of the next epoch; once upgraded it
  follows at once and votes from the next epoch whose dealing it observed.
- Falcon-512 is not selectable: records and pins carry the scheme byte, but
  enrollment, staging and verification exist for ML-DSA-65 only.
- A keyless switch moves the vote only at an epoch boundary the outgoing
  validator finalizes; a validator lost before it is not replaced.
- A deployment without a transport directory keeps its successor on the
  classical suite: the nominated transport key is reserved but published
  only into an existing directory.
