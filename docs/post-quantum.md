# Post-quantum finality and transport

> **Vera 0.3.0 preview** · This guide covers [the implementation in #406](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/README.md).
> The 0.2.1 release does not include these features.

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
[Commonware pin](#commonware-pin)); publishing the SDK requires compatible
Commonware registry packages.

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
   Stage the pin and voting key before activation. A running node needs
   to load its pin in time to capture the boundary. For a rolling change,
   provision an archive source for nodes that can miss the boundary.
   A pin alone cannot reconstruct missing activation evidence. Do not
   start the next restart until the previous node is serving verified
   history and the remaining quorum can still make progress.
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
so it stays valid as later committees are added.

Starting with the epoch probe, a validator with a verified committee and
a configured archive requests the next committee every two seconds during
snapshot initialization.
This lets it authenticate a newer snapshot when peers have pruned the last
one it could verify. It checks each successor against its predecessor
before installing it. Polling ends when the databases open or startup
ends, under the existing snapshot deadline. Shared homes continue to use
their paired devices for committee discovery.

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

An embedded single-validator deployment ("home") finalizes under the home
rule from genesis (`CommitteeScheme::HomeMlDsa65`, byte 2,
`"home-ml-dsa-65"`); its activation epoch is 0. The home is one
voter, every listed device has its own ML-DSA-65 voter key
([device voter keys](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/docs/consensus-membership.md#device-voter-keys)), the
epoch's record lists every device voter key that counts, and one signature
by a listed key finalizes. Only the device holding a block's term signs it
or certifies the next committee; a verifier applies that with the term
certificates it holds. The signature is the key's index in the record
(one byte) and its ML-DSA-65 signature over the finalize message, 3,310
bytes, so every signature names the device that made it.

- Records: genesis writes the committee of epoch 0 from the genesis
  devices' voter keys (`VeraModule::seed_home_voters`) under the
  finality checkpoint key. At the last block of each epoch `E` the
  deployment writes the committee of `E + 1` from the devices listed with a
  voter key at that block, under the successor key of `E + 1`: the full
  record when it changed, its 32-byte digest when it did not. A device
  enrolled during `E` counts from `E + 1`; a removed device is dropped from
  the record of `E + 1`. A home refuses `PublishMldsa65Checkpoint`,
  `PublishMldsa65Successor` and validator key enrollment for finality, since
  its committees are these records, and takes the transport ones like any
  deployment. `RemoveDevice` naming the device that proposed the executing
  block, the holder of its term, is refused (`DeviceError::TermHolder`): its
  key would leave the next committee and nothing would finalize until a
  term change, so the term moves first.
- Node: `home_scheme.rs` implements Commonware's certificate scheme for a
  home: one participant, quorum one, `is_attributable` true. Each
  post-quantum epoch's scheme is `either<ML-DSA committee, home>`, chosen by
  the epoch's record, so the runtime scheme nests three ways
  (`either<BLS, either<ML-DSA, home>>`) and stored certificates decode by
  epoch. A node started as the validator signs with its own voter key. The
  consensus engine of every node accepts votes only from the holder of the
  newest term the node knows: the creator, the registry's only member, in
  term 0, and later the holder its newest stored certificate names, and
  tracks that holder as the only primary peer of every epoch; the epoch's
  participants and the devices are secondary peers, accepted and not
  dialed, so a node dials no device that only follows. A backup tracks the
  device it follows instead: that holder, or, when the holder is the backup
  itself, the listed device at the address it was told; it also learns the
  current epoch from that device. Devices asking each other about the term
  expect the asked device's own key. The finalization of
  the block consensus starts on is accepted by any listed key, since an
  earlier term's holder may have signed it; it is judged as a floor.
  Marshal takes a finalization a peer serves only from that holder too, so
  a listed device that does not hold the term gets nothing stored on a
  backup. A node whose newest block is below the cut of its newest
  certificate still fetches the earlier holders' blocks: in the epochs
  through the cut's any listed key verifies and the holder check below
  decides. Every node refuses, from the block that removed it, a
  device its state holds as removed.
- Holder check: before a finalized home block is acknowledged, a validator
  or backup requires the holder of the block's term to have certified it.
  A block with a finalization of its own needs that holder's signature. A
  block marshal took as the ancestor of a certified one has none: the
  finalization that certifies it must be signed by the holder of that
  block's term, and the block must lie where the terms the node holds place
  one of its term. The node keeps the change of every certificate it
  accepted (`term-holders.json`), so replaced terms stay checked. Refused
  with a `TermRefusal` are a signer that is another device
  (`NotTermHolder { height, term, signer }`), a term above the newest
  certificate (`LaterTerm`, which asks the other devices for it), a term
  whose holder the node never learned (`HolderUnknown`), a block misplaced
  against a cut or whose signer cannot be named (`Unheld`) and one without
  a certifying finalization (`Uncertified`). The refusal stops the node;
  all but `LaterTerm` mark its stores to be taken again from the holder.
- Next committee: `verify_mldsa65_successor` admits the committee of
  `E + 1` from the record a block of `E` proves, under the committee of
  `E`. In a home the certifying block must lie where the verifier's terms
  (`HomeTerms`: the creator and the term changes it holds) place one of its
  term; its signer must be the holder of that term when the verifier knows
  the holder; a committee that differs from the one before needs the holder
  known, while an unchanged one is also taken from a listed key of a term
  whose holder the verifier does not know; and a successor never changes
  the scheme. A listed device
  that does not hold the term therefore cannot add a key of its own. An
  epoch's last block that reaches the node without a finalization must
  publish the committee the node verified already, and evidence kept for
  an epoch that conflicts with the node's own finalized block is removed
  (`TermRefusal::CommitteeConflict`).
- Devices: the creating device generates its voter key at the first start
  (`mldsa65-voters/`, before the genesis record is published) and genesis
  lists it. A paired device is listed with `AddDevice` and enrolls its key
  with `EnrollDeviceVoterKey(EmbeddedNode::voter_enrollment(sequence).encode())`,
  both approved by the account key; the key counts from the epoch after the
  one that executes the enrollment. A device holds no other device's voter
  seed and no consensus share, and refuses to start with either
  (`TermRefusal::ForeignKeys`). No API returns a device's secret.
- Clients: `home_activation_pin` and `home_trust_root` (`HomeTrustRoot`:
  schedule anchor and the committee of epoch 0) derive the trust root from
  the genesis record and the genesis block id, so no device vouches for it;
  `EmbeddedNode::finality_pin` returns the same pin on every device. Later
  committees come from `vera_getMldsa65CommitteeEvidence`, each certified by
  its predecessor under the rule above. A client gives its store or
  schedule the creator (`HomeTrustRoot::terms`) and each term certificate
  it verified (`with_home_terms`, `hold_term`); without them it follows a
  home only across unchanged committees of term 0. Nodes answer the same
  evidence on p2p channel 15, and a backup asks the device it follows there
  for the committee after the newest it verified, so one that starts behind
  the deployment verifies its later epochs without an RPC source. It
  verifies an answer from that device alone, queues none, and after an
  answer that does not verify waits for its next ask.
- Floor: a node starts consensus on the finalization of a block, its own
  newest or one a peer reported, and judges it first (`home_floor.rs`),
  since Simplex refuses a floor its scheme does not verify and snapshot
  synchronization skips the term checks that run block by block. The
  certified committees must cover the floor's epoch (`Uncovered`) and list
  its signer (`NotListed`). A floor whose block the node holds, its own
  newest, is judged by that block's term and height against the terms the
  node holds (`Unheld`). A finalization carries neither, so a reported
  floor is judged by its epoch: the signer must hold the newest term the
  node knows and the epoch must not lie below the cut's (`BelowCut`). The
  block the newest certificate cuts at was finalized in an earlier term: it
  lies in the cut's epoch (`CutEpoch`) and stands unless the node knows
  that term's holder and another device signed it (`NotHolder`). Any other
  floor by an earlier holder is refused, as `AboveCut` when its epoch
  begins above the cut. The block a snapshot is taken at is judged again by
  term, height and signer once it is fetched. A start on a refused floor
  fails before consensus opens.
- Restart behind retention: a home's backup restarted behind the active
  device's retention first certifies the later committees from that
  evidence, waiting for its peers to send them, then asks the device it
  follows for its newest finalization and synchronizes by snapshot from it
  only when the floor passes that judgement. A refused floor leaves the
  backup following block by block.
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
  ([active term](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/docs/active-term.md#the-signer-of-a-homes-revision)).

Trust: a verifier that holds no term information accepts a block finalized
by any device the epoch's record lists: `Mldsa65TransitionTrust` alone and a
`VeraClient` that holds no term. A stolen listed device can finalize
a fork that such a verifier accepts until a term change moves the holder
and the device is removed; each such signature names the device's key.

Measured certificate and command sizes, dissemination load and the
batching comparison are in [post-quantum measurements](post-quantum-measurements.md).

### Anchored ML-DSA deployments

A deployment that anchors another ([anchoring.md](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/docs/anchoring.md)) holds the
anchored deployment's committee records: the first one at registration (a
home's genesis record, or the activation record of a deployment that
finalized with BLS before), and each later one from the same successor
evidence a verifier reads, submitted with `advanceCommittee`, at most eight
epochs per request. An anchor, fork report or term change verifies under the
record of its block's epoch. A deployment registered without a BLS key is
named by its genesis block and the commitment of its first record. For a
home (`HomeTrustRoot::anchor_registration` builds its registration and
identifier), the anchor records which device key signed it, an anchor of a recorded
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
[operating.md](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/docs/operating.md#configuration-knobs-operators-own)); without it the
node sends no CORS headers and refuses a WebSocket upgrade that carries an
`Origin`, so a page needs the same origin for HTTP, for instance through a
reverse proxy, and its origin listed for a WebSocket. Commonware enables `getrandom`'s JavaScript backend on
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
[the light client's README](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/crates/vera-light-client/README.md#in-a-browser)
for what works in a browser and what does not.

## Validator transport

The current Vera pin authenticates peers with SAKE V2 through Commonware's
`sake::Multi`. SAKE (Simple Authenticated Key Exchange) authenticates both ends
of a connection and establishes a shared session secret. V2 binds both peer
names and the selected scheme to the signed handshake transcript. `sake::Multi`
lets one node run the configurations needed for a rolling migration. Vera
selects the permitted configuration from certified peer state.

| Suite | Key exchange | Identity | SAKE V2 scheme byte |
| --- | --- | --- | --- |
| Classical | X25519 | Ed25519 validator key | 0 |
| Hybrid | X-Wing (X25519 + ML-KEM-768) | dedicated ML-DSA-65 transport key | 1 |

Vera's `peer_kem.rs` supplies X-Wing to Commonware's generic key exchange.
The hybrid combines X25519 and ML-KEM-768, so the key exchange can retain
confidentiality if either component withstands attack. The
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
[operating](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/docs/operating.md#moving-a-running-deployment-to-hybrid-transport).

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
See [active term](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/docs/active-term.md#hybrid-term-certificates).

## Device keys and switching

Every device's private keys stay on the device that made them: its Ed25519
device key (consensus and network identity), its ML-DSA-65 voter key and
its transport keys. Moving the active role moves no key. A term
certificate ([active term](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/docs/active-term.md)) names the holder; the holder
votes under its own voter key from its first block, and every other node's
engine accepts only that key. `EmbeddedNode::take_over` refuses with
`TermRefusal::NotListed { epoch }` until the committee of the epoch after
the cut lists the device's voter key. A home deals no consensus share: the
committee of one holds no group secret, and every node runs the observer
secret store.

When a home starts with a term authorization that carries the holder's
transport proof, Vera verifies the proof at the certified cut and loads the
local device's own transport seed. The holder uses the credential in that
proof. A follower uses its own independently verified device credential.
All retained peer sets require hybrid handshakes on that start. A classical
session for the same device cannot be negotiated through an older set.

An account-approved term can carry the holder proof in
`AccountTermAuthorization`. The proof authenticates the holder's key and
admission against the finalized cut. Vera separately verifies the account
signatures before accepting the term and keeps the proof with the durable
term record. If the outgoing holder has a transport enrollment at the cut,
the host includes that device's record as well. It can use the record when
reopening as a backup. Vera verifies the record, admission, and local key
and applies the backup's usual freshness floor.

An embedded host may learn it was replaced while its local ACP provider
is starting. Vera fences proposals when it accepts the new term, and the
host can reopen the same device as a backup. If the backup has advanced
beyond its cached transport proof and has no proof endpoint, Vera tries
to rebuild the proof from local storage. The recovered partition roots
must match the certified history head. The backup still checks the
admission and the local transport key before connecting.

### Stopped promotion and restart

1. Pair the replacement before the switch. Each device generates and protects
   its own identity, voter, and transport keys. Wait for the replacement's
   voter key and transport admission to reach certified history.
2. Wait for the replacement to verify the intended cut. Authorize the new
   term for that device at the cut, then complete promotion using the
   replacement's local keys. The term authorization and certified history
   are sufficient to verify the handoff. The outgoing device's historical
   Ed25519 private key and BLS share are unnecessary.
3. If the former holder restarts before it recorded Follow, let it settle
   against the certified term. Once it accepts that term, Vera fences its
   proposals. The host can reopen as a backup with its own credentials.
4. Verify that both devices report the same newly finalized history. On the
   new holder, check that any pending signed request settled once, then make
   a fresh signed ACP write and verify its effect from both devices. For a
   home with sealed bulletin enabled, also verify encrypted publication and
   readback under the current authorization.

For an account-approved recovery with the Gents app stopped on the backup,
run this from the machine holding that backup and the account signer:

```sh
gents p2p recover-device --offline --home "$BACKUP_HOME" \
  --expected-genesis "$VERA_GENESIS" --expected-holder "$BACKUP_DEVICE" \
  --confirm-data-loss
```

Use the backup's registered Vera transport key for `BACKUP_DEVICE`. The
command opens the local store, verifies the selected cut, and prints the
recovery receipt. Compare the receipt's genesis and holder before reopening
the app. Writes the backup never received can be lost with the outgoing
holder, so confirm the chosen cut before running recovery.

### Liveness

The account key certifies a takeover without the active device; a majority
of the listed devices certifies one too (a home with two devices needs both).
A device whose voter key a committee lists can therefore take over at any
cut its newest block reaches, once the epoch after the cut lists it.

## Commonware pin

The first December 15 integration used [`f8bbe919`](https://github.com/iverc/commonware-upstream/commit/f8bbe9195547799ce3435f707c90150271ff3f88)
across Vera, DefraDB and Gents. Its package version alone cannot identify the
required code. The fork retains the DKG used by this build and the epoch and
certificate handling needed for synchronization. Compare the patch set with
upstream at each refresh and test a candidate separately before updating
all consumers. See [release qualification](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/docs/release-qualification.md#vera-030-post-quantum-candidate).

The next Vera candidate adds [Commonware #5963](https://github.com/commonwarexyz/monorepo/pull/5963)
at [`d7c10151`](https://github.com/iverc/commonware-upstream/commit/d7c10151c65983d46c7fb1214f21819fcdf20b30).
Dropping an unapplied ancestor while computing a descendant could change
the computed root. The MMR and MMB regression tests reproduced this on
`f8bbe919` and passed with the upstream patch. Verify the same revision
in every consumer before treating the deployment as qualified.

Upstream [removed the DKG integration](https://github.com/commonwarexyz/monorepo/pull/6221)
that Vera uses for bootstrap, epoch changes and recovery. A direct switch
to upstream main requires a replacement for those interfaces. When testing
a refresh, also repeat the idle journal check and the first write after
idle. Upstream changed both
[archive pruning](https://github.com/commonwarexyz/monorepo/commit/2e8d90c011fc734e462b22e78218eb6801d21e24)
and [proposal preparation](https://github.com/commonwarexyz/monorepo/pull/5727).

### Earlier development pins

The earlier development build pinned every `commonware-*` crate on
`https://github.com/iverc/commonware-upstream` at revision `d3966e7189`.
That was Commonware's
post-quantum stack (`commonwarexyz/monorepo` #6026 to #6041 with #6048 to
#6050, head `df32e88326`, package version 2026.11.0) plus four Glue commits
that Vera needed at that revision:

| Upstream stack | Fork commits (Glue only) |
| --- | --- |
| SAKE V2, `sake::Multi`, per-peer suites, connection replacement, discovery on `sake::Multi` | each epoch's engine started by an application function |
| ML-DSA and Falcon certificate schemes, aws-lc with a RustCrypto fallback | probe finalizations verified under their epoch's scheme |
| `either` marshal across two schemes, scoped certificate decoding | state-sync plans opened with a supplied certificate codec |
| | a boundary served from marshal while the plan never reached it |

### Upstream migration

Compare the candidate against the exact source revisions in `Cargo.lock`.
Check SAKE V2, suite selection, DKG and epoch-aware synchronization before
removing fork changes. The package version does not establish compatibility.

1. Keep the last qualified fork revision pinned while testing a refresh.
2. Track current `main` and the relevant post-quantum stack. Audit each
   Glue patch against upstream and carry it only while Vera requires it.
   Preserve X-Wing and certified peer-suite behavior.
3. Qualify the selected fork commit across Vera, DefraDB and Gents in that
   order. Repeat handoff, hybrid transport, recovery and measurement checks
   on the selected revisions. Repeat qualification on a compatible registry
   release before publishing the crates.
   See [release qualification](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/docs/release-qualification.md#vera-030-post-quantum-candidate).

The December 10 refresh candidate was fork commit
[`3119000e`](https://github.com/iverc/commonware-upstream/commit/3119000eb5d7ead83ee0ebc0d35e20812314a859).
It integrates Commonware main `33e0932c`, lookup and connection replacement
`046f4fdf` from #6050, and discovery and multi-era certificates `0f9b09c3`
from #6041. Upstream's state-sync API now accepts the certificate codec,
so the previous Vera codec patch is gone.

| Remaining change | Refresh commit |
| --- | --- |
| Start each epoch's engine with an application function | `08d9fbd2`, `d117da45` |
| Verify probe finalizations under their epoch's scheme | `91a8c77a` |
| Serve a boundary from marshal when the sync plan never reached it | `24b51f87` |
| Resolve the multi-era codec from certified application history | `3119000e` |

The last change lets Vera select an era from its existing certified schedule.
A post-quantum epoch still needs a validated committee entry before the
multi-era codec can decode it. Neither the former nor the refreshed wrapper
writes a scheme tag into the certificate. The refreshed Vera regression
compares the wrapped bytes with the underlying home certificate and
checks that an unknown epoch is refused.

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
- A device's voter key counts from the epoch after its enrollment executes;
  before then it cannot hold a term.

## Upgrading a persistent 0.2.x home

Keep 0.2.x on Commonware 2026.10.0. The 0.3.0 rollout must qualify a storage
migration separately from the change in finality signatures. Verifying a
historical certificate does not establish that the new backend can open
the journals or verify the old state proofs.

On 14 December 2026 the [2026.11.0 compatibility probe](https://github.com/sourcenetwork/vera.rs/pull/446)
used a 0.2.1 fixture with four partitions, 128 keys per partition and eleven
revisions. The original backend verified the proofs. The candidate rejected
the terminal sync proof (unknown variant 211) and the current-record proof.
Opening a disposable copy failed while decoding journal metadata.

On 15 December the same fixture passed both checks with the 0.2.1
backend and failed both checks and the disposable reopen with the
`f8bbe919` fork. A fresh fixture on the fork verified both proofs and
reopened with its original root. The two backends produced different
roots for the same logical writes. An upgrade must authenticate the
mapping from the old commitment to the new one.

Repeat the check with the final 0.3.0 dependencies. Use the
[QMDB probe](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/crates/vera-backend/examples/qmdb_wire_probe.rs) in both
checkouts. Run `capture` and `verify` with the old build, then `verify` and
`reopen` with the new build on separate copies of that fixture. Never run
`reopen` against a live home. Before enabling upgrades, test a supported
transfer into a fresh directory against a certified checkpoint, check the
transferred records and historical proofs, and exercise restart and rollback
with the original directory intact.

## On-demand proposals

Set `demand_driven = true` at the top level of each validator's config for
an experimental deployment. Embedded hosts use the same field on their
configuration. Leave it disabled for clients that expect periodic headers.
The option takes effect once the activation boundary and the following
revision have finalized. It does not
change BLS deployments, voting thresholds, or the validity of blocks
proposed by peers running different configurations.

A proposer waits for a request outside the pending ancestry. A staged solo
replacement or approved future voter or transport directory keeps proposals
moving until the transition takes effect. A newly certified holder
also finalizes the revision immediately above its cut before waiting.
The previous holder signed the cut, so its receipt alone cannot demonstrate
that the new term is serving requests. The finality watchdog excludes
time with no pending requests or scheduled transition. Simplex can still
exchange timeout votes and write consensus journals during idle periods.

After 8,192 views without a new parent, the proposer can finalize a
maintenance revision even when no requests are pending. Simplex uses the
finalized view to prune its voting journal. A new parent resets the gap.
This is a local proposal rule. The same quorum must certify the revision,
and clients can verify it like any other revision. Elapsed time depends on
the consensus timeouts and leader schedule. Without a quorum, finality and
the pruning floor can both stall. See the
[storage test](post-quantum-measurements.md#repeated-wake-ups-and-disk-usage).

A native client with a stale head calls `HeaderChain::refresh_head` with
the finalized height, its independently trusted current epoch, the certified
holder for a home, and validator transports. Use the validator endpoints,
not repeated connections to one gateway. The client authenticates the block,
then sends `vera_witnessHead` a height and a random 32-byte challenge.
Each validator signs only its own certified tip. The signed digest binds the
checkpoint commitment, block identifier and nonce. Three distinct valid
signatures suffice in a four-voter committee. For a home only the certified
holder counts. The freshness interval starts when the challenge is issued.
Reading the same certificate again cannot extend it. Retry from a newer
verified height if the deployment advanced while responses were in flight.

For an embedded home, use `HeaderChain::refresh_local_home` with a followed
schedule. A backup relays the nonce on its authenticated term connection.
The holder checks its authority and certified tip. The backup checks the
responding peer, term and challenge, and the client verifies the holder's
signature. An offline holder cannot renew an expired decision.

The integration build of DefraDB enables this for embedded active devices
and backups without an external RPC listener. Keep heartbeats for header-only
clients. See [latency after idle](post-quantum-measurements.md#does-the-first-write-delay-recur)
before tuning the leader timeout. The longer timeout is experimental.

Run the local four-validator regression with a matching daemon:

```sh
cargo build --locked -p verad
VERAD_BINARY="$PWD/target/debug/verad" cargo test --locked -p vera-e2e \
  --features post-quantum --test pq_dissemination_load idle_quorum \
  -- --exact --ignored --nocapture
```
