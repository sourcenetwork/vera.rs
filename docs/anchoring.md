# Anchored deployments and policy snapshots

One deployment (the *anchoring* deployment, S) keeps an ordered, authenticated
record of other deployments (D): each D's finalized revisions as one chain,
the device switches its operators or devices certified, and the forks its
key produced.
D's owner captures one of its policies at a revision, anchors that revision in
S, and hands out the result as a snapshot. Anyone may hold and relay a
snapshot. A reader that trusts only S's finality (its consensus key, or its
ML-DSA-65 committees) verifies it and answers access questions from it while
D is offline. Either of S and D may finalize with BLS or with ML-DSA-65
([post-quantum.md](post-quantum.md)), as a committee or as a home.

A snapshot is as good as its anchor: it shows the policy at the anchored
revision, and nothing later. A reader learns that D changed the policy only by
learning of a newer anchor, and that a device switch voided the anchored
revision only by reading D's terms.

## Identity and registration

S names a deployment that finalizes with BLS by its consensus key, the group
key every one of its finalization certificates verifies against. Resharing
keeps the key, so one key covers every epoch and S follows no epoch changes.
A deployment that finalizes with ML-DSA-65 from genesis, such as a home, has
no such key; S names it by its genesis block and the commitment of its first
committee record, neither of which ever changes:

```
deployment = SHA-256("vera/anchor/deployment/v1\0" || canonical consensus key)
deployment = SHA-256("vera/anchor/deployment/v2\0" || genesis_id || commitment of the epoch-0 record)
```

A BLS deployment that later activates ML-DSA-65 keeps its key-derived
identifier.

S's operators register a deployment before anything of it is anchored, with an
[administrative request](consensus-membership.md#operator-keys) carrying
`RegisterDeployment`:

| Field | Meaning |
|---|---|
| `consensus_key` | D's consensus key, 96 bytes in lowercase hexadecimal; absent for a deployment that finalizes with ML-DSA-65 from genesis |
| `finality` | For a deployment that finalizes with ML-DSA-65: `epoch_length`, the blocks per epoch of D's genesis, and `checkpoint`, the committee record of D's first ML-DSA epoch (Borsh `PublishedCheckpoint`, lowercase hexadecimal): a home's genesis record, or the activation record D published under BLS. For a home also `creator`, the device its genesis registry names (32 bytes, lowercase hexadecimal), which holds term 0 and must be listed in that record; absent otherwise |
| `genesis_id` | Identifier of D's genesis block, which D's term certificates name |
| `operators` | D's operator policy, which approves D's term certificates |
| `devices` | Transport keys of D's devices, a majority of which approves a term certificate: valid Ed25519 keys, ascending, without duplicates, at most 16; may be empty, and must be for a home, whose devices are its committee records' |

The registration is stored as JSON at `"anchor-deployment/v2/" ||
hex(deployment)` in S's identity (`vera`) partition, with the block time it was
first registered at and the term certified last.
`VeraClient::read_registered_deployment` reads it with proof. S does not prove
the fields against each other: its operators' approval is the authority for
them. Registering the same key again replaces the operator policy and the
devices, which is how S learns that D rotated its operators or changed its
devices; another genesis block for a registered key is refused, and so are
devices that are not valid keys in ascending order. A registration needs a key
or a `finality`; a first record above epoch 0 needs the key that finalizes the
epochs before it. Registering a key again may add `finality` once, when D
activates ML-DSA-65; it may not change or drop it. The record's genesis block
must be the registered one, and a home's record lists at most 16 keys.
`HomeTrustRoot::anchor_registration(operators)` builds a home's
registration (no key, no devices, the committee of epoch 0) and the
identifier its anchors carry.

### Committees

S verifies an anchor of an ML-DSA-65 deployment under the committee of the
anchored block's epoch, so it follows D's committees from the registered
record on. Each epoch's record is shown by evidence that the committee before
it certified it, the same evidence a reader of D verifies
(`vera_getMldsa65CommitteeEvidence`, `vera_permission::mldsa65::verify_mldsa65_successor`):

```solidity
function advanceCommittee(bytes32 deployment, bytes[] successors) external returns (uint64 epoch);
event CommitteeAdvanced(bytes32 indexed deployment, uint64 epoch);
```

Each element of `successors` is the JSON `RecordResponse` D serves for the
record of one epoch: the record (or the 32-byte digest of an unchanged
committee) proven at the last block of the epoch before, certified by that
epoch's committee. S takes them in order: evidence of an epoch S already holds
is skipped, so two submitters advancing at once both succeed; evidence of an
epoch past the next one is refused with `not_found`, and evidence that does
not verify under the committee S holds with `invalid_proof`. A home's
committee that differs from the one before is admitted only when the holder
of the certifying block's term signed that block: the registration's
`creator` in term 0, and the holder a term S recorded names later. A block
of a term S has not recorded, or placed against a recorded cut, certifies
nothing; an unchanged committee is taken from any listed device; a successor
that changes the scheme is refused. An anchor of term 0 is likewise the
creator's. The call returns the latest epoch S holds afterwards.

A dedicated call, rather than successors carried by each anchor, keeps an
anchor's size and price that of one certificate, and lets anyone with a grant
bring S up to date once for every later anchor. A call carries 1 to 8 records
(`MAX_COMMITTEE_STEPS`) in at most 1 MiB of calldata.

S stores a committee record at `"anchor-committee/v1/" || hex(deployment) ||
"/" || epoch` (16 hexadecimal digits) only at an epoch where the committee
changed; an unchanged epoch moves the registration's `known_epoch` and writes
nothing else. `VeraModule::committee_at` reads the record at or below an
epoch. An anchor, fork report or term change whose epoch S does not hold yet
is refused with `not_found`; advancing first and submitting again succeeds.

### Submitters

Anchors, fork reports and term changes are native requests, and S's operators
decide which signers may send them. `SetAnchorSubmitter` grants one native
signer (the `did:key` of its BLS key: D's owner, a device, or a relay) the
right to submit for one registered deployment, `quota` times a day;
`RevokeAnchorSubmitter` removes it. The grant is JSON at
`"anchor-submitter/v1/" || hex(deployment) || "/" || did`, with the day (days
since the Unix epoch by S's block time) and the submissions counted on it.

- A node admits an anchor request to its pool only when committed state holds
  a grant of the signer for the deployment the request names, with quota left
  today by the node's clock after the signer's anchor requests for that
  deployment already in the pool are counted. Other requests are refused with
  the reason, and a pending one is dropped when its grant goes.
- Execution checks the same against block time and counts the submission,
  whether it is then recorded or refused: a refusal rolls the module back, and
  the executor counts it afterwards. A signer without a grant is refused with
  `unauthorized`, one past its quota with `work_limit_exceeded`, and a
  deployment that is not registered with `not_found`.
- Every submission has a price fixed by its arguments alone, and one refused
  after its arguments decoded costs the same, whichever check refused it: a
  refusal for the registration, the grant or the quota comes before the
  artifacts are verified, and costs the same so that no refusal is a cheaper
  probe. A term change, and an anchor or fork report with a BLS certificate,
  costs 250,000 gas; an ML-DSA-65 certificate adds 10,000 per signature it
  carries (`anchor_price`). `advanceCommittee` costs 100,000 per record plus
  10,000 per signature of its certificate, at least 250,000. A request whose
  price exceeds the 1,000,000 gas of a native request fails with
  `out_of_gas` and is charged in full.

## Anchors

An anchor is a native request to the anchor module at `0x0814`:

```solidity
function anchorRevision(
    bytes32 deployment, bytes block, bytes[] descendants,
    bytes finalization, bytes epochMaterial, bytes ancestryProof
) external returns (bytes record);
event RevisionAnchored(bytes32 indexed deployment, uint64 sequence, uint64 order, uint64 height, bytes32 blockHash);
```

The byte fields are those of D's `LightBlock` for the revision, decoded from
hex (`LightBlock::artifacts`), and `ancestryProof` is the encoding of an
`AncestryProof` that the tip of D's chain of anchors is an ancestor of the
revision; it is empty for D's first anchor. D's node gives the proof
(`vera_getAncestryProof`, `VeraClient::anchor_proof`). What is recorded rests
on D's certificate, not on the signer. S's executor verifies the submission
and `VeraModule::record_anchor` records it:

1. The artifacts together are at most 256 KiB (`MAX_ANCHOR_ARTIFACT_BYTES`).
2. The block, any descendants and the certificate verify exactly as a light
   block is verified: a threshold certificate against the registered key
   (`vera_domain::verify_finalized_artifacts`; every validator of S checks the
   pairing), and an ML-DSA-65 certificate against the committee S holds for
   the epoch the certified block states, under the same epoch check a reader
   of D applies. Below D's activation epoch the key verifies it.
3. The block's height is above the tip. Resubmitting the latest anchored block
   succeeds without changing anything or emitting an event.
4. The block is in the term certified last (see [terms](#terms)): 0 until a
   term of D is certified and recorded.
5. The proof shows that the tip is the block's ancestor at the tip's height
   (`Block::has_ancestor`, against the ancestry the block itself carries; see
   [receipt-commitments.md](receipt-commitments.md#ancestry)). The tip is the
   latest anchor recorded in the current term, or else that term's cut. The
   first anchor of a deployment in term 0 has no tip and starts the chain.
6. For a home, if a term of D is recorded, the device key that signed the
   certificate belongs to the holder of the block's term: the term's `holder`
   is the device's transport key, which is its identity in the committee
   record. A certificate by any other listed device is refused with
   `invalid_proof`; before any term is recorded, every listed device counts.
7. S stores the new record, numbered one above D's previous anchor
   (`sequence`) and one above the previous anchor S recorded of any
   deployment (`order`).

Steps 1, 2 and the proof check of step 5 run in `vera-executor`, which holds
the consensus types; the module receives the verified block's fields and the
ancestor the proof established as a `VerifiedRevision`. `vera-modules` keeps
no Commonware dependency, so clients that encode module calls do not build
the consensus stack.

A refused anchor has a failed receipt from module `anchor` (code 5):

| Kind | When |
|---|---|
| `invalid_proof` | The revision is not finalized under the registered key or the committee of its epoch, or a home's device that signed it does not hold its term |
| `not_found` | S does not hold the committee of the revision's epoch yet |
| `not_newer` (20) | It is not above the tip, or it is above the cut in a term below the certified one |
| `not_descendant` (21) | It is above the tip and not shown to descend from it |
| `unauthorized` | It is in a term above the certified one, or the signer has no grant |
| `not_found`, `work_limit_exceeded` | The deployment is not registered; the signer's quota is used |
| `argument_out_of_bounds` | The artifacts are oversized |

### The records

The latest anchor is a constant-size JSON value at `"anchor/v2/" ||
hex(deployment)`:

| Field | Meaning |
|---|---|
| `deployment` | The identifier above |
| `consensus_key` | D's canonical consensus key; absent for a deployment without one |
| `certified_by` | How the anchored block was certified: `{"scheme": "threshold"}`, `{"scheme": "committee", "epoch", "committee"}` with the committee record's commitment, or `{"scheme": "home", "epoch", "committee", "device"}` with the transport key of the device that signed |
| `sequence` | How many anchors D has; 1 for the first |
| `order` | How many anchors S has recorded, of every deployment; 1 for the first |
| `height`, `block_hash`, `term`, `timestamp` | The anchored block |
| `module_state_root` | The anchored block's native module root |
| `anchored_at` | Height of S's revision that recorded it |

`AnchorRecord::decode` refuses a record that does not name the deployment its
key belongs to, whose key is not 96 bytes long, whose `sequence` or `order` is
0, or that is threshold-certified without a key; a reader decodes the key
itself when it verifies a revision against it. `vera_getCurrentRecordProof`
returns the record, or its absence, with S's light block, and
`VeraClient::read_latest_anchor(deployment, minimum, s_key)` verifies it.

Every anchor also stays in D's history, the same fields without the key
(`certified_by` included, so the history says which device signed each), at
`"anchor/v2/" || hex(deployment) || "/" || sequence` with the sequence as 16
lowercase hexadecimal digits, so the entries of a deployment are adjacent and
in order. `VeraClient::read_anchor_history(deployment, from, limit, minimum,
s_key)` reads up to 128 consecutive entries as one certified prefix page and
returns the sequence the next page starts at; the page's proof shows no entry
between them. This is how a reader that trusts only S's key walks the versions
of D's policies in order and dates each by S's revision (`anchored_at`).

S counts the anchors it records at `"anchor-order/v1"`, eight big-endian
bytes, absent before the first anchor; `VeraModule::anchors_recorded` reads
it. Recording an anchor writes the count in the same module update as the
record and the history entry, so a refused anchor, whose module changes are
rolled back, takes no number, and neither does a resubmission of the latest
anchor, a term or a fork report. Numbers are never reused or rewritten.

History is never pruned. An entry is about 0.5 KiB of key and value in S's
identity partition, and, like every native record, in the memory of every node
of S. A million anchors are about 0.5 GiB; the submitters' quotas bound the
rate at which they accrue.

### One chain per deployment

Within a term every anchor descends from the one before, so a deployment's
anchors are blocks of one history in increasing height, and S's revisions
order them in time. A new term continues the chain from its cut.

Anchors of different deployments are ordered by `order`: S executes the
requests of a block in one order, and each anchor recorded takes the next
number, so two anchors in one block of S are never tied and every reader
that verified both against S's key compares them the same way
(`VerifiedSnapshot::anchored_before`). Within one deployment `order` rises
with `sequence`. The order is that of S's records, not of D's: an anchor
with the lower number may be of a revision its deployment made later,
because each deployment decides when to anchor. A term that supersedes
anchors leaves their numbers, and the anchors after it continue the count.

The proof is checked against the ancestry the anchored block commits to, and
that block is certified by D's key. A deployment whose validators follow the
protocol cannot produce a certified block with a false ancestry: every voter
recomputes it from the parent. A holder of a single-validator deployment's
key who signs arbitrary blocks can claim any ancestry; what S guarantees then
is that each anchored block *commits* to every earlier anchor of its term, so
the anchors remain one chain of commitments, and the honest history, which
does not contain the forged block, is refused from then on and shows up as a
fork. D's operators or devices end that with a term certificate whose cut is
below the forged anchor.

The first anchor is not proven against the registered genesis block. A proof
of the genesis block needs every record since it, which a device that prunes
history no longer has. The registration is what binds the key to the genesis
block.

## Terms

A `TermCertificate` moves D's active role to another device and names the cut,
the block the new term builds on; blocks above it in a lower term are void
([active-term.md](active-term.md)). S takes no block's term at face value:

```solidity
function changeTerm(bytes32 deployment, bytes certificate) external returns (bytes record);
event TermChanged(bytes32 indexed deployment, uint64 term, uint64 cutHeight, bytes32 cutBlock, uint64 sequence);
```

`certificate` is the JSON certificate, at most 32 KiB. The executor verifies
it with `vera_permission::verify_term_certificate` against the registered
genesis block and a `TermPolicy` of the registered operator policy and
devices (`TermDevices::Registered`), and `VeraModule::record_term` records it
when its term is above the one recorded last. A home's devices are not
registered: they are the keys of the committee record of the cut's epoch, the
one list S verifies the home's certificates with, so a device the home
admitted counts from the epoch it took effect and S follows it by
`advanceCommittee`. A certificate is approved by
the registered operators or by a majority of the registered devices,
`n / 2 + 1` of `n` and never fewer than two, for a holder that is one of
them ([active-term.md](active-term.md#who-signs)). A certificate with fewer
device approvals is refused with `invalid_proof` and charged in full, as any
refusal. Every registered device counts at any cut and toward the majority: S holds D's devices as its operators stated them, not D's device
records, so it does not judge a device against the cut. A registration
without devices leaves only operator-approved certificates. A certificate
that does not verify is refused with `invalid_proof`, a term that is not
newer with `not_newer`. Terms may skip numbers: S holds only the certificates
it was given.

The record is JSON at `"anchor-term/v1/" || hex(deployment) || "/" || term`
(16 hexadecimal digits):

| Field | Meaning |
|---|---|
| `deployment`, `term`, `holder` | The term and the device active in it |
| `cut_height`, `cut_block` | The block the term builds on |
| `sequence` | Sequence of D's latest anchor when the term was recorded; 0 without one |
| `recorded_at` | Height of S's revision that recorded it |

From then on:

- An anchor above the cut must carry the term. A block of a later term is
  refused until its certificate is recorded, so whoever holds D's key cannot
  shut out lower-term anchors by minting a high-term block.
- The tip is the cut, so the term's first anchor proves the cut is its
  ancestor, and anchors at or below the cut are refused. S does not check
  that the cut descends from the anchors below it: the certificate's
  approvers certified the cut, and a device that took over may hold no
  history from before it.
  Linearity is proven within each term and certified across a switch.
- Anchors recorded before the term that the cut does not keep are superseded:
  those above the cut, and one at the cut's height that is another block
  (`TermRecord::supersedes`). Their entries stay in the history, and the
  latest anchor record is not rewritten; a reader derives which are void from
  the term records.

`VeraClient::submit_term_change` submits a certificate.
`read_anchor_terms(deployment, from, limit, minimum, s_key)` reads up to 128
consecutive terms from term `from` as one certified prefix page and returns
the term the next page starts at, like `read_anchor_history`, and
`read_anchor_terms_above(deployment, term, minimum, s_key)` reads every term
above `term` page by page. Term records never change once recorded, so pages
read at increasing revisions together hold every term up to the last one.
`read_anchor_lineage` returns the latest anchor with the term certified last,
whose `Lineage::tip` is what the next anchor must descend from. It reads three
records with proof however many terms there are: the registration, whose
`term` names the term certified last, that term's record and the latest
anchor.

A device that cannot prove the tip, because its history starts above it or
more than 65,536 revisions past it, continues the chain by renewing its term:
a certificate naming the device itself with a cut it holds
([active-term.md](active-term.md)).

## Forks

A single-validator deployment whose key runs on two devices can finalize two
histories. Only one of them extends the tip. A block of the other is refused
as an anchor, and anyone with a grant can record it as evidence:

```solidity
function reportFork(
    bytes32 deployment, bytes block, bytes[] descendants,
    bytes finalization, bytes epochMaterial, bytes32 ancestor, bytes ancestryProof
) external returns (bytes record);
event ForkReported(bytes32 indexed deployment, uint64 sequence, bytes32 anchoredBlock, uint64 height, bytes32 blockHash);
```

The block must be finalized as an anchor is (under the registered key or the
committee of its epoch) and conflict with the
tip: either it is another block at the tip's height, or it lies above it and
`ancestryProof` shows that its ancestor at that height is `ancestor`, a block
other than the tip. A block below the tip, a block that descends from it, a
block without the proof, and a block the certified term voids are refused with
`invalid_proof`; a block of a term above the certified one with
`unauthorized`, as an anchor is, until that term's certificate is recorded and
says whether the block is a switch of the active device or a fork; a
deployment without a tip with `not_found`; a block already recorded with
`already_exists`. A refused anchor leaves no state behind, which
is why the evidence is its own call.

The record is JSON at `"anchor-fork/v1/" || hex(deployment) || "/" ||
hex(blockHash)`:

| Field | Meaning |
|---|---|
| `deployment` | The deployment's identifier |
| `sequence` | Sequence of D's latest anchor when the fork was reported |
| `anchored_height`, `anchored_block` | The tip the block conflicts with |
| `height`, `block_hash`, `term` | The conflicting block |
| `ancestor` | The conflicting block's ancestor at the tip's height; the block itself at that height |
| `reported_at` | Height of S's revision that recorded it |
| `certified_by` | How the conflicting block was certified, as in an anchor record |

`VeraClient::report_fork`, called on the device that holds the other history,
builds the report, and `VeraClient::read_forks(deployment, from, limit,
minimum, s_key)` reads up to 128 forks of a deployment, ordered by the
conflicting block's identifier from `from` (zero for the first page), as one
certified prefix page with the identifier the next page starts at, so a reader
that trusts only S's key learns that D's key finalized two histories and which
blocks they are. A fork record does not move the tip or stop later anchors.

## Snapshots

`vera_getCurrentPolicySnapshot(policy, minimum_height)` returns a
`PolicySnapshotResponse`: the current finalized revision as a light block and,
captured under the four partition read locks at that revision:

- the policy record (`policy/objs/<policy>`) or its absence, and
- complete-prefix proofs of the three ACP prefixes the evaluator reads for the
  policy: its relationships (`relationship/v5/<policy>/`), relationship indexes
  (`relation_state/<policy>/`) and object incarnations
  (`object_state/<policy>/`).

The prefixes share one budget of 4,096 records and 1 MiB of keys and values,
and the proofs 4 MiB; a larger policy is refused with the request limit error.
The policy identifier is a 64-character lowercase hex string. The record carries
its creator's nonce and creation hash, and verification checks that the
identifier derives from them and the record's owner
([policy-ids.md](policy-ids.md)), so a snapshot shows who created the policy.

An `AnchoredSnapshot` (in `vera-client`) is that response plus the anchor's
evidence from S:

```json
{"policy": "<id>", "revision": <D's LightBlock>, "proof": <PolicySnapshotProof>, "anchor": <S's RecordResponse>}
```

It is self-contained JSON, at most `ANCHORED_SNAPSHOT_BYTES`. D's revision is
held to the anchor limit of 256 KiB, the policy evidence to 4 MiB, and the
anchor evidence to S's record-response limit, which includes S's whole block.

### Publishing

`VeraClient::publish_policy_snapshot`, called on D with a client of S:

1. captures the policy at D's current revision and verifies it against D's
   finality; if the revision's epoch is past the latest committee S holds of
   D, advances S's committees to it first (`advance_anchored_committee`);
2. reads where D's anchors stand in S and asks D's node for the proof that the
   tip is an ancestor of the captured revision;
3. anchors that revision in S and waits for the certified receipt;
4. reads the latest anchor from S at or after the receipt's revision;
5. assembles and verifies the snapshot.

D's node builds the proof from retained history, so a deployment that prunes
history publishes as long as it still holds the tip's revision and at most
65,536 revisions lie between the two. A refusal of step 3
(`AnchoringError::Refused`) with `not_newer` means another anchor at or above
that revision landed first, and publishing again captures and anchors a newer
revision; with `not_descendant` it means the tip belongs to another device's
history; with `unauthorized` that S holds no certificate of the device's term,
or no grant of the submitter. An anchor that lands between steps 3 and 4 makes
step 5 fail with `NotAnchored`, and publishing again succeeds.

## Verification

`AnchoredSnapshot::verify(deployment, policy, s_trust, minimum_anchor_revision)`
needs no contact with D or S. `s_trust` is S's consensus key or a verifier of
S's ML-DSA-65 committees (`Mldsa65EpochTrust`, `Mldsa65TransitionTrust`):

1. The anchor evidence verifies against S's key at a revision at or above the
   caller's minimum, and its record is D's latest anchor at that revision.
2. D's block has the anchored height, block identifier and module root. For a
   threshold-certified anchor, D's light block also verifies against the
   consensus key in the anchor record. For an ML-DSA-65 anchor the reader
   holds no committee of D: S verified the certificate under the committee of
   its epoch, and the anchor names the block by its identifier, so the reader
   decodes D's block and compares it.
3. The policy record and the three complete prefixes verify against that
   module root.

`VerifiedSnapshot` carries the anchor (with its `sequence` and `order`), the
height and time of S's revision it was read at, and the policy state.
`VerifiedSnapshot::check(request)` evaluates an access request with the shared
ACP evaluator, the same one current permission evidence replays; a read outside
the snapshot is an error, never a denial.

### Freshness

A verified snapshot says what the policy was at the anchored revision and that
S held that revision as D's latest anchor at S's stated revision. A reader:

- keeps the highest anchor `sequence` it has verified for D, and refuses a
  snapshot below it: `VerifiedSnapshot::ensure_current(&latest)` returns
  `Stale` when `latest` is newer, and `Conflict` if S ever shows two records
  with one sequence that differ in block or `order`;
- reads D's terms above the snapshot anchor's own term
  (`read_anchor_terms_above(deployment, anchor.term, ...)`; a term at or
  below it was recorded before the anchor and cannot void it) and refuses a
  snapshot whose anchor one of them voided:
  `VerifiedSnapshot::ensure_kept(&terms)` returns `Superseded` with the term.
  The latest anchor record itself can be a superseded one until the new term's
  first anchor lands, so a reader checks both;
- asks S for the latest anchor and the terms (`read_latest_anchor`,
  `read_anchor_terms_above`) whenever it is online, with its last-seen S height as
  the minimum;
- decides how old an anchor it accepts offline, from the anchor's `timestamp`
  and the S revision's timestamp.

`order` tells which of two anchors S recorded first, not whether either is
current: a reader that compares snapshots of two deployments checks each
for freshness as above.

Offline, a reader cannot know whether D has anchored since, whether D revoked
something without anchoring, whether D switched devices, or whether D's key is
also running elsewhere. A snapshot never reflects changes D has not anchored.

## RPC and client calls

| Call | Where | Purpose |
|---|---|---|
| `vera_sendNativeTx` to `0x0812` / `native_apply_administration` | S | Register a deployment; grant or revoke a submitter |
| `read_registered_deployment`, `read_anchor_submitter` | S | Registration and grant with proof |
| `vera_getCurrentPolicySnapshot` / `capture_policy_snapshot` | D | Policy state at the current revision |
| `vera_getAncestryProof` / `ancestry_proof`, `anchor_proof` | D | Proof that the tip is an ancestor |
| `vera_getMldsa65CommitteeEvidence` / `committee_evidence` | D | Evidence of an epoch's committee record |
| `vera_sendNativeTx` to `0x0814` / `advance_anchored_committee` | S | Follow D's committees |
| `vera_sendNativeTx` to `0x0814` / `submit_anchor`, `await_anchor` | S | Anchor a revision |
| `vera_sendNativeTx` to `0x0814` / `submit_term_change` | S | Record a certified term |
| `vera_sendNativeTx` to `0x0814` / `report_fork` | D and S | Record a fork |
| `vera_getCurrentRecordProof` / `read_latest_anchor` | S | Latest anchor with proof |
| `vera_getCurrentPrefixPageProof` / `read_anchor_history` | S | A page of anchors in order |
| `vera_getCurrentPrefixPageProof` / `read_anchor_terms`, `read_anchor_terms_above`, `read_forks` | S | Pages of terms and forks with proof |
| `vera_getCurrentRecordProof` / `read_anchor_lineage` | S | Tip: registration, certified term and latest anchor with proof |
| `publish_policy_snapshot` | D and S | The five steps above |
| `AnchoredSnapshot::decode`, `verify`; `VerifiedSnapshot::check`, `ensure_current`, `ensure_kept` | Anywhere | Relay, verify and evaluate |

## What changed in consensus

Blocks carry their ancestry, which raised the block format to 2
([receipt-commitments.md](receipt-commitments.md#format-versions)): a
deployment and the deployment that anchors it run releases of the same block
format, because S decodes D's block. Anchor, history, term, fork, registration
and submitter records and the anchor count live in the existing identity
partition under their own keys, so the module state root, the four native log targets and the
receipt commitment keep their structure. Administrative requests gained three
commands. Receipts can name refusal module code 5 and refusal kinds 20 and 21;
both are committed through the receipt commitment, so every validator must run
a release that knows them.

## Limits

- A key holder that signs arbitrary blocks can forge an ancestry (see above);
  S then holds a chain of commitments and the honest history is a fork until
  D's operators or devices certify a term below the forged anchor.
- Continuity across a term change rests on the approvals of its certificate,
  and the binding of a key to its genesis block, operator policy and devices
  on the approval of S's operators, not on proofs.
- A proof needs D's records from the tip on. A device whose history floor is
  above the tip, or more than 65,536 revisions past it, renews its term to go
  on.
- S learns a rotation of D's operators and a change of D's devices from S's
  own operators, by a registration, not from D's anchored state. Until then a
  device D removed still counts for S, and one D admitted does not.
- S decodes one block format. Accepting an older or newer format of D would
  be a second decoder in `vera_domain::light_block::decode_block`, selected by
  the block's first byte; nothing activates a format in protocol.
- `order` orders S's records of anchors. It says nothing of when D made the
  anchored revisions, nor of anchors other deployments hold of the same
  deployments.
- History, terms and forks are never pruned (see above for the size). Every
  read of them is a page or a single record, so no read stops working as they
  grow.
- The anchor evidence carries S's whole block, so a snapshot is as large as S's
  block at the revision it was read at.
- Only one policy per snapshot, at most 4,096 records.
- An ML-DSA-65 committee whose certificate carries more than 75 signatures
  prices an anchor above the gas of one native request, so it cannot be
  anchored; a committee record whose evidence exceeds 1 MiB or that gas cannot
  be advanced.
- A snapshot of an ML-DSA-65 anchor is as good as S's verification: the
  reader checks D's block against the identifier S recorded, not D's
  certificate.
- A snapshot is not imported into the reader's own deployment.
