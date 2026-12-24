# Terms and the active device

A home is one logical validator. Every device of the account votes under an
ML-DSA-65 voter key it generated itself, and a finality signature by any
device key the epoch's committee lists verifies
([home committees](post-quantum.md#home-committees)). One device is active
at a time: the creator in term 0, and later the device a term certificate
names. The term tells the blocks of one active device apart from those of
the device that replaced it, and no key moves between devices.

## The term in a block

A block carries `term`, a 64-bit number, encoded after its timestamp. The
block identifier covers it, and so does the finalization certificate, which
signs that identifier. A deployment starts in term 0. `GossipHeader::term`
repeats the value for header subscribers.

A term never decreases along a chain: a block whose term is lower than its
parent's is invalid. `vera_domain::term_extends` is the rule.

- A proposer builds in the term it holds and builds nothing on a parent of a
  later term.
- A node refuses to vote for a candidate of a lower term than its parent.
- A finalized block is replayed without its parent, which may already be
  pruned or lie behind a snapshot. The node compares it with the finalized
  block it processed just before, when that is the block's parent. A certified
  block that fails the rule is not applied: Commonware's stateful actor panics
  on a finalized block its application refuses, which stops the node, exactly
  as for a certified block that does not reproduce its committed state.

Every block of a deployment that never switches its active device is in
term 0, and the rule never fails.

## The term certificate

A `TermCertificate` records a switch of the active device. It changes no key:
the new holder signs under its own voter key, which the epoch's committee
already lists. It is what tells a client, or another device, which chain to
follow when two devices finalized blocks at the same height.

```json
{
  "change": {
    "genesis_id": "0x<genesis block identifier>",
    "term": 1,
    "holder": "0x<transport key of the device active in the term>",
    "cut": {"height": 120, "block": "0x<identifier of the block the term builds on>"}
  },
  "approvals": [{"signer": 0, "signature": "0x<64 bytes>"}]
}
```

A certificate carries `approvals`, by operators, or `devices`, by the
account's devices; see [Who signs](#who-signs).

`cut` is the last block of the term before. Blocks above it in a lower term
are void, whoever certified them.

### Who signs

A term change is approved in exactly one of two ways, and a certificate
carries the approvals of one: `devices` or `approvals`. A certificate that
carries both does not verify (`TermError::Mixed`).

**Devices.** A majority of the account's devices approves the change: of
the `n` devices that count at the cut, `n / 2 + 1`, and never fewer than two
(`vera_domain::term_device_quorum`). With one device listed no device
certificate can be formed, and the account key approves; with two, both
approve; with three, two; with four, three; with sixteen, nine. An approval
names a device by its transport key (`DeviceKey`, Ed25519), the key a
certificate names the holder by, and carries that key's strict Ed25519
signature with the 32 bytes of `TermChange::device_digest` as the message:

```
SHA-256("vera/term/device/v1\0" || genesis_id || term || holder || cut.height || cut.block)
```

with both integers as 8 bytes, big-endian.

```json
{
  "change": {"genesis_id": "0x..", "term": 1, "holder": "0x..", "cut": {"height": 120, "block": "0x.."}},
  "devices": [
    {"device": "0x<32 bytes>", "signature": "0x<64 bytes>"},
    {"device": "0x<32 bytes>", "signature": "0x<64 bytes>"}
  ]
}
```

- A certificate lists at least the majority and at most
  `MAX_TERM_DEVICE_APPROVALS` (16) approvals, in strictly ascending `device`
  order, so a device counts once. Anything else is refused with
  `TermError::Devices { required }`, which names the majority. More
  approvals than the majority are accepted.
- Every listed approval must be by a device that counts for the certificate
  and must verify, not only as many as the majority (`TermError::Device`).
- The holder must itself be a device that counts (`TermError::Holder`): the
  devices cannot hand the role to a device the account key never admitted.

The majority is what makes a device certificate exclusive. A device approves
one change per term ([Approving a change](#approving-a-change)), and two
disjoint groups of devices cannot both hold a majority of one list, so the
devices certify at most one change of a term, as a Raft election elects at
most one leader of a term. Two groups of devices cut off from each other
cannot each take the deployment over: only the side holding a majority, or
the account key, moves the role. The account key remains the override in
every case: lost devices, a home left with one device, and contests, after
a [hybrid term](#hybrid-term-certificates) as before one.

Which devices count, and so how many make a majority, is decided by the
deployment's device list at the cut; see
[The device list that judges a certificate](#the-device-list-that-judges-a-certificate).
A device removed at or below the cut neither approves nor counts toward the
majority. The device that holds the term is not removed while it holds it:
`RemoveDevice` naming the device that proposed the block is refused
(`DeviceError::TermHolder`), so a home is never left with a holder whose
voter key its next committee drops. The term moves first, by a majority of
the devices or by the account key, and the former holder is removed then.

A device signs with its transport key because it has exactly one, and the
device's record in state is then the key alone. A separate approval key would
protect nothing: a device that can be made to sign with it also holds its
voter key, which the committee lists. The transport key
otherwise signs Commonware's p2p handshake and the device's
[announcement of its address](#finding-the-active-device), each under a
namespace, so neither is a bare 32-byte message.

**Operators.** The deployment's operator policy, which is the account's
administrative policy (the account key), approves the change as it approves
an administrative request. Each approval names an operator by its index in
the policy and carries that key's signature of `TermChange::signing_digest`:

```
SHA-256("vera/term/v1\0" || genesis_id || term || holder || cut.height || cut.block)
```

with both integers as 8 bytes, big-endian. The signature encoding is the one
[operator keys](consensus-membership.md#operator-keys) use for administrative
approvals: ECDSA keys sign the digest as the prehash with low `s`, and Ed25519
keys sign the 32 digest bytes as the message. A P-256 operator may approve
with a passkey assertion of the digest instead, carried in the approval's
`webauthn` member in `0x` hexadecimal:

```json
{"signer": 0, "signature": "0x<64 bytes>",
 "webauthn": {"authenticator_data": "0x<37 bytes>", "client_data_json": "0x<the exact bytes>"}}
```

[passkeys.md](passkeys.md) gives the rules and what such an approval does not
prove; in particular the credential must be dedicated to these approvals.

An operator-approved certificate lists at least the policy's threshold of
approvals, in ascending signer order, each of which verifies; an approval
that does not verify fails the certificate even when enough others do.

The two digests cover the same fields in the same order under different
namespaces. A device approval is therefore never an operator approval, nor
the reverse, even when one Ed25519 key is a device's transport key and an
operator key. Administrative requests take operator approvals only: a device
key carries no weight in them.

Devices approve the switches they can witness, without the user: an announced
handover, signed by the device that hands over, its successor and as many
other devices as the majority needs, and a takeover by a backup that enough
other backups approve. The account key approves what the devices cannot:

- a takeover in a home with a single listed device, or where the devices
  that remain reachable are not a majority of the list;
- a takeover by a backup that state does not list, which devices cannot
  name as holder (a handover names a listed successor whoever approves it);
- a [contest](#settling-a-contest) between two devices that both validate.

The account-key path asks the user once: with an administrative policy of one
key, a single passkey assertion or signature approves the change.

The certificate carries neither the operator policy nor the device list. The
node holds no operator key. It signs a device approval when its host asks
(`EmbeddedNode::approve_term`) and assembles no certificate: the host
collects the approvals: `EmbeddedNode::term_approvals_required(&change)`
says how many, as the node verifies them, so a host does not compute the
rule. `vera_client::term::device_term_approval(seed,
change)` signs a device approval from the 32-byte seed of a transport key
the host holds (`DeviceApproval::sign`), and `TermCertificate::by_devices`
puts approvals in device order. `approve_term`, `external_term_approval`,
`external_der_term_approval` and `webauthn_term_approval` in
`vera_client::term` build operator approvals for
`TermCertificate::by_operators`.

### Verifying one

A certificate verifies when it names the verifier's deployment, starts a
term above 0, and is approved in one of the two ways above.

- `TermCertificate::verify` in `vera-domain` checks the structure. For
  operator approvals it takes the policy's threshold and size and calls back
  for each approval, with its signature and any passkey assertion. For device
  approvals it takes how many devices count at the cut, requires a majority
  of them, verifies each Ed25519 signature itself and calls back to ask
  whether a device, an approver or the holder, counts.
- `vera_permission::verify_term_certificate` checks a certificate against a
  `TermPolicy`: the `OperatorPolicy` and the devices, as `TermDevices`.
  `TermDevices::Listed` is the device list of the deployment's own state
  (`DeviceSet`) with the term of the block of the revision it was read at
  and whether every listed device held a transport key there
  (`hybrid_only`, from `DeviceRecords::hybrid_only`);
  `TermDevices::Registered` is the device keys an anchoring deployment
  registered. `TermDevices::counting` and `TermDevices::required` give the
  number of devices that count for a certificate and the majority it needs;
  `DeviceSet::counting` counts them in a device list.
  `vera_permission::approves_term` checks one operator approval.
  The node, the executor and the client verify through them. A certificate
  whose JSON encoding exceeds `MAX_TERM_CERTIFICATE_BYTES` (32 KiB) does not
  verify: that holds an approval from each of 128 operators signing raw, at
  least 13 passkey approvals with 1,024 bytes of client data each (about 57
  with the 135 bytes Chrome writes), or 16 device approvals, which take
  about 3.5 KiB; the 9 a majority of 16 devices needs take about 2 KiB.
- `VeraClient::verify_term_certificate(certificate, genesis_id, minimum,
  trusted)` makes two certified reads: the operator policy at `minimum` or
  later, as `read_administration` does, and then the device records at the
  policy's revision or later, as `read_devices` does. It checks the
  certificate against the policy and against the list as
  `TermDevices::Listed` under the term of the block the list was read at
  (`DeviceList::term_devices`), and returns the revision the operator policy
  was read at. The two reads need not name one revision: a certificate is
  judged under exactly one of the two. A certificate that verifies is held
  ([the signer of a home's revision](#the-signer-of-a-homes-revision)).
- `VeraClient::read_devices(minimum, trusted)` is the certified
  complete-prefix read of the device records (`DEVICE_RECORDS_PREFIX`,
  `device/`: memberships, transport and voter keys at one root). It returns
  a `DeviceList { revision, timestamp, term, devices, hybrid_only }`: the
  `DeviceSet` with the height and timestamp of the revision read, the term
  of its block and whether every listed device held a transport key.
- The light client (`ProofClient::verified_term` in `vera-light-client`)
  reads the same way: the operator policy at its minimum height, then the
  device records at the policy's revision or later.
- A node verifies every certificate it takes over under, follows or learns
  from another device against the operator policy and device list in its
  own state at its newest block, with that block's term.
- Every one of them reads the operator policy first, and a deployment whose
  state holds no operator policy verifies no certificate, a device-approved
  one included: the client fails with `ClientError::InvalidResponse`, the
  node with `TermRefusal::Policy`.

A deployment that anchors this one verifies a certificate against the
operator policy and the device keys its own operators registered for it,
records the term, and continues this deployment's chain of anchors from the
cut ([anchoring.md](anchoring.md#terms)). Every registered device counts at
any cut, and a registration without devices leaves only operator-approved
certificates.

The policy and the device list must come from state the verifier has
authenticated. A verified certificate says who may propose from its term on.
It does not prove that its cut is a finalized block; a verifier compares the
cut with the blocks it has accepted: `TermCertificate::keeps` says whether an
accepted block survives the switch, and `TermCertificate::admits` whether a
block may carry a given term.

### Hybrid term certificates

With the `post-quantum` feature, `HybridTermCertificate` carries device
approvals that each sign the change twice, with the device's Ed25519 key and
the ML-DSA-65 transport key enrolled for its admission
([device credentials](post-quantum.md#device-credentials)), at most
`MAX_HYBRID_APPROVALS` (16). The keys are read from certified state at the
cut, so a removed or re-admitted device's old key does not count. The same
majority applies: `HybridTermEvidence` proves, at the exact finalized cut,
the credential of the holder and of every signer and the complete device
list (`devices`, a complete-prefix proof of the device records), and
`HybridTermEvidence::verify_holder` requires the signers to be a majority of
the devices that list holds. `HybridTermEvidence::required` reads the
majority from the evidence. A hybrid approval's JSON is about 7 KiB, so the 9
approvals a majority of 16 devices needs take about 62 KiB, and 16 about
110 KiB, within `MAX_HYBRID_TERM_CERTIFICATE_BYTES` (128 KiB); classical
certificates keep the 32 KiB bound. Nodes serve the certified certificate
with `vera_getHybridTermCertificate`, and `HybridRpcRoute` lets a holder
prove its RPC endpoint to a fresh challenge.

A verifier first checks that the known holder signed the cut in its term.
It compares the admissions at the cut with the certified device list at the
required read height. An older cut cannot undo a removal the verifier has
already observed. When the verifier lacks the preceding holder or cannot
authenticate the policy, it must obtain trusted evidence before proceeding.
The authenticated device channel can supply missing committee history.
An HTTP archive has no such authority.

Devices that can approve with hybrid approvals approve only with them:

- Once every listed device holds a transport key enrolled for its current
  admission (`DeviceRecords::hybrid_only`), a classical certificate approved
  by devices is refused with `TermError::HybridDevices { listed }`. A device
  admitted without a transport key reopens classical device certificates
  until it enrolls one.
- After a hybrid term, a classical certificate approved by devices is
  refused with `TermError::AfterHybridTerm { term }`, by the node
  (`TermRefusal::Certificate`) by the Rust client and by the light client.
  The restriction survives operator recovery and node restart.
- The operators' certificate (`TermCertificate::by_operators`, the account
  key) is accepted in both cases: it settles a contest, recovers a home that
  lost its device majority and moves the role of a home left with one
  device. After such a term the node holds no hybrid authorization and signs
  no `HybridRpcRoute` until devices certify a hybrid term again.

### The signer of a home's revision

A home finalizes with one signature by any device voter key its epoch's
record lists ([home committees](post-quantum.md#home-committees)), so a
revision verifies whichever listed device signed it. A verifier that holds
a term's certificate refuses a revision of that term signed by another
device (`LightBlockError::NotTermHolder { term }`):

- the light client's header sync, for the newest term it verified;
- `VeraClient`'s certified reads (records, prefixes, pages, device lists,
  permission evidence, receipts, revisions) for the term it holds: the
  newest certificate it verified with `verify_term_certificate` or
  `read_hybrid_term_evidence`, or one the caller gives it with
  `VeraClient::hold_term`. `VeraClient::held_term` returns it.

A revision of another term is accepted from any listed key.
`VeraClient::verify_signed_revision(revision, trusted)` verifies a revision
and returns its `HomeSigner` (device and term), so a caller that holds a
certificate of another term compares the signer with its holder.

### The device list that judges a certificate

The deployment's state lists the account's devices
([device records](consensus-membership.md#device-records)). A record names
the block that admitted the device and, once it is removed, the block that
removed it; a removed record stays, so a certificate can be judged against
the list at its cut.

A device counts for a certificate, as an approver or as the holder, under a
device list read at a revision whose block is in term `T`, when:

1. it has a record admitted at or below the cut (`admitted <= cut.height`),
   and
2. the record is not removed, or it was removed above the cut
   (`removed > cut.height`) and `T` is at or above the certificate's term.

`DeviceSet::counts` is the rule. The list that judges a certificate is
therefore the one at its cut.

- The device that takes over waits until its newest block is the cut and
  reads exactly that list.
- A verifier whose state has not entered the certificate's term treats every
  removal it holds as binding. Such a removal is at or below the cut, or in
  a block the certificate would void, and a certificate does not void the
  removal of a device that approved it.
- A verifier whose state is in the certificate's term or a later one holds
  removals above the cut that happened after the switch. They leave the
  certificate valid.
- A device admitted above the cut never counts.

A change of the list that races a certificate cannot be used to approve it:

- A change at or below the cut is in the state of every verifier that
  reached the cut.
- An admission above the cut never counts, so a device cannot approve a
  term that voids the block that admitted it.
- A removal above the cut defeats the removed device on every device that
  finalized it, so two removed devices cannot undo their removal by choosing
  an earlier cut. The device that takes over at the cut has not seen the
  removal and accepts the certificate. The two devices then contest each
  other, and the account key [settles it](#settling-a-contest).

The last case has an accepted side effect: a majority of backups cut off
from a healthy active device can take over, and the term voids the blocks
the other device finalized above the cut, a racing device change among
them. The device reports them as
[discarded submissions](#discarded-submissions), and the host submits them
again. A minority cannot: the active device counts toward the majority
whether or not it answers, so backups that cannot reach it need a majority
of the whole list without it.

A verifier behind the cut judges with the list it has, as it does with the
operator policy: it does not wait for the cut. A device admitted between its
newest block and the cut does not count for it yet, and a device removed
there still does.

## Switching the active device

An embedded node switches when it is configured for it:

```rust
let mut config = EmbeddedConfig::new(data_dir, genesis, p2p_listen);
config.switching = Some(Switching::new(device_key, vec![Device { key, address }]));
```

`Switching::device_key` is this device's transport key (`DeviceKey`). It is
the device's name in term certificates and in the device list, the key its
approvals are signed with, and its network key while it is a backup.

Which devices are the account's comes from state: the
[device list](consensus-membership.md#device-records) at the node's newest
block. `Switching::devices` is the host's address book. It names other
devices with the address each one's consensus listener has while that device
is active; addresses are local forwarder or LAN addresses and stay host
configuration. State narrows the address book for each use:

- A node asks where they stand the entries whose record in state is not
  removed, a pre-admitted key without a record included.
- `hand_over` names an entry that state lists.
- `follow` follows the certificate's holder when the address book names it
  and state does not hold it as removed at or below the certificate's cut;
  otherwise it fails with `TermRefusal::UnknownDevice` before the
  certificate is checked, as `hand_over` does for such a successor. A
  certificate naming this device itself fails with `TermRefusal::Holder`.
  A removal above the cut does not prevent following: it is in a block the
  certificate voids.

A device that state lists and the address book does not is admitted as a
peer and counts for approvals; it is asked, handed to and followed once the
host supplies its address.

`EmbeddedNode::set_devices` replaces the address book and the host's
pre-admissions (`EmbeddedConfig::backups` and the keys of
`Switching::devices`) on a running node in either role, also across
`take_over` and `follow`. A pre-admission lets a device connect and catch up
before the block that lists it; it gives the device no say in a term change.
See
[Changing the devices of a running node](embedded-node.md#changing-the-devices-of-a-running-node).

A device that switches holds only its own keys: its transport key and its
voter key in `mldsa65-voters/`. A directory that holds another device's voter
seed, or a consensus share, is refused with `TermRefusal::ForeignKeys`
(`SoloError::Incomplete` for `validator.key` or `secrets.json`).

A switch changes a device's role, and a role is fixed for the life of a node,
so `take_over` and `follow` stop the node and start another in its place, in
the same directory. They take `&mut self`: `rpc()` afterwards returns the new
node's method table, and clones taken before end with `LocalRpcError::Stopped`.
`EmbeddedConfig::validating` and `EmbeddedConfig::following` build the same
configurations for a host that starts a device after it already switched.

### Who validates

`take_over` and `follow` take a `TermAuthorization`: a `TermCertificate` the
operator policy (the account key) or the listed devices approved, or a
`HybridTermAuthorization` a majority of the listed devices approved with
both signature suites. Neither carries key material. `take_over_routed` and
`follow_routed` check signed routes against the deployment and term before
switching. A follower can demote itself without receiving the new endpoint.
It retains the new term as the minimum for a later route update.

- A device starts as validator only as the creator with no stored
  certificate, or as the holder its newest stored certificate (or staged
  takeover) names; otherwise it is refused with `TermRefusal::NotCertified`.
- `take_over` refuses with `TermRefusal::NotListed { epoch }` while the
  committee of the epoch after the cut does not list the device's voter key.
  A key enrolled during an epoch counts from the next one. The cut may be
  any block; it need not be an epoch boundary.
- The new holder votes under its own voter key from its first block. Every
  node's consensus engine accepts votes only from the holder of the newest
  term it knows, so a deposed device's votes count nowhere it has been
  replaced.
- Before a finalized block is acknowledged, a validator or backup names the
  device whose voter key signed its finalization. When it knows the holder
  of the block's term (term 0, or the term of its newest certificate) and
  the signer is another device, it refuses the block with
  `TermRefusal::NotTermHolder { height, term, signer }`, stops, and marks
  its stores to be taken again from the holder. A block of an earlier term
  whose certificate it replaced, or of a later term it has not seen, stands.

Only one device validates a term through this API, so the same-term
contests described below arise only from a directory copied outside it;
the wake check stays as a defence.

### A cancelled switch

A host may drop `take_over` or `follow` before it returns, as when it shuts
down. What the node does next depends on how far the call got:

- Dropped before the node accepted the certificate, the node keeps running in
  its role. The certificate may be stored already, since the node finishes
  accepting it without the caller. The host repeats the call with the same
  certificate.
- Dropped after that, the node is stopped or stopping, as it is after an error
  from either call. The decision is in `term.json`, and a thread the call was
  stopping or had started stays owned by the node and is told to stop.

In the second case, and after a `take_over` or `follow` that returned an error
once the certificate was accepted:

- `stop` waits for the thread and joins it; when it returns the directory is
  free.
- `take_over`, `follow`, `hand_over`, `resume`, `takeover_change`,
  `approve_term`, `set_devices` and `devices` fail with
  `EmbedError::Interrupted` and change nothing, and `failed` resolves with it.
  `demoted` and `contested` do not resolve. `rpc()` returns the method table of the node
  that was stopped, whose calls fail with `LocalRpcError::Stopped`.
- A start with `EmbeddedConfig::validating` or `EmbeddedConfig::following`
  completes the switch, as it does after a killed process: the start reads the
  stored decision and finishes a clearing of consensus storage that the
  stopped node had begun.
- `EmbeddedNode::resume_stopped` fails with `EmbedError::DirectoryInUse` until
  `stop` has returned, and then decides from the stored record as for any
  stopped directory: it undoes an announced handover unless a certificate
  names another device.

### Announced handover

The active device hands over when it is about to quit or sleep and a backup is
connected and current.

```rust
let change = active.hand_over(&successor_key).await?;   // on the active device
let certificate = TermCertificate::by_devices(change, vec![
    active.approve_term(&change).await?,                 // the device that hands over
    backup.approve_term(&change).await?,                 // the successor
]);
backup.take_over(certificate.clone()).await?;            // on the successor
active.follow(certificate).await?;                       // on the device that handed over
```

After an announced handover, a restart as a backup waits for the successor's
certificate before exposing RPC. The startup deadline leaves the announcement
in place. If no successor took over, `EmbeddedNode::resume_stopped` can undo the
announcement and let the former holder validate again.

The successor must be a device the host gave an address for
(`Switching::devices`) and that state lists; any other key fails the call
with `TermRefusal::UnknownDevice`, also when the account key is to approve
the change. A device the host only pre-admitted is listed with `AddDevice`
before it is handed to.

`hand_over` holds back new proposals, waits up to two seconds for the blocks
already proposed to finalize, and asks the successor where it stands until it
reports that block as its newest, for up to `Switching::answer_timeout`
(3 seconds by default, and below the leader timeout). A proposal is counted
from the start of its build until its height is recorded, and so is a block
built ahead of its turn, which Commonware's pipelined consensus takes without
asking again once its parent is certified; a build the hold interrupts is
dropped. The block the handover names is therefore the last one this device
handed to consensus, and no block above it finalizes. That block is the
change's cut, so the new term loses nothing. A successor that is not
connected or not current fails the call with
`TermRefusal::SuccessorNotCurrent`, blocks that do not finalize in time with
`TermRefusal::Unsettled`, and the device goes on as it was before the call:
proposing if it was, held if it was.

A device that already announced a handover refuses another with
`TermRefusal::HandedOver`, and one that another device replaced with
`TermRefusal::Superseded`. Neither call changes whether it proposes.

The announcement is stored in `term.json`. From then on the device proposes
nothing, also after a restart: a start as the active device fails with
`TermRefusal::HandedOver`. It follows the successor (`follow`, or a start with
`EmbeddedConfig::following`), or the host calls `resume` when no certificate
was issued, or `EmbeddedNode::resume_stopped(&config)` when the node is not
running: the host quit before the change was approved. Only the host knows
whether the successor received a certificate; resuming after it did forks
the deployment. Both are refused with `TermRefusal::Superseded` on a device
that holds a certificate naming another device. A device that started to
follow the successor meanwhile may still resume; if the successor did take
over, the start as validator fails with `TermRefusal::Behind` on the later
term of its blocks. A takeover the device later
accepts under a certificate naming it replaces the announcement. A proposal that was held back is not
answered when the hold is lifted, so the first block after `resume`, or after
a refused handover, can be late by the leader timeout.

A handover needs no user and no account key: a majority of the listed
devices approves the change with their transport keys, and the host carries
the approvals between them. With two or three devices listed the device that
hands over and its successor are enough; with four or more the host collects
approvals from other devices too, `term_approvals_required` of them in all.
`approve_term` on the active device signs only the change of the handover
it announced.

### Confirmed takeover

Without a handover, a backup takes over only under a certificate that a
majority of the listed devices, this backup among them, or the account key
approves.

```rust
let change = backup.takeover_change().await?;            // next term, this device, its newest block
let required = backup.term_approvals_required(&change).await?; // a majority of the listed devices

// Enough backups reachable: this one and others approve.
let mut approvals = vec![backup.approve_term(&change).await?];
for other in reachable_backups {
    approvals.push(other.approve_term(&change).await?);
}
let certificate = if approvals.len() >= required {
    TermCertificate::by_devices(change, approvals)
} else {
    // Too few devices reachable, or one device listed: the account key approves.
    TermCertificate::by_operators(change, account_key_approvals)
};

backup.take_over(certificate).await?;
```

A majority of backups takes over without the account key: two of three
devices, three of four or five. The stopped active device counts toward the
list, so the backups need a majority of all listed devices. A backup that
approves for another must not hold a block above the cut, so the host names
the backup with the newest block as the holder. A home whose only other
device was the active one has a single device left, and the account key
approves its takeover: one prompt for the user. So does a home whose
reachable backups are not a majority.

The cut is the backup's own newest block. Whatever the active device
finalized and this backup never received is above the cut and void in the new
term; the host shows the user how old the backup's newest block is before
the change is approved.

`takeover_change` waits, up to `Switching::answer_timeout`, until the backup
has executed every finalized block its consensus archive holds, and fails
with `TermRefusal::NotAtCut` while it is still behind; the host asks again. A
cut below such a block would void a block the device is about to apply.

Marshal stores a block and its finalization certificate separately, and a
backup stopped between the two keeps the certificate of the block above its
newest one without the block. `takeover_change` and `take_over` wait for
that block, up to `Switching::answer_timeout`: while the active device is
reachable the backup fetches it, and the cut moves up to it. When the device
that built it is away the block never comes. The cut then stays below it,
the term voids it, and the start under the certificate removes its
certificate; see [Consensus storage across a switch](#consensus-storage-across-a-switch).

`take_over` checks that the certificate names this device, that its term is
above every term the device holds or has seen in a block, and that the
device's newest block is exactly the cut; for the final block of a handover
it waits up to `Switching::answer_timeout`. It then checks the certificate
against the operator policy and the device list in the backup's state at the
cut. A refusal leaves the backup running.

### Approving a change

`EmbeddedNode::approve_term(&change)` is `async` and returns this device's
`DeviceApproval` of a change, signed with `Switching::device_key`, or an
`EmbedError`: `EmbedError::Term` with one of the refusals below. A device approves only a change that voids nothing it holds.
The checks run in this order:

| Refusal | When |
|---|---|
| `EmbedError::Interrupted` | A `take_over` or `follow` on this node failed or was dropped after its certificate was accepted |
| `TermRefusal::NotConfigured` | The node was started without `switching` |
| `TermRefusal::Certificate(TermError::Deployment)` | The change names another deployment |
| `TermRefusal::Stale` | The term is not above the newest one the device holds a certificate of or has seen in a block |
| `TermRefusal::Approved` | The device approved another change for the term, or a change for a later term; the refusal carries that change |
| `TermRefusal::Active` | The device is active and the change is not the one of the handover it announced |
| `TermRefusal::UnknownDevice` | The device is a backup and the holder is not a device listed in its state at its newest block |
| `TermRefusal::Certificate(TermError::Holder)` | The same, when the holder's 32 bytes are not a key |
| `TermRefusal::NotAtCut` | The device is a backup and its newest block is above the cut |
| `TermRefusal::Diverged` | The device is a backup at the cut's height and its block there is not the cut |

- The active device approves the change `hand_over` returned, a renewal
  that names the device itself included, and no other.
- A backup approves a cut above its newest block: the change voids none of
  its blocks, and the backup has not seen the cut.
- A device list that cannot be read from state fails the call with
  `TermRefusal::Policy`.
- An approval changes no role.

A device approves one change per term. Two certificates of one term number
would each verify; under one device list a majority for each needs a device
that approved both, and the device refuses the second.

- The device stores the change it approves in `term.json`, durably, before
  it signs. A device killed after the write and before the host has the
  approval is bound by it at its next start.
- Asked for the stored change again, the device returns the same approval:
  the signature is deterministic. Only the deployment and the term are
  checked again, so the active device gives it after `resume`, and a backup
  after its newest block passed the cut.
- Any other change for that term, and any change for a lower term, is
  refused with `TermRefusal::Approved`.
- A change for a later term that passes the checks replaces the stored one.
- The stored change is dropped when the device accepts a certificate of its
  term or a later one, by `take_over`, by `follow`, or from another device's
  question or answer.

The device's own switches keep to it:

- `hand_over` and `takeover_change` name the term after the newest the
  device holds or has seen. When the device approved a change for that term
  or a later one, they name the approved term if the change is the approved
  one again, and otherwise the term after it. A device that approved the
  handover it announced and then resumed therefore announces its next
  handover one term further on, and a chain can skip a term number.
- `take_over` refuses with `TermRefusal::Approved` a certificate whose
  change the device could not approve under this rule: another change for
  the term it approved one for, or a change for a lower term.
- `follow` is not restricted: a device follows a certificate that verifies,
  whatever it approved.

A backup's directory opens as the validator only this way. A start as the
active device in a directory that last ran as a backup, without a
certificate naming the device, fails with `TermRefusal::NotCertified`.

The accepted certificate is stored before the node restarts. The device then
starts as the validator and checks once more that it holds no block above the
cut, in its history or in its consensus archive, and no certificate of one
that arrived after its archive was cleared. One can arrive from an active
device that was still running while the cut was chosen. In that case the
takeover is abandoned with `TermRefusal::NotAtCut`, the certificate is
dropped, and the device starts as a backup again with
`EmbeddedConfig::following`; a new takeover names the later block. A device
stopped after its history recorded the cut and before marshal recorded the
cut as processed recovers marshal one block or more below the cut; its
archive holds the cut's block, which marshal delivers again before
consensus proposes, so that start is on the cut.

### What a device stores

`term.json` in the data directory holds the newest certificate the device
verified, an announced handover, the change it approved, the backups that
followed it in the term it holds, a takeover it accepted and has not started
under, the role consensus last opened its
storage in, consensus storage a
start decided to clear and has not finished clearing, whether the device last
ran as a backup, and whether its stores must be taken again.
None of it is secret. Every embedded node keeps it, with or without
`switching`.

- A start as the active device is refused with `TermRefusal::Superseded` when
  the stored certificate names another device, and with
  `TermRefusal::Behind` when the device's newest block is in a later term
  than it holds.
- The holder of a term may start as a backup without announcing a handover,
  as a device may in term 0. No device is active until it resumes or another
  device takes over.
- A device that started as a backup validates again only under a
  certificate naming it that it accepted since, or after
  `EmbeddedNode::resume_stopped`. A certificate naming it that it held
  before it followed is refused with `TermRefusal::NotCertified`.

### Consensus storage across a switch

A device's state and finalized history are at its newest block whatever role
it ran in. Commonware's consensus storage is not: it is written in a role.

- Simplex journals an epoch's votes and certificates. A validator journals
  in `commonware/vera-orchestrator_consensus_<epoch>`, a backup in
  `commonware/vera-observer_consensus_<epoch>`. A validator's journal holds
  the votes its key cast: Commonware refuses to replay them under a key the
  node does not sign with, and a voter that lost them could cast a different
  vote in a view it already voted in. A backup's journal holds the
  certificates it observed, among them those of blocks a later term voided.
- Marshal caches the blocks and certificates of recent views in
  `commonware/vera-cache-*`, and archives finalized blocks and their
  certificates by height in `vera-blocks-*` and `vera-finalizations-*`. An
  archive keeps the first entry stored at a height and cannot drop one.

An embedded node therefore settles this storage at every start, before
marshal and Simplex open it. Nothing in `commonware/` that holds state, the
reshare ceremony or marshal's processed height is touched.

1. A start as a backup after a start as the validator removes the backup's
   journals, which predate the blocks the device built since. The
   validator's journal is kept while the device follows, so a device that
   validates again without a new term (`resume_stopped`) replays its own
   votes. It is removed in two cases only: by a clearing for a cut (items 2
   and 3), and when a backup is rewound or marked to take its stores again,
   which removes all of `commonware/` (see
   [Rewinding above the cut](#rewinding-above-the-cut)).
2. A start as the validator under a certificate the device has not started
   under removes both roles' journals and marshal's cache, and rebuilds the
   archive of certificates without those above the cut. The certificates up
   to the cut are first copied to `kept-finalizations` in the data directory;
   the archive is then destroyed and filled again from that file, and the
   file is removed last. Before anything is removed, the start is refused
   with `TermRefusal::NotAtCut` and the takeover abandoned unless the
   device's newest block in finalized history is the cut and marshal holds
   no block above it.
3. A backup that holds the certificate of a term naming another device does
   the same while its archive holds a certificate above the cut and no block
   above it. Without the block the backup cannot tell a certificate of the
   replaced device, which the term voids, from one of the holder, which it
   fetches again with the block; it removes either. A certificate naming
   this device clears nothing: the blocks above its cut are this device's
   own blocks of that term, and its journal and marshal's cache hold their
   votes and blocks. Such a device validates again on them after resuming.
4. A block above the cut is never removed here. A validator's start refuses
   it (`TermRefusal::NotAtCut`), and a backup holds it because it is a block
   of the term.

The decision is stored in `term.json` before anything is removed, and a
start that finds it finishes the clearing first, in whichever role it runs.
An interruption after `kept-finalizations` is complete is repeated from that
file.

Simplex has no record of where an epoch stands other than its journal. A
voter that opens an empty one starts the epoch at view 1 on the last block
of the epoch before, execution refuses each proposal as stale, and nothing
finalizes. So at every start that does not synchronize by snapshot, the node
hands Simplex a floor: the finalization of its newest block, as
`simplex::Floor::Finalized`. The voter starts at the view after it with that
block as parent, and records the floor in its journal. A journal that
already reaches further is not rolled back by a lower floor.

- The floor is the finalization of the newest block in finalized history,
  or of a block above it that marshal archived with its certificate and
  delivers again before consensus proposes. It is read from marshal's
  archive, and from finalized history when the archive does not hold it.
- The node passes it to the orchestrator as Commonware's state-sync start
  for consensus (`vera-seat_dkg_state_sync`), with the epoch's public
  information from genesis or from the last block of the epoch before, read
  from finalized history. The reshare actor is not given it: it reads the
  epoch's ceremony from the blocks the device holds, as before.
- No floor is passed when the newest block is the genesis block or the last
  of its epoch. The next epoch starts from that block as Commonware starts
  any epoch. None is passed either when the certificate or the block that
  opened the epoch is not stored; consensus then starts as Commonware
  recovers it.

A home judges the floor before it starts consensus on it or synchronizes
from it: its epoch's committee must be certified and list the signer, and
the signer must hold the newest term the node knows. The block the newest
certificate cuts at stands on the certificate, unless the node knows the
holder of that block's term and another device signed it. A start on a
refused floor fails; see
[post-quantum](post-quantum.md#home-committees).

This is what lets a device validate again after it followed nobody, take a
term back after its successor built blocks, and take over after it
synchronized by snapshot and received no block since.

### The epoch a device activates in

A backup watches each epoch's resharing ceremony as an observer: its journal
records the validator's dealer log and none of the dealing a player keeps. A
backup that becomes the validator after the epoch's midpoint therefore ends
that ceremony without a share, and Commonware registers the next epoch's
scheme for it as a member that cannot sign. With that scheme alone the
deployment would stop at the epoch's last block.

A home does not sign with its sharing: no device holds a share, and
finality comes from the device voter keys the epoch's committee lists. A
device that becomes the validator in any epoch votes under its own voter
key once that epoch's committee lists it. No dealing or key is copied
between devices.

A device that caught up by snapshot in the second half of an epoch entered
that epoch without the blocks of its first half. Commonware's reshare actor
then follows the epoch without taking part, because the blocks it skipped
may carry dealer logs, and the reshare application proposes no block at the
epoch's last height: among several validators another leader builds it. A
home has one validator, so a device that took the term over in that epoch
would stop one block short of its end, with every view abandoned at the
leader timeout. No dealer log exists in a home, so its ceremonies always
fail and the last block of an epoch carries the epoch's own sharing forward
with the next epoch's players. A home's validator whose reshare actor
cannot supply that record derives it from the record the epoch started
from (genesis, or the last block of the epoch before, read from finalized
history) and the participants provider the actor uses, and builds the block
(`home_boundary`). The actor applies the finalized block as a follower
does, and takes part again from the next epoch.

### What other devices and clients see

- `EmbeddedNode::term()` is the term the device holds, and
  `term_certificate()` the certificate of that term. `vera_getTermCertificate`
  returns the certificate over RPC, and `VeraClient::term_certificate`
  fetches it. For a classical handoff in a home, the incoming holder
  stores the operator policy proof and the complete device list proof
  with its takeover record before proposing. `vera_getTermEvidence`
  accepts the exact cut and returns both proofs with one finalized revision.
  Hybrid handoffs carry their own cut evidence in
  `vera_getHybridTermCertificate`. Clients first verify the predecessor
  at that cut, then check the current device list and applicable operator
  policy at the requested freshness floor under the candidate term.
  A refused vote can consume a term number. A gap is acceptable only when
  the client can authenticate the cut against its known history. A missing
  predecessor that signed a newer cut still requires its own certificate.
  `vera_getTermHistory(before_term)` serves one retained entry strictly
  below the supplied term. A holder keeps up to seven earlier entries
  (96 MiB of encoded history) alongside its current authorization. A
  pending takeover never enters this window. Clients walk backwards and
  verify the links in order from their trusted holder. If an intervening
  authorization is missing, recovery needs a trusted checkpoint or a peer
  that retained the missing evidence.
- Devices ask each other where they stand on p2p channel 14: a question, and
  an answer with the newest block and the newest certificate. The active
  device uses it to confirm a successor is current. The active device also
  announces on it where its consensus listener is reached; see
  [Finding the active device](#finding-the-active-device).
  Classical messages are limited to `MAX_TERM_CERTIFICATE_BYTES` plus
  the status envelope. Larger messages must carry a query or status with
  bounded account or hybrid evidence. The receiver checks the envelope
  and certificate before decoding evidence and retains only the cut needed
  to confirm a handover. Large proofs travel as ordered fragments
  within the normal frame limit. Reassembly checks the length, offset
  and digest, with a ten-second expiry and a shared budget of two maximum
  term messages. Committee evidence has a separate single-message budget.
- A backup that holds a certificate refuses a finalized block above the cut
  in a lower term: such a block comes from a device that was replaced. The
  node stops with `TermRefusal::LowerTerm` before the block reaches
  execution. The block stays in its consensus archive.
- A backup refuses a finalized block of a term it does not hold that does
  not extend its newest block, and stops with `TermRefusal::LaterTerm`; see
  [Starting as a backup without the certificate](#starting-as-a-backup-without-the-certificate).
- A client sees blocks of both sides of a fork verify: each carries a valid
  finalization by a device key the epoch's committee lists, and neither
  `verify_finalized_block` nor the current-evidence checks compare them with
  blocks the client accepted earlier. A client notices only by comparing the
  identifier of a block at a height it already accepted, or by finding that a
  block does not extend its parent. A certificate settles which side
  continues above its cut (`TermCertificate::keeps`, `admits`); a block below
  the cut, on a history that left the holder's earlier, cannot be judged from
  the certificate, and the client compares it with the holder's block at
  that height.

A block that raises the term carries no certificate. A re-executing node
accepts any term at or above its parent's; it requires a certificate only to
change its own role and to refuse lower terms. A client that must not follow
a listed device without an approved term checks the
certificate itself, as [Verifying one](#verifying-one) describes.

## Finding the active device

A backup dials one address for the active device, and the active device's
network dials no backup. An active device that starts on another address
makes itself known to the backups that followed it
([An active device that moved](embedded-node.md#an-active-device-that-moved)):

- It announces its address on channel 14, signed with its transport key, to
  every device of its address book. A backup that answers is a follower of
  the term the device holds when, in a term a certificate started, it holds
  that certificate or a block above its cut; in term 0 every backup that
  answers is. The device keeps its followers in `term.json`.
- It dials a follower that does not answer, under its own key. A
  backup takes the address a connection from the device it follows as
  validator announces,
  so the backup then dials the device's listener. A device that has not
  followed the term is not dialed: it takes the term through `follow`,
  which clears what the term voids before the device receives a block of
  it.
- A device announces itself only while it may propose: not after it
  announced a handover, learned of a later term held by another device, or
  was answered by another device as the validator.
- Before it announces itself over a connection it opened, it asks the backup
  where it stands. A backup that answers with a certificate of a later term
  held by another device, valid under the term policy in this device's
  state, demotes this device as an answer to its wake check does. This
  device does not admit as a peer a backup that knows of such a term,
  whether or not the certificate verifies, nor one whose newest block is not
  a block of this device's history: its blocks would stop that backup. It
  judges a backup that connected without being asked the same way, by the
  backup's answers to its announcements.
- A backup takes an announcement signed by a device its state lists, and
  once it holds a certificate, by that certificate's holder.
  `EmbeddedNode::active_address` and `active_moved` report the address; the
  certificate itself still reaches the backup through `follow`.

A new holder has no followers until a backup has followed it and answered
it once, so after a switch a backup still reaches the holder through
`follow`. A replaced device that reaches no other device still proposes,
and it dials the backups that followed it: one that is connected to nobody
and holds neither a later certificate nor a block the device does not have
follows its side of the fork until its host calls `follow` with the
certificate, which rewinds it.

## The wake check

An active device that slept, or was stopped, cannot tell whether another
device took the deployment over meanwhile. Nothing expires in this design:
the active device never stops on its own. So before its first proposal after
every start, and before it proposes after a gap in its own blocks longer than
`Switching::freshness` (30 seconds by default, the age a verifying client
still accepts a state at), it asks every device of the account whose address
`Switching::devices` gives where it stands, and it asks again every
`Switching::freshness` while it proposes.

- A start always asks, whatever the age of the newest block: a device killed
  and restarted within the window may have been replaced while it was down,
  and the device that took over holds a later certificate. `start` returns
  as before; the first proposal waits for the answers, up to
  `Switching::answer_timeout`, so a device whose other devices are all
  unreachable proposes that much later. A device whose `Switching::devices`
  is empty does not ask at start.
- The gap is measured on the wall clock, from each block the device proposes
  and from each check that nobody answered as the validator (for a device
  that lists no other, from its newest block at start). The wall
  clock keeps running while a machine sleeps. A device with no block of its
  own, a newest block dated after the local clock, or a clock set back
  cannot show it is fresh, and asks.
- The device asks before it builds a block and again when the block is
  built, before consensus sees it. The wait for a request can outlast the
  freshness window, and a machine can sleep inside that wait.
- A device that stays awake asks in the background once every freshness
  window, without holding its proposals back for the answer. Two devices
  that validated while they could not reach each other, after a partition or
  a takeover the awake device missed, therefore notice each other within one
  window and the answer timeout of the first connection that succeeds.
  A device that has yet to ask since it started, or whose newest block is
  outside the window, skips the background check, since its next proposal
  asks, and it drops the question of a
  proposal consensus abandoned. Neither then delays the question of the
  proposal that follows, which an unreachable device would otherwise hold
  back by an answer timeout each time.
- Two devices that both run as the validator do not dial each other on
  the consensus network. The device therefore asks over a separate connection under its
  transport key, which the device that replaced it admits as a backup's, and
  expects the asked device to answer under its own listed key. It
  dials each listed address and waits up to `Switching::answer_timeout` for
  an answer, answering questions from the others meanwhile.
- The question carries the asker's standing: its newest block and the newest
  certificate it holds. A device asked by one that holds a later term, valid
  under the term policy in the asked device's own state (its operator policy
  and device list), learns of it from the question and is demoted as below.
- Only a device that runs as the validator answers as the validator,
  so an answer means another device is active, and the device does not
  propose, with two exceptions. An answer in a lower term than the
  certificate this device holds, or one that holds that same certificate,
  comes from a device it replaced, which learns of the term from the
  question; the device goes on. And an answer
  from a device that holds a proposal back for its own question, was
  answered and holds back, or has yet to ask since it started or since its
  newest block left the window, comes from a device that does not propose. It
  does not stop a device that proposes: the background check of an awake
  device holds nothing back, so a device opened beside it is answered and
  the awake device goes on. When the asker holds back too, the one with the
  higher finalized height goes on, and the other is answered; at equal
  heights the one whose transport key is lower goes on, whether or not the
  two hold the same block at that height. This settles two devices that
  start together, and two that noticed each other and both hold back, with
  one device proposing, and it keeps the device that holds the deployment's
  history ahead of one that starts from an empty directory.
  The height rule applies only where an answer counts at all: an answer in a
  lower term, or one holding the asker's own certificate, still does not
  stop the asker.
- Both devices of one exchange judge it from the same pair: the height the
  question carried when it was sent and the height the answer carried. A
  device that holds back can still finalize blocks while it waits: blocks it
  proposed before it held back, and blocks its consensus archive held
  finalized when it started. Its own question and its answers to the other
  device can therefore carry different heights. A device that holds back
  and answers a question that the exchange lets go on stops as well, even if
  its own question lets it go on, and a device whose check lets it go on
  answers that it proposes from then on. Two exchanges that disagree
  therefore stop both devices for one turn, and they ask again at their next
  turn, at heights that no longer move; they never let both go on.
  A device does not yield to one in a lower term than it holds, nor to one
  that carries its own certificate: it replaced the first, the second
  follows it, and the answer of either would not stop its own check.
- An answer that carries a certificate of a later term, held by another
  device and valid under the term policy in this device's own state,
  demotes the device: it stores the certificate, proposes nothing more, and
  `EmbeddedNode::demoted` resolves with a `TermAuthorization`. Hosts read
  `authorization.change()` and pass the whole authorization to `follow`
  so hybrid evidence survives the switch. Blocks above the cut are void.
  Further attempts to resume or hand over return `Superseded` or
  `SupersededHybrid`.
- Any other answer is a contest: no certificate, one the device cannot
  verify (the operators or the devices changed in blocks it does not have, or
  a device that approved it was removed in a block it holds), one of a
  term it already holds, or one it could not store. Nothing is stored and
  nothing is demoted on unverified data. The proposal is dropped,
  `EmbeddedNode::contested` resolves with the `Contest` (the device that
  answered, its newest block and its unverified certificate), and the device
  asks again at its next turn. It proposes again once nobody answers. This
  covers two devices certified for the same term number and a device opened
  as validator without a certificate. The answer does not carry the chain of
  certificates since the asker's term: holding is enough to stop the fork,
  and the host resolves it with a certificate the device can verify; see
  [Settling a contest](#settling-a-contest).
- With no answer the device proposes. In heartbeat mode the periodic block keeps
  its newest block inside the window, so the check before a proposal runs
  only once after a device starts or wakes; the background check runs every
  window. A device restarted with every other device out of reach therefore
  proposes after one answer timeout.

```rust
let mut node = EmbeddedNode::start(active_config).await?;
tokio::select! {
    certificate = node.demoted() => node.follow(certificate).await?,
    // ... the host's other work
}
```

This bounds a fork; it does not prevent one. A device that wakes or
restarts while no other device is reachable goes on as the active device.
While two devices that both validate cannot reach each other, both finalize
blocks, and each verifies under a key the epoch's committee lists: two
certified blocks exist at one height. The fork stops growing once they reach
each other, and its blocks are dropped from the device that follows. Preventing it takes a lease and an always-on
voter, which this version does not have.

In [demand-driven mode](post-quantum.md#on-demand-proposals), the first
revision after a switch certifies the new holder. A later read can renew
freshness through a signed challenge without producing another block.

### Settling a contest

Two devices that validated in the same term without a certificate between
them, as a directory copied to another device outside the API, end with one of them
proposing and the other answered. The account key decides which history the
deployment keeps. The device that keeps it renews its term:

```rust
let change = keeper.hand_over(&keeper_device_key.public_key()).await?; // next term, itself, its newest block
let certificate = TermCertificate::by_operators(change, approvals);    // the account key
keeper.take_over(certificate.clone()).await?;         // restarts in place in the new term
other.follow(certificate).await?;                     // returns what it finalized alone
```

A `hand_over` that names the device itself holds proposals, waits for the
blocks already proposed to finalize, and names its newest block as the cut,
with no successor to confirm it. `take_over` on the active device accepts
only the certificate of that announcement.

The account key settles a contest the devices cannot. The keeper approves
its own renewal, and the other device, which is active too, refuses a change
it did not announce (`TermRefusal::Active`): two contesting devices never
gather a majority between them alone. A backup gives an approval only while
its newest block is the cut or below it. The same holds for two
certificates of one term number and for a takeover that raced the removal of
a device that approved it.

The other device's history left the keeper's below the cut, so the cut does
not tell it which of its blocks are void. `follow` asks the holder for its
blocks and finds the newest one the two share, then rewinds to that block
instead of the cut; see [Rewinding above the cut](#rewinding-above-the-cut).

## Rewinding above the cut

A device that finalized blocks above the cut of a later term holds blocks
that no other device has and that the term voided. This is the device that
was replaced by a confirmed takeover while it was down or unreachable. When it
starts as a backup, by `follow` or with `EmbeddedConfig::following`, it brings
its directory back to the cut before the node opens it:

1. It compares its finalized history with the cut. Records above the cut are
   void when the first of them is in a lower term than the certificate's; a
   term never decreases along a chain, so the rest are too. Records above
   the cut that are already in the term were received from its holder and
   stay. A device whose block at the cut's height is another block, or whose
   newest block the holder does not hold, left the holder's history below
   the cut. `follow` then asks the holder for its blocks at chosen heights
   until it finds the newest block the two share, and stores it in
   `term.json`; every record above that block is void, whatever its term.
   Each answer names the oldest block the holder's history retains, and the
   two devices compare blocks only from the higher of their floors: when
   they differ there, `follow` refuses with `TermRefusal::Pruned` instead
   of storing a block the two may not share.
   A block that either device fails to read never counts as a difference.
   A holder that fails to read a requested block does not answer, and the
   device stores nothing, as when the holder cannot be reached. A device
   that fails to read one of its own blocks refuses `follow` with
   `TermRefusal::History` before storing anything; it keeps holding its
   proposals and its history, and `follow` can be called again.
2. It adds every submission those records finalized to
   `discarded-submissions.json`, then drops the records and their query
   mappings from history.
3. It removes `commonware/`: the consensus archives and the state journals.
   Commonware's archives cannot be cut back, and a finalized block stays in
   them once stored. The node then starts like a backup on an empty
   directory. It takes the state at a block of the new term from the device
   it follows and imports the history between the cut and that block. The
   history up to the cut is kept, so the import does not grow with the
   deployment's age.

Each step is durable before the next begins, and an interrupted rewind is
completed by the next start as a backup. A start never prepares a directory
another node runs on.

A device that left the deployment's history below the cut, and could not
reach the holder when it was told to follow, or was started with
`EmbeddedConfig::following` without `follow`, cannot find the block it
shares with the holder. A block at the cut's height that is another block
than the cut fails the start with `TermRefusal::Diverged`; the device joins
again as a backup in an empty directory. A device whose newest block is below
the cut cannot be judged from the certificate. It is found out when it
connects: the holder's next block does not extend its newest block, or the
history it imports does not connect to the records it kept. The node stops
with `TermRefusal::Diverged` before the block reaches execution, on every
start, until the directory is replaced. Only a backup is left there by a
switch: an active device that is told to follow asks the holder.

A rewind also drops an import of history that was interrupted above the cut.

### Starting as a backup without the certificate

A device that was replaced while it was down may be started straight as a
backup (`EmbeddedConfig::following` or `EmbeddedConfig::backup`) before it
holds the certificate of the term that replaced it. Its newest blocks are in
a lower term than the holder's, and the holder's blocks do not extend them.
The device learns the term instead of applying those blocks:

- A finalized block of a term the device does not hold that does not extend
  its newest block reaches neither execution nor resharing. The node asks
  the account's other devices for the term's certificate, under its
  transport key after it has closed its own network, and stops with
  `TermRefusal::LaterTerm`.
- The active device tells a backup whose blocks it does not hold its status,
  with its certificate, before it turns the backup away. A backup that finds
  there a certificate of a later term naming another device, which verifies
  and whose cut is below a block of a lower term the backup holds, or is not
  the backup's block at that height, stops with `TermRefusal::LaterTerm`
  as well.

Either way a certificate that verified against the device's state is stored
in `term.json` and carried in the refusal. The next start as a backup then
rewinds the directory to the cut as above, and `EmbeddedNode::start` starts
the node a second time by itself when the refusal comes while it starts. A
host that sees the refusal from `EmbeddedNode::failed` starts the backup
again. A refusal without a certificate leaves the directory as it was: no
device holding the term answered, and the device takes the term through
`follow` once it has the certificate. A device whose history left the
holder's below the cut is rewound to nothing by the certificate alone: its
next start fails with `TermRefusal::Diverged`, as described above.


A rewind applies only to a certificate naming another device. While the
stored certificate names this device, its blocks above the cut are its own,
nothing is voided or removed, and a mark to take the stores again is refused
with `TermRefusal::HolderResync`.
### Discarded submissions

`follow` returns the submissions the rewind voided, and
`EmbeddedNode::discarded` returns them again until the host calls
`acknowledge_discarded`; the report is a file, so it survives a restart.

```rust
for discarded in node.follow(certificate).await? {
    // discarded.submission, .height, .success, .request
}
```

Each entry carries the signed request as it was submitted. The submission
was finalized, its receipt was served, and a client may have acted on it; it
is not part of the deployment's history any more, and the device no longer
serves its receipt. The host decides what to do with each: a request whose
sequence is still the signer's next one on the new chain can be submitted
again unchanged to the active device and keeps its identifier, and anything
else is signed again from the intent. Requests that were only pending in the
device's pool are not reported: they were never finalized, and they are lost
with the process as on any restart.

### A refused block

A backup that stops with `TermRefusal::LowerTerm` keeps the refused block in
its consensus archive. The node marks the directory, and the next start as a
backup removes `commonware/` as in step 3, so the device can follow the
holder of the term once it is given the right address. A snapshot is not
executed block by block, so the node also checks the term of the block a
snapshot is taken at and refuses the same way.

## Limits

These follow from sticky active without a lease, from listed device keys
that each finalize, and from devices that approve their own switches:

- An unanswered check permits proposing. Two devices that cannot reach each
  other both validate, and both finalize blocks, until they can; then they
  notice within one freshness window and the answer timeout. A device that
  reaches nobody keeps proposing in its own term, but a minority partition
  cannot move the role: only a majority of the listed devices, or the
  account key, certifies a new term.
- Two devices that start as the validator at nearly the same moment can each
  finish asking before the other answers, and both propose until the next
  background check.
- A device without `switching`, or one whose listed address does not reach
  it, asks nobody and is asked by nobody: nothing detects two such devices
  validating.
- Nothing binds an operator-approved certificate to a version of the
  operator policy. A verifier reads the policy at its own newest state, so a
  certificate approved before a rotation may not verify after it, and the
  reverse.
- A device-approved certificate is judged by the device list at its cut, as
  far as the verifier's state shows it. A verifier behind the cut judges
  with the list it has.
- A client and the light client read the operator policy and the device
  list in two certified reads. Nothing pins the second to the revision of
  the first: the device list is read at the policy's revision or later.
- A deployment without an operator policy in state verifies no certificate,
  a device-approved one included.
- A majority of backups cut off from a healthy active device can take over
  without the account key. The term voids the blocks the active device
  finalized above the cut, a racing device change among them; the device
  reports them as discarded submissions when it follows. A minority of the
  devices cannot, so devices split into two groups void nothing by
  certifying terms on both sides.
- A chain that skips a term number lets a reader whose state is in a later
  term count a device that was removed above the cut of the skipped term's
  certificate, although no block of that term followed the removal. Devices
  refuse a certificate at or below the term they hold
  (`TermRefusal::Stale`), so such a certificate changes no device's role.
- A device record that was replaced by a later admission, or dropped to keep
  the list within its 64 records, fails closed: a certificate with a cut
  below the later admission, or one the dropped device approved, does not
  verify.
- A deployment that anchors this one learns a device change only when its
  own operators register the deployment again.
- Device addresses are host configuration. State lists keys only, and a
  device that state lists is asked and followed once the host supplies its
  address.
- A device approves one change per term and a certificate needs a
  majority of the devices that count at its cut, so two device-approved
  certificates of one term number with one cut need a device that approved
  both, which it refuses. Two certificates of one term with different cuts
  are judged by the lists at their cuts; a list that changed between the
  cuts can let both verify, and the devices contest each other. Nothing
  stops the operators from approving two changes for one term
  number, or one that differs from a device-approved certificate. A device
  does not detect it from the certificates; the two devices contest each
  other when one asks, and the account key settles it.
- A device that lost its directory lost the change it approved, and approves
  another for that term when it joins again.
- A re-executing node accepts any term at or above its parent's without a
  certificate.
- `LightBlock` JSON and the C verifier's results do not expose a block's
  term. A client reads it from the block it decodes or from
  `GossipHeader::term`.
- A device that was rewound serves no certificate below the cut from its
  consensus archive, only from the finalized history it kept.
- A device that resumes a handover without a certificate
  (`resume_stopped`) clears no certificate: no term voids anything. If it
  holds the certificate of a block above its newest one without the block,
  the successor did take over, and the device should follow it.
- A certificate above the cut whose block arrives after `takeover_change`
  stopped waiting for it is voided with the block. The host shows the user
  the age of the cut before the change is approved.

Also:

- Every listed voter key finalizes for a verifier that holds no term
  information. A stolen listed device can finalize a fork that such a
  verifier accepts until a term change moves the holder and the device is
  removed; nodes and verifiers that know the term's holder refuse it
  (`TermRefusal::NotTermHolder`, `LightBlockError::NotTermHolder`), and
  each such signature names the device's key.
- Sticky active without a lease. A fork is bounded by the wake check, the
  background check and clients that require certificates; it is not
  prevented. A confirmed takeover loses whatever the replaced device
  finalized after the cut, and a settled contest whatever the other device
  finalized after the block the two share.
- Catch-up after a rewind transfers the whole state. Its cost was not
  measured, and neither was a handover or a takeover on a deployment of
  realistic age and size.
- A rewind removes the consensus archives, so a device that was rewound
  serves no certificate for a block below the cut from its archive; it
  serves them from the finalized history it kept.
- A change of the device list is a block, so it needs an active device.
  After a takeover from a lost device, removing that device is one
  account-key request to the new active device.
- The address book and the pre-admissions are not stored: the host passes
  them again at every `start`, and each device's are its own.
- A backup dials one address. After a switch its host restarts it with the
  new holder's address (`follow`, `EmbeddedConfig::following`). Once it has
  followed and answered the holder, the holder finds it again after the
  holder moves.
- An active device finds a backup only if the backup followed it in the
  term it holds, and only at the address its host has for it. When both
  changed address, one host supplies the other's. A backup that is
  connected to no device is pointed at the holder of the newest term it
  knows when that device dials it; devices that keep to the rules dial only
  their followers, only while they may propose, and turn away a backup
  their blocks do not extend
  ([Finding the active device](#finding-the-active-device)).
- The announcement was exercised between two devices in one process on
  loopback (`embedded_active_moves.rs`). A backup turned away, a backup
  reached by a replaced device and devices behind forwarders were not.
- Announced handover and takeover were exercised between two nodes in one
  process on loopback, and a takeover past an unreceived certificate between
  three. Partitions were made with a TCP relay between two nodes in one
  process (`crates/vera-node/tests/embedded_two_active.rs`). Devices on
  separate hosts were not.
- Device approvals were exercised in one process on loopback, in
  `crates/vera-node/tests`:
  - `embedded_device_terms.rs`: a handover approved by the two devices
    alone; a handover among four devices refused with the outgoing and
    incoming devices' approvals alone (`TermError::Devices { required: 3 }`)
    and accepted with a third; a takeover by two of three devices while the
    active one is stopped; a takeover by two of five devices refused and by
    three accepted; one backup of two alone refused with
    `TermError::Devices`, with operator and device approvals together
    refused with `TermError::Mixed`, and accepted under the account key.
    `term_approvals_required` is checked against each.
  - `embedded_approve_term.rs`: each refusal of `approve_term` except
    `EmbedError::Interrupted`, which a unit test of the node covers, and
    `TermError::Holder`, the approval of a cut above the
    backup's newest block, and one approval per term: the same approval
    again, a second change and a lower term refused, `take_over` refused
    under the change the device left, and the term `hand_over` and
    `takeover_change` name afterwards.
  - `embedded_device_changes.rs`: an administrative request signed with a
    device key is refused; a device removed below the cut fails a takeover
    it approved with `TermError::Device`; a removal above the cut leaves the
    device that finalized it contested and refusing to follow until the
    account key approves the same change, after which the removal is
    reported as a discarded submission.
  - `embedded_device_list.rs`: admission by the list in state, and a
    handover between a genesis device and one admitted with `AddDevice`.

  A device-approved renewal and a chain that skips a term number were not
  exercised on a node; the eviction of a 65th record is covered by the
  module's unit tests alone.
- The certificate of a block stored without the block is produced in tests
  by a fault-injection build that writes it into the archive at start. A
  stop between marshal's two writes was not reproduced.
- An interrupted clearing is tested at two points: a process killed after
  the decision is stored, and a start that fails after `kept-finalizations`
  is complete and before the archive is destroyed. A process killed after
  a handover is announced, after a change is approved, after a takeover is
  accepted, and at each step of a rewind is tested too; see
  [A killed process](embedded-node.md#a-killed-process). A stop while Commonware
  destroys the archive, or while it is filled again, is repeated from the
  same file, provided Commonware opens the partly removed archive at the
  next start; that was not exercised.
- A start under a certificate removes the validator's journal. Votes it held
  above the cut are void in the new term, like the blocks above the cut.
