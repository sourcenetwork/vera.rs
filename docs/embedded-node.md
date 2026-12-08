# Embedded node

`vera_node::EmbeddedNode` runs a validator inside another program. It is the
same node `verad` runs: the same consensus, execution, storage and recovery.
The host calls its JSON-RPC methods in-process instead of over a socket.

This first version hosts a single-validator deployment. Adding validators to an
embedded deployment and changing its membership are not implemented yet. Other
devices of the account can follow the deployment as
[backups](#backup-devices), which validate nothing.

## Starting a node

```rust
let genesis = SoloGenesis { chain_id, operators, devices, timestamp, policies };
let node = EmbeddedNode::start(EmbeddedConfig::new(data_dir, genesis, p2p_listen)).await?;
let status: NodeStatus = node.rpc().call_empty("vera_nodeStatus").await?;
node.stop().await?;
```

`start` returns after startup recovery has completed, the node has applied
the finalized blocks its consensus archive holds (for up to 30 seconds), and
it serves requests. It can be awaited from any async runtime. An active
device with `switching` that lists other devices returns as soon, but its
first proposal waits until it has asked them where they stand, up to
`Switching::answer_timeout` (see
[The wake check](active-term.md#the-wake-check)). A host crate needs no
`recursion_limit` attribute: the node's actor graph is built inside `vera-node`
and the host holds it behind a pointer.

A directory that another node holds, in this process or another, fails with
`EmbedError::DirectoryInUse`. Once its deployment's records are checked or
created, an embedded node locks `.node-hold` in its data directory, before it
changes its term record or consensus storage, and keeps the lock until its
runtime has stopped, so a second embedded node is refused before it touches
either; `EmbeddedNode::resume_stopped` takes the same lock. Commonware's
own lock in `commonware/` is checked just before the runtime takes it, and a
holder of that lock alone that arrives in between is waited for instead.

## Deployment identity

`SoloGenesis` fixes the deployment when its directory is first used:

- `operators` is the administrator: the account's administrative policy. It,
  not the device's validator key, is the authority for administrative
  changes, the device list among them, and it may approve a term change. Its
  keys may be secp256k1, Ed25519 or P-256; see
  [operator keys](consensus-membership.md#operator-keys). For a personal
  deployment it is the account key at a threshold of one: a passkey's P-256
  key, or a P-256 or Ed25519 key the installation is configured with when it
  runs headless. Device keys are not listed in it.
- `devices` lists the transport keys of the account's first devices,
  normally one: this device's `DeviceKey`. They are seeded as the
  deployment's [device list](consensus-membership.md#device-records), a
  majority of whose members approves a switch of the active device
  ([active-term.md](active-term.md#who-signs)): with one device listed the
  account key approves, two listed devices both approve, and of three or
  more `n / 2 + 1` do. `EmbeddedNode::term_approvals_required(&change)`
  gives the count for a change. Later devices are admitted
  with `AddDevice` under the account key. The node adds no key: the host
  lists this device's own transport key itself, and a deployment created
  without it does not list its first device. A key listed twice, or more
  than 16 keys, fails the first start with `SoloError::Genesis`.
- The device's validator key (`validator.key`) is created in the directory and
  becomes the only validator.
- The consensus share is dealt once from operating-system randomness and stored
  in `secrets.json`. `verad devnet` instead derives its share from a fixed
  public seed, which is suitable only for local test networks.
- The genesis uses pipelined, native-only consensus with 256-block epochs.

Reopening the directory reuses the stored genesis (`solo-genesis.json`) and
share. A different chain identifier, operator policy, device list
(`SoloError::Mismatch("devices")`) or validator key is rejected, and so is a
directory that holds a genesis without its share. The device list is
compared in the order given, so a host passes `devices` in the same order at
every start. A first
start interrupted after the share is stored leaves the genesis as
`solo-genesis.pending`; the next start publishes it. Losing
`secrets.json` or `validator.key` makes the deployment unrecoverable; back them
up with the rest of the directory.

Finality proofs verify against `EmbeddedNode::consensus_key()`.

`EmbeddedNode::genesis_id()` is the identifier of the deployment's genesis
block, the parent of block 1, which term changes, device approvals and
anchor registrations name. The node reads it from its genesis record
(`native-genesis.bin`) when it starts, so the active device and its backups
report the same value from `start` on, also once history retention has
pruned block 1 and its light block is no longer served.

## Key material held by the host

By default the validator key and the consensus share are plaintext files in the
directory, protected only by their permissions. A host that keeps secrets in
the operating system's keystore holds them itself instead:

```rust
let deployment = SoloDeployment::create(&genesis, p2p_listen)?;
// Store deployment.record(), deployment.keys().validator_key() and
// deployment.keys().share() in the keystore before the first start.
let node = EmbeddedNode::start(EmbeddedConfig::adopt(data_dir, deployment, p2p_listen)?).await?;
```

`SoloDeployment` is an existing deployment as its host holds it: the genesis
record, which is the content of `solo-genesis.json`, and `SoloKeys`, the
validator key and consensus share. `SoloGenesis` still describes the identity;
`SoloDeployment::create` deals a deployment for one in memory and writes
nothing, and `EmbeddedConfig::adopt` reads the identity back from the record.
On later starts the host rebuilds the value from its keystore with
`SoloDeployment::new(record, SoloKeys::decode(validator_key, share)?)`.

A node started this way signs from memory. It writes the genesis record to the
directory and never the validator key or the share: there is no `validator.key`
and no `secrets.json`. `SoloKeys` prints only the validator's public key, its
byte accessors return buffers that are erased when dropped, and no error
carries key material. The node does not lock or protect its own memory.

The share is checked against the record before anything is stored. Everything
else is checked as for a deployment kept in files: the chain identifier,
operator policy, genesis devices, seeded policies and the validator derived
from the supplied key.

- An empty directory receives the genesis record, written under
  `solo-genesis.pending`, synchronized and renamed, and the node starts that
  deployment from its genesis.
- A directory that already holds the same deployment is opened unchanged.
  Key files left there by an earlier start that kept them in files are not
  removed; the host removes them once the keystore holds the material.
- A directory that holds another deployment fails with `SoloError::Mismatch`,
  and one that holds node state without a genesis with `SoloError::Incomplete`.
- A share that the record's genesis was not dealt with fails with
  `SoloError::ShareMismatch`, and nothing is written.

### The share after the first epoch

Each epoch ends with a resharing ceremony, and the node looks its share up by
epoch. With one validator the ceremony's polynomial is constant, so the dealing
the validator sends itself and the share of the next epoch both equal the share
it started with. A node that keeps its keys in files stores that same value
under each new epoch. The host therefore holds one share for the life of the
deployment, and the node serves it for every epoch.

Two parts of the ceremony are not kept across a restart when the host holds the
keys. The dealer's random seed is drawn again, which changes nothing because a
constant polynomial has no random coefficient. The dealing the validator
received from itself is rebuilt from the share; without it a node restarted
after its dealing was finalized would finish the epoch as an observer and hold
no signing scheme for the next one.

This holds for one validator only. A ceremony that yields a different share,
as one with a second validator does, stops the node: a share that exists only
in the node's memory would be lost with it.

### A second device

`EmbeddedNode::export()` returns the running deployment as a `SoloDeployment`:
the genesis record with the validator key and the newest share, read from the
files or from the material the host supplied. The record names the genesis
devices by their public transport keys, so the export holds no secret beyond
the validator key and the share; a device's transport key never leaves it.
It can be called only in the host process, is not an RPC method and logs
nothing. The host carries the result to another device over its own
protected channel, and that device opens it with `EmbeddedConfig::adopt`.

- The export carries no state. A device that adopts it has the same chain
  identifier, consensus key and validator identity, and an empty chain at
  height 0. Adopting runs the device as the deployment's validator; a device
  that should hold the deployment's state without validating it runs as a
  [backup](#backup-devices) instead, and needs only the genesis record.
- Nothing stops two devices from running the deployment as validator at the
  same time. Each then finalizes its own blocks under the same key, the two
  histories diverge, and both verify against the deployment's consensus key.
  Run the deployment on one device at a time, and move it between devices
  with a [term certificate](active-term.md).
- Without `EmbeddedConfig::switching`, nothing detects it: neither device
  asks the other, neither stops, and a client sees both histories verify.
  With it, each device asks the account's other devices at the addresses its
  host gives, and two that both validate notice each other as soon as one
  can reach the other: a device asks before its first proposal after every
  start and does not propose while another answers as the validator, and an
  active device asks again every `Switching::freshness`. One of the two then stops
  proposing and reports it (`EmbeddedNode::contested`, or
  `EmbeddedNode::demoted` when the other holds a later term), and the host
  settles it with a certificate; the device that follows drops what it
  finalized alone and reports it (`EmbeddedNode::discarded`). Blocks both
  finalized before they reached each other are not prevented. See
  [The wake check](active-term.md#the-wake-check).
- Every copy is a full signing capability. A copy cannot be revoked short of
  creating a new deployment.

## Backup devices

A backup is a second device of the account that keeps the deployment's state
current without validating it. It connects to the active device, the one that
runs as validator, catches up from an empty directory, then receives every
finalized block, verifies its certificate against the deployment's consensus
key, re-executes it and serves reads and proofs from the result. It builds no
block, casts no vote and takes no part in resharing.

```rust
// On the backup. `record` is SoloDeployment::record() of the deployment.
let key = DeviceKey::load_or_create(&data_dir)?;
let backup = EmbeddedNode::start(
    EmbeddedConfig::backup(data_dir, record, p2p_listen, active_address)?,
).await?;

// On the active device, with the backup's key.public_key().
let mut config = EmbeddedConfig::new(data_dir, genesis, p2p_listen);
config.backups = vec![backup_public_key];
```

`EmbeddedConfig::role` is `DeviceRole::Active` by default, which is the node
described in the rest of this document. `EmbeddedConfig::backup` sets
`DeviceRole::Backup` with the genesis record and the address of the active
device's consensus listener.

### What a backup holds

A backup holds the genesis record and its own transport key. It holds neither
the validator key nor the consensus share, in memory or on disk: a start that
names a `deployment` together with the backup role fails with
`EmbedError::Config`, and a directory that keeps `validator.key` or
`secrets.json` fails with `SoloError::Mismatch`. Its consensus scheme can
verify certificates and cannot sign, and `EmbeddedNode::export()` fails on it.

The transport key (`DeviceKey`) authenticates the device to the active device
and signs the device's approvals of term changes
(`EmbeddedNode::approve_term`) and, while the device is active, the
[announcement of its address](#an-active-device-that-moved), each under a
namespace of its own; it signs nothing else. It is the key the device list names the device by. With
`Backup::transport_key` unset it is kept in `transport.key` in the
directory, created on first use and readable only by
its owner; `DeviceKey::load_or_create` returns it before the node starts so
the host can read its public key. A host that keeps keys in a keystore
supplies it instead (`DeviceKey::generate`, `encode`, `decode`), and no file
is written. `EmbeddedNode::identity()` returns the key other devices know a
node by: the transport key on a backup, the validator key on the active
device.

The active device has no separate transport key. Commonware identifies a
validator on the network by its consensus key: a node blocks a peer that sends
votes under a key outside the committee, and the catch-up probe asks the
committee's keys and blocks any other peer that answers. The validator key is
therefore the active device's network identity, and only a backup, which is
in no committee, runs under a key of its own.

### How devices are listed

The deployment's state lists the account's devices by transport key
([device records](consensus-membership.md#device-records)): the genesis
devices, and those the account key admitted with `AddDevice` and has not
removed with `RemoveDevice`. `EmbeddedNode::devices()` returns the list the
node last read from its finalized state as a `DeviceSet`, removed records
included (`DeviceSet::entries`). A start reads the list before it returns; a
node whose read failed answers `EmbedError::DeviceListUnread` until a later
read succeeds, and one a switch left stopped `EmbedError::Interrupted`. The
host supplies what state does not hold: pre-admissions and addresses.

- The active device admits as peers the devices state lists and the keys its
  host pre-admitted, `EmbeddedConfig::backups` and the keys of
  `Switching::devices`, except a key whose record in state is removed and
  its own. It accepts a connection only from an admitted key, after the
  authenticated handshake.
- The devices a node asks where they stand are the entries of its host's
  `Switching::devices` whose record in state is not removed. An entry gives
  a key and an address. Addresses stay host configuration: they are local
  forwarder or LAN addresses, and state holds none.
- `hand_over` names an entry that state lists: a key the host only
  pre-admitted is refused with `TermRefusal::UnknownDevice`.
- `follow` follows an entry that state does not hold as removed at or below
  the certificate's cut (`TermRefusal::UnknownDevice` otherwise, as for
  `hand_over`). A removal above
  the cut is in a block the certificate voids.
- A device removed in state is not admitted, asked or handed to, although
  the host still lists it. A device listed in state whose address the host
  has not given is admitted as a peer and counts for approvals, and is
  asked, handed to and followed once the host supplies the address.

The active device works out whom it admits when its state has been read at
start, after every finalized block that carries requests, and on
`set_devices`:

- Until the start has read the state, it admits nobody. A device that state
  holds as removed therefore cannot connect during startup because the host
  names it.
- A removal drops the device without a host call, and the active device
  disconnects it; an `AddDevice` admits the device the same way.
- When nobody's admission changed, no peer set is registered again.
- When the devices and the committee exceed the peers one tracked set holds,
  the new set is not admitted: only the devices that were admitted and still
  are stay, and the node logs a warning.
- A node started with neither a backup nor `switching` admits no device that
  state lists; see
  [Changing the devices of a running node](#changing-the-devices-of-a-running-node).

A backup reads the list the same way and applies it to the devices it asks
and follows.

A backup needs no reachable address to follow: it dials the active device
at the address it was given and retries while that device is away. Once a
backup has connected, the active device also learns the address the backup
announces and can reach it there after the backup restarts, which a test
that cut the two apart with a relay observed. An active device whose host
gives it a backup's address (`Switching::devices`) reaches that backup when
the backup does not find it; see
[An active device that moved](#an-active-device-that-moved). Backups do not
connect to each other, and a backup admits no device. A backup that follows an active device keeps
receiving its blocks after state removes that device: blocks are delivered
under the validator key, and the device list names transport keys.

A device joins an account in this order:

1. The active device's host pre-admits the newcomer's transport key
   (`EmbeddedConfig::backups`, or `set_devices` on a running node).
2. The newcomer starts as a backup, connects and catches up.
3. The account key approves `AddDevice` with the newcomer's key. From the
   block that lists it, the device approves term changes and may be named as
   a holder by other devices.

A pre-admitted device that state does not list follows the deployment and
has no say in a term change.

### Changing the devices of a running node

`EmbeddedNode::set_devices(backups, devices)` replaces the host's
pre-admissions and address book, `EmbeddedConfig::backups` and
`Switching::devices`, while the node runs. It does not change the device
list: that is state, changed by `AddDevice` and `RemoveDevice`.

- On the active device a newly pre-admitted key is admitted at once, so a
  backup started against its `EmbeddedNode::p2p_addr` connects and catches
  up before the block that lists it. A key the host withdraws is
  disconnected and refused from then on, unless state lists it.
- A pre-admission lasts until the host withdraws it. It is not bounded in
  time: the block that lists the device waits for the account key, which
  needs the user, and a bound would cut a newcomer off in the middle of its
  transfer.
- Once state holds a record of the key, state decides. A removal in state
  drops the device whatever the host pre-admits, also at later starts, for
  as long as the removed record is kept. A host readmits a removed device
  with `AddDevice`, not with a pre-admission.
- A backup admits no device whatever the lists say: it takes the new
  `Switching::devices` as the addresses for the handovers, takeovers and
  follows its host asks for.

`take_over` and `follow` start the node again with the lists it holds then,
on the consensus address the first start bound, so a set given at runtime
outlives both and the devices it names keep dialing the same address.
Nothing is stored: the host passes the lists again at the next `start`, as it
would after a restart.

A refused set changes nothing and fails with `EmbedError::Devices`:

| Refusal | When |
| --- | --- |
| `DeviceRefusal::NotSwitching` | `devices` is not empty and the node was started without `switching` |
| `DeviceRefusal::ListsItself` | `devices` names this device's own transport key |
| `DeviceRefusal::Duplicate` | `devices` names a key twice |
| `DeviceRefusal::Holder` | the set drops the device that holds the newest term this device knows of |
| `DeviceRefusal::Successor` | the set drops the successor of a handover this device announced |
| `DeviceRefusal::Capacity` | the devices and the committee exceed the peers one tracked set holds |
| `DeviceRefusal::NoPeerChannels` | the node was started with neither a backup nor `switching` |

A node started with neither a backup nor `switching` sizes its peer channels
for no peer: a backup would fetch one block per fetch timeout and its state
transfer would wait out a timeout for most requests. Such a node admits no
device at runtime; a host that may add devices starts it with `switching`, or
with a backup listed. A node started with `switching` gets the channel sizes of
a node with peers even while it lists no device.

Commonware's discovery network accepts a connection only from a peer in one of
the newest few peer sets it tracks (four), numbered upwards, and ignores a set
whose number is at or below one it holds; the node registers each epoch's
committee as a set. The node therefore numbers the sets itself instead of by
epoch: each epoch's set takes the next number, and a new list registers the
retained epochs' sets again with it, as many registrations as Commonware
keeps. No set Commonware holds then names a removed device, and it
disconnects that device. Commonware's own interface takes no change to a set
it already tracks, so this is the only way to change admission without a
restart.

The active device's listener must be reachable by its backups, so it cannot
stay on `127.0.0.1` unless the host tunnels the connection to it. The
listener keeps the local discovery settings, which admit loopback and private
addresses. A host that lets the system choose the port, with port 0, reads it
from `EmbeddedNode::p2p_addr` and gives that address to the backups; see
[The consensus listener's address](#the-consensus-listeners-address).

### An active device that moved

A backup dials the address its host configured for the active device, and
the active device's own network dials no backup: Commonware dials an epoch's
committee and its bootstrappers, and a backup is neither. An active device
that starts on another address, as one that binds port 0 does at every
`start`, is therefore not found by its backups. It makes itself known to
them, without a call from either host.

```rust
// On the backup: the host keeps the address for its next start.
let address = backup.active_moved(configured).await;
```

- Every five seconds the active device sends each device of its address
  book an announcement on the term channel: its transport key, the address
  its consensus listener is reached at (`p2p_dialable`, or the address it
  bound) and the time it started, signed with its transport key. The address
  book is `Switching::devices` less the devices state holds as removed, so
  only a node started with `switching` announces itself; a backup named in
  `EmbeddedConfig::backups` alone has no address there.
- A connected backup answers every announcement, and the active device
  remembers it in `term.json` as a follower of the term it holds: in term 0
  any backup that answers, and in a term a certificate started one that
  holds that certificate or a block above its cut.
- A follower that has not answered for one interval is dialed: the active
  device opens a connection of its own to the address its host gave for
  that device, apart from its network and under the validator key. It dials
  again after 10, 20 and 40 seconds and then once a minute, each attempt
  lasting at most ten seconds, until the device answers on the node's
  network. A backup that returns after a long absence with an address that
  no longer reaches the active device is therefore found within about a
  minute. A device that has not followed the term is not
  dialed. It may hold what the term voids, such as the certificate of a
  block it never received, and `follow` clears that before the device takes
  a block of the term; dialed first, it would keep both.
- The backup accepts that connection because it comes from the deployment's
  validator, its only peer. Commonware takes the address the connection's
  greeting announces under the validator key as the validator's address,
  and the backup dials it when the connection closes. From there it follows
  as it did before.
- Over that connection the active device first asks the backup where it
  stands, and announces itself only to a backup its own blocks extend: one
  that knows of no later term held by another device, and whose newest
  block the active device holds. A backup that fails this would stop on the
  active device's blocks (`TermRefusal::LowerTerm`, `TermRefusal::LaterTerm`,
  `TermRefusal::Diverged`), so the active device sends it its status and
  stops admitting it as a peer for as long as the node runs, before it closes
  the connection. Such a backup finds nothing at the address it was pointed
  to, and finalizes nothing, until the device it follows dials it. A backup
  whose newest blocks the active device's term voids learns the term from
  that status and stops with `TermRefusal::LaterTerm`, holding the
  certificate; started again, it rewinds and follows (see
  [Starting as a backup without the certificate](active-term.md#starting-as-a-backup-without-the-certificate)).
  A backup that is ahead of the active device is admitted
  again once the active device holds the block the backup stood on. A later
  term the active device can verify also demotes it, as an answer to its
  wake check does.
- A backup that was reached and did not answer in time, as one that is
  still starting, connects without having been asked, like a backup that
  dialed in by itself. The active device judges both by their answers to
  its announcements on its own network, the first at most one interval
  after they connect, and disconnects one that knows of a later term or
  holds another block than the active device at its height. Until that
  answer such a backup can receive a block it stops on.
- A device that may not propose announces nothing and dials nobody: one
  that announced a handover, one that another device replaced, and one
  that another device answered as the validator.

The backup takes an announcement that is signed by a device the device list
in its state lists and, once it holds a term certificate, by the holder that
certificate names. In term 0 no certificate names a holder, and any listed
device is taken. `EmbeddedNode::active_address()` returns the address of the
newest announcement taken, `None` before one and on the active device, and
`active_moved(known)` resolves with it once it differs from `known`. Nothing
is stored: the host keeps the address and passes it at the next start, in
`EmbeddedConfig::backup` and `Switching::devices`. A host that does not is
found again after each start, as above.

What decides which address a backup dials is Commonware's rule, not the
announcement: the newest address signed by the validator key. Every device
that holds the validator key can therefore point a backup that is not
connected at itself, as it could already finalize blocks; the announcement's
signature decides only what `active_address` reports. Among devices that
keep to the rules, the checks above are what keeps a replaced device from
taking a backup from the device that replaced it.

When both devices moved, neither finds the other: the backup dials an
address the active device left, and the active device dials one the backup
left. The same holds for a backup that has not followed the term the active
device holds, and for one that last answered a device that has since lost
its directory. One host then supplies one address. `set_devices` on the active device
with the backup's new address takes effect at its next attempt, without a
restart; or the backup is started with the active device's new address.

`crates/vera-node/tests/embedded_active_moves.rs` runs an active device and
a backup in one process on loopback, stops the active device and starts it
on another port. The active device announces itself one second after it
starts and dials a device that has not answered five seconds later; in one
run the backup took the announcement 1.5 seconds after it was dialed and
then received the active device's next block. The same test then restarts
the backup with the old address in its configuration, and it is found the
same way. Without the dialing the backup received nothing within the
test's 60 seconds. A backup that holds the certificate of a block it never
received and has not followed the new term is not dialed by the new holder
(`embedded_term_faults.rs`): dialed, it served a certificate of the old
term for the new term's block. Devices behind forwarders, a backup turned
away and a backup judged on the node's network were not exercised on a
node; the rules that take an announcement, remember a follower and stop
admitting a device are covered by unit tests.

### Devices behind a forwarder

A device that the others reach at an address other than its listener's,
through a local forwarder that tunnels to it or through address translation,
sets `EmbeddedConfig::p2p_dialable` to that address. Once two devices have
connected, each dials the address the other announces, not the one it was
configured with: the listener's address, or `p2p_dialable` when it is set.
The address a device announces must therefore reach it from every other
device. A host that runs one forwarder on each device for each other device
gives the forwarders to one device the same port on every device. The
backup's `active` address and `Switching::devices` name the same forwarded
addresses, so the term exchange goes through the forwarders too.

`crates/vera-node/tests/embedded_forwarded.rs` runs two devices in one
process that reach each other only through forwarders on other ports. With
the active device's forwarder dropped, the backup finalized nothing for ten
seconds, so it did not reach the active device at its listener either, and
once a forwarder opened again on the same port it caught up. Without
`p2p_dialable` the same backup reconnected at once, at the active device's
listener. A handover and takeover went through the forwarders, and the
device that then followed reconnected the same way after its forwarder was
dropped and opened again.

A forwarded address that changes takes a restart. A device learns another
device's address from that device once they connect and keeps it until it
restarts, and Commonware's discovery network has no call that
replaces a known peer's address while it runs. A new address therefore needs
a restart of the device that announces it, with the new `p2p_dialable`. A
backup whose address the active device's host names is then
[found by it](#an-active-device-that-moved), which was not exercised
through forwarders; any other device that dials the old address is
restarted with the new one in its configuration. In
the test, a backup restarted alone with the new address connected once and
then, after its forwarder was dropped and opened again, did not reconnect
within ten seconds, which agrees with Commonware's tracker: it replaces the
configured address with the one the active device still announced. Avoiding the
restarts would take a network that the host can give a peer's current
address while it runs, such as Commonware's lookup network, which takes every
peer's address from the application instead of from the peer.

A listed backup is a secondary peer of every epoch. It receives what the
active device sends to all connected peers (votes, certificates, new blocks
and gossiped requests, the last of which it drops) and the answers to its own
requests for blocks, state ranges, history chunks and the epoch probe. Each
channel keeps the per-peer rate limit it has for a validator. The active
device's queues are not resized: a tracked set may hold up to 25 peers with
256-block epochs, and the validator and its backups must fit in it, or the
start fails. A backup's queues grow by one burst per channel for the active
device it dials.

### Catching up and staying current

A backup started on an empty directory asks the active device for its newest
finalized block, transfers the authenticated state at that revision, imports
the finalized history of that revision's epoch, from the epoch's first block
and the block before it, and then follows. `start` returns once this has
completed: the backup serves current reads and proofs, and receipts and light
blocks from the first block of that epoch on. It fails with
`EmbedError::Stopped` if the active device does not answer within
`EmbeddedConfig::catch_up_timeout` (5 minutes by default), or if the transfer
and import then take longer than that again.

A backup learns the device list from the state it transferred. Until `start`
returns it knows only the active device's address; afterwards it applies the
list in its own state, as every node does, to the devices its host names and
to the changes it is asked to approve. A test started a backup in an empty
directory against an active device whose genesis listed only itself, and the
backup held the device that `AddDevice` had listed once it had caught up
(`embedded_device_list.rs`).

The older history is imported after `start` has returned, in the background,
from the newest record down to the active device's floor, or to genesis while
the active device keeps all of it. Each record is checked against its
finality certificate and against the record above it before it is stored, and
the backup serves the records of an epoch once it holds the whole epoch.
`vera_nodeStatus` reports the oldest revision the backup serves as
`historyFloor`, and `backfilling` is true until the import has ended. Below
`historyFloor` a backup answers as for history that retention removed: a
receipt lookup returns `null`, and height-based reads fail with code `4444`. A
host that needs an older receipt from this device waits until `historyFloor`
is below it, or asks the active device. A backup that stops continues the
import where it stopped at its next start; see
[snapshot recovery](snapshot-recovery.md#history-below-the-selected-epoch).

A backup that restarts continues from its own directory. It first asks the
active device how far the deployment has advanced, for up to 30 seconds, so a
restart while the active device is away takes that long. If the deployment
is so many epochs ahead that the active device may have pruned the backup's
next block, the backup transfers the state again instead of asking for blocks
that are gone, and imports the history it missed. With the default epochs of
256 blocks and retention of 512 consensus revisions that is two epochs, which
an idle deployment finalizes in 43 to 85 minutes. The backup judges this by
its own `EmbeddedConfig::pruning`, so the devices of an account should share
one retention setting.

A backup that is behind when the active device crosses an epoch boundary
receives certificates of an epoch it has not entered. Commonware's
orchestrator drops such messages and only fetches the epoch's last block, so
the backup keeps the newest 256 of them, within 1 MiB, on the certificate
channel and hands them to consensus again once it has entered their epoch. It finalizes the
blocks they certify from its own buffer of recent blocks, also when the
active device has stopped meanwhile.

The channel a catching-up device fetches finalized blocks and certificates
on keeps at least the daemon's burst on every node with a peer, whatever
`channel_burst` says: with a burst of one, all but one of the answers to its
parallel requests are dropped and it advances by one fetch timeout per
block. The four channels that transfer state and the one that transfers
history keep a burst of at least eight on such a node, the requests a
transfer keeps outstanding for each database, for the same reason, and the
epoch probe channel, on which a backup first learns where the deployment
stands, a burst of at least four; see
[snapshot recovery](snapshot-recovery.md).

While the active device is away a backup keeps serving the state it has.
Once it has finalized the blocks it already holds certificates for, it
finalizes nothing more, its height stays there, and
`vera_nodeStatus` reports `peerCount` 0. Clients that require fresh state
refuse it after their freshness limit, as they would for a stopped
deployment. The finality watchdog (`EmbeddedConfig::watchdog_stall`, 10
minutes by default) stops a backup only when it is connected to the active
device and still receives no finalized block for that long; the host restarts
it, and the restart re-synchronizes if needed.

A backup re-executes every block and compares the result with the state the
block commits to. A certified block that does not reproduce its committed
state is not applied: Commonware's stateful actor panics on it, which stops
the node, and a restart meets the same block again. The backup's directory
keeps the state of the block before it. This follows from the code and has
not been exercised by a test, which would need a validator that certifies an
invalid block.

### What a backup refuses

A submission (`vera_sendNativeTx`) fails on a backup with the
retryable code `-32002` and the data `{"retryable": true, "role": "backup"}`;
`LocalRpcError::is_backup_refusal` identifies the response. Nothing is
admitted or forwarded: the host sends the request to the active device.
`vera_call` and `vera_simulateNativeCall` run on a backup as
on any node, against its own state.

### Limits of this version

- A backup becomes active only through a term certificate; see
  [Terms and the active device](active-term.md). Opening a backup's directory
  as the validator with `EmbeddedConfig::adopt` alone records no switch, and
  the device that was active does not learn of it.
- Nothing enforces a single active device beyond the term. Two devices
  started as active each finalize their own blocks under the same key and
  fork the deployment while they cannot reach each other, as described under
  [A second device](#a-second-device). Both use the validator key as their
  network identity, so they cannot connect to each other as validators; they
  find each other only through the term check of devices configured with
  `switching`.
- A backup is as current as its connection. A request finalized on the active
  device while a backup is disconnected is absent from that backup until it
  reconnects, and a device lost before then takes the request with it.
- The first start needs the active device. A backup cannot be created from
  another backup.
- The device list changes only through blocks, so admitting or removing a
  device needs an active device and the account key. Pre-admissions and
  addresses are host configuration, are not stored, and are each device's
  own.
- The first start transfers the state and imports one epoch of history, at
  most 257 records with the default epochs, so its length does not grow with
  the deployment's age; the rest of the history follows in the background.
  Measured on the Apple M5 Max of [Memory](#memory) with a release build,
  both nodes in one process on loopback, the active device idle, other builds
  running and one run each, with
  `PROFILE_BLOCKS=<blocks> PROFILE_IDLE_SECONDS=1 PROFILE_SETTLE_SECONDS=0 cargo test --release -p vera-node --test embedded_backup_profile -- --ignored --nocapture`:

  | Deployment | `start` returned | History imported to genesis |
  | --- | --- | --- |
  | 401 blocks | 1.8 s | 2.9 s |
  | 1,601 blocks | 1.7 s | 8.2 s |
  | 4,001 blocks | 2.2 s | 19.0 s |

  Both columns count from the call to `start`. The import takes about 4.5 ms
  a record, so the default retention's 16,384 records would take about 75
  seconds; that figure is computed, not measured. Before this version, on the
  same machine, `start` returned after 3.6 s at 401 blocks and between 10.9 s
  and 61.1 s in five starts at 1,601 blocks. The history import was linear,
  about 5 ms a record; the spread came from the epoch probe, which retried for
  up to 53 s before the state transfer began (see
  [snapshot recovery](snapshot-recovery.md)). The 13.8 s and 118 s this
  section reported before, from one run each on a laptop, are consistent with
  that but were not reproduced.
- In the same setting a backup following an idle deployment processed the
  active device's 6 blocks a minute and added 1.9 MB an hour to its directory
  over 5 minutes, against 1.8 MB for the active device, and the process's
  resident memory was 46 MiB with the active device alone and 63 MiB with the
  backup beside it. A backup's memory was not measured in a process of its
  own.
- A device reached through a forwarder or address translation announces
  that address with `p2p_dialable`, and every other device must reach it
  there. Changing it takes a restart of the device; see
  [Devices behind a forwarder](#devices-behind-a-forwarder).
- An active device that moved finds only the backups that followed it in
  the term it holds and whose current address its host has, and only while
  it runs with `switching`. A backup that is not connected follows
  whichever device holding the validator key reaches it first; see
  [An active device that moved](#an-active-device-that-moved).

## Post-quantum finality and credentials

`EmbeddedConfig::finality_pin` carries the deployment's
`Mldsa65ActivationPin`; a node started with one verifies finality across the
ML-DSA-65 activation and stores the pin beside its evidence.
`EmbeddedConfig::transport` (`HostTransport`) hands the node its validator
and device transport seeds in memory, the anchor of its certified device
binding and the RPC source a backup refreshes that binding from. The source
establishes no trust: the node verifies what it fetches under the
deployment's finality.

A device takes the deployment over under keys it made itself with
`EmbeddedNode::nominate` and `EmbeddedNode::succeed`, and then runs as
`DeviceRole::Successor` (`EmbeddedConfig::succeeding`): its device key is
its consensus identity, its voter seed stays in `mldsa65-voters/`, and it
holds no consensus share and no other device's key. See
[a keyless switch](active-term.md#a-keyless-switch). A validator whose
committee no longer names it refuses to start
(`TermRefusal::NotInCommittee`).

The custody steps of a stopped home run without starting the node:
`migrate_legacy_solo_custody` and `migrate_legacy_mldsa65_solo_custody` move
plaintext key files into host custody, `prepare_solo_transport_pin`,
`install_solo_transport_pin` and `export_retired_solo_transport_proof`
carry the transport evidence of a planned switch, and `RetirementWatch`
reports the outgoing voter's certified retirement (`PlannedVoterRetirement`). See [post-quantum](post-quantum.md).

### Moving a deployment to hybrid transport

A deployment created without a validator transport seed starts classical.
To move it to hybrid transport, the operator enrolls the validator's
transport key (`EnrollMldsa65TransportKey`) and each backup's device key
(`EnrollDeviceTransportKey`) and chooses the activation epoch `A`; the
digest of the directory of epoch `A` is the pin's commitment. The host
stops the active device, calls `prepare_solo_transport_pin` on its
directory, and starts it again with the validator seed in
`HostTransport::validator`; each backup with a device key does the same
with its device seed in `HostTransport::device`. The directory is
published during epoch `A - 2` (`PublishMldsa65TransportCheckpoint`).

`prepare_solo_transport_pin` takes the deployment's genesis ID, `A` and
the commitment. It refuses another deployment's directory, a home that
already holds a different pin (it already moves to hybrid transport), and
a pin whose boundary, the last block of epoch `A - 1`, is the next block to
finalize or already finalized. Preparing the same pin again changes
nothing. On a deployment hybrid from genesis it prepares the capture of a
successor directory the same way.

A backup without a certified device binding is reached over the classical
suite during epoch `A` and cut off from epoch `A + 1`. During epoch `A` the
active device lists it: `vera_nodeStatus.transport` names the epoch in the
device's `cutOffAt`, `EmbeddedNode::transport_cut_offs` returns it as a
`TransportCutOff` (device key, role, epoch, `CutOffReason::Unbound`),
`EmbeddedNode::transport_cut_off_watch` lets the host wait for one with
`TransportCutOffs::due`, and the node logs a warning naming the device and
the epoch. A device listed with a binding is not reported. The host keeps
the device by enrolling its key and giving it the seed before epoch `A + 1`;
a device cut off follows again once it does. The list empties once the
epoch evicts the classical suite.

## Calling the node

`EmbeddedNode::rpc()` returns a `vera_jsonrpc::LocalRpc`. It dispatches into the
method table the network server uses, so results, errors and method-level
limits are the same: proof admission slots, request deadlines and the
retryable `-32002` response all apply. `LocalRpcError::is_retryable` identifies
that response.

Method bodies run on the node's runtime, not on the caller's. The futures that
`LocalRpc` returns can be awaited from any executor, including one that is not
Tokio, and from any thread. After the node stops they fail with
`LocalRpcError::Stopped`.

- `request` and `call_empty` take positional JSON parameters and decode the result.
- `request_raw` returns the result as JSON text, so a host can apply its own
  response byte limit. Transport limits (request size, batching,
  per-connection subscriptions) belong to the network server and do not apply
  in-process.
- `subscribe` returns a `LocalSubscription`; `vera_subscribeHeaders` delivers
  each finalized header. Dropping the subscription ends it, and it ends when the
  node stops. A consumer that falls more than 64 headers behind skips to the
  oldest retained header and keeps receiving; heights show the gap, and
  `vera_getLightBlock` fills it.

Set `EmbeddedConfig::rpc_listen` to also serve the same methods over the
network. It is off by default. `start` binds the address before it starts the
node thread, so an address in use fails the start with `EmbedError::RpcBind`.
`EmbeddedNode::rpc_addr` returns the bound address, or `None` without a
network listener. A host that wants a system-chosen port sets port 0 and reads
the port from `rpc_addr`; nothing releases the port between choosing and
binding it, so no other process can take it. `take_over` and `follow` keep the
socket open while the node restarts in place, so the address does not change.

## Threads

The node runs on a dedicated thread with its own Commonware runtime. The host's
runtime is not used. Every other thread of the node is created by the node
thread or by a thread it created.

| Group | Name | Count | Bound | Started |
| --- | --- | --- | --- | --- |
| Node thread | `vera-node` | 1 | fixed | by the thread that calls `start` |
| Async workers | `tokio-rt-worker` | `worker_threads`, default 2 | `EmbeddedConfig::worker_threads` | when the runtime is built |
| Blocking threads | `tokio-rt-worker` | 0 to `max_blocking_threads`, default 512 | `EmbeddedConfig::max_blocking_threads` | on demand, by the node thread that submits the work; they exit after ten idle seconds |
| Verification pool | unnamed | `verification_threads` | `EmbeddedConfig::verification_threads` | at startup |
| History store | `regolith-compaction-0` | 1 | fixed: Vera opens Regolith with one background worker, which flushes and compacts, and without its log-writeback thread | when the history store opens at startup |

The verification pool checks native request signatures and digests blocks.
`EmbeddedConfig::new` sets `verification_threads` to the machine's available
parallelism, at most four, which is what the daemon uses. The field holds the
resolved number, so the count does not change if the host later narrows the
CPUs the node may use.

The node starts no Commonware dedicated thread. In the pinned Commonware only
QMDB recovery on more than one task (the partitioned index build and the
authenticated journal's replay) spawns them, and Vera's stores recover
serially. Storage operations, name resolution, history reads and the reshare
verification task use the blocking threads, and so does the replacement worker
that the runtime starts when a worker blocks in place. The node uses no
process-global thread pool: the verification pool is private to the node, and
BLS arithmetic is built without its own pool.

`EmbeddedConfig::thread_budget()` returns these counts as a `ThreadBudget`.
`persistent()` is the number of threads that live as long as the node, and
`max()` adds the blocking bound.

```rust
let mut config = EmbeddedConfig::new(data_dir, genesis, p2p_listen);
config.worker_threads = Some(1);
config.max_blocking_threads = Some(16);
config.verification_threads = 1;
config.thread_setup = Some(ThreadSetup::new(move || pin_to(&edge_cpus)));
let budget = config.thread_budget();
```

`thread_setup` runs once per `start`, on the node thread, before the runtime is
built and so before any other thread of the node exists. If it returns an
error, `start` fails with `EmbedError::ThreadSetup` and no other thread was
started.

In-process calls do not add threads outside this set. `LocalRpc` queues a call
on the node's runtime and waits for the result; the calling thread starts
nothing, and blocking work done for the call starts from a node thread.

What a thread passes on to the threads it creates depends on the platform:

- **Linux.** A new thread inherits its creator's CPU affinity mask. A mask that
  `thread_setup` applies with `sched_setaffinity` therefore holds for every
  thread in the table. `crates/vera-node/tests/embedded_thread_affinity.rs`
  checks this for every thread the process gains, and that their number stays
  within the budget.
- **macOS.** There is no CPU affinity mask to inherit, so a node cannot be
  confined to a set of cores this way. The ordering and the counts above still
  hold.
- **Windows.** A thread affinity mask applies to the thread it is set on; new
  threads start from the process affinity mask. `thread_setup` therefore places
  only the node thread.

CI runs the embedded test targets on Linux and on macOS arm64. Windows is not a
supported host: nothing builds or tests the node there.

The inventory covers the default build. The optional `nuclei-rpc` transport
uses a process-global proactor and is not covered.

## Seeded policies

`SoloGenesis::policies` lists ACP policies the deployment starts with. Each
entry names its definition, the DID recorded as its owner and the owner's
nonce; the policy ID is derived from the three
([policy-ids.md](policy-ids.md)), so a host computes it with
`vera_client::predict_policy_id` before the deployment exists. Two hosts that
seed one definition under different owner keys get different IDs.

The list is part of the deployment's identity: reopening a directory with a
different list is refused. A list that does not compile, or yields one
ID twice, is refused with `SoloError::Policies` before anything is
stored, so a corrected list starts in the same directory. A seeded policy
records no creating transaction, worker or creation revision.

## Shutdown

`stop` ends the node between views and waits for its thread. It first holds
back new proposals, then waits up to two seconds for the blocks already
proposed to finalize, and only then drops the runtime. Dropping an
`EmbeddedNode` requests the same stop without waiting.

When `stop` returns, with `Ok` or with an error, no thread of the node runs
and its directory can be opened at once. That includes a node whose
`take_over` or `follow` the host dropped midway: the node owns the thread it
was stopping, or the one it had started, and `stop` waits for it and joins it.
A host therefore never needs to watch `.node-hold`. Three cases leave a
thread that nobody joins: a dropped `EmbeddedNode`, a `stop` dropped before
it returned, and a `start` dropped before it returned. The thread then stops
by itself after the same two seconds and its runtime's teardown, and until it
has, a start on the directory fails with `EmbedError::DirectoryInUse` and can
be repeated. See
[a cancelled switch](active-term.md#a-cancelled-switch) for what the node
accepts after one.

The wait matters for the next start. Commonware does not replay a validator's
own votes after a restart, so a lone validator that stopped after voting for a
block and before storing that block's certificate waits out the certification
timeout, 4 s by default, before its next block. A stop that outlasts the two
seconds, a crash and a killed process can still leave the node there; the
node recovers by itself and loses nothing, but the first write after that
start is late by the timeout.

Stopping still has no storage shutdown protocol: the stores rely on the same
recovery path as an interrupted daemon.

### A killed process

`embedded_crash.rs` and `embedded_crash_term.rs` in `crates/vera-node/tests`
kill a process running embedded nodes at each step they persist and start
the same directories again. It
uses the crash points of fault-injection builds: the test names a point in
the data directory's `crash-at` file, and the process aborts there. The
points and what the next start was shown to do:

| Killed | Next start |
| --- | --- |
| first start in files, after the share and the pending genesis are stored (`solo-dealt`) | publishes the genesis and starts |
| first start, after the state journals are initialized under the genesis intent and before `native-genesis.bin` (`native-genesis`) | initializes again under the intent and starts |
| adoption, or a backup's first start, after the record is stored as pending (`solo-record`) | publishes the record and starts; no key file is written |
| after a block carrying a request was proposed (`proposed`) | the request either finalized once or was dropped with the pool, and is taken again unchanged |
| while a finalized block is committed, after the ACP journal and before the others (the daemon's `module-commit-crash`) | applies the block once |
| after finalized history is written and before the index publishes it (`history-before-index`) | serves the request once |
| a backup during snapshot catch-up, after the first imported history record (the daemon's `snapshot-import-crash`) | completes the catch-up |
| a backup importing older history in the background, after it lowered its floor by an epoch (`backfill-lowered`) | starts at that floor and imports the rest |
| after a handover is announced (`handover-announced`) | refuses to validate with `TermRefusal::HandedOver`, and the change is certified and taken over |
| a backup after it stored the change it approves and before the host has the approval (`term-approved`) | refuses another change for that term with `TermRefusal::Approved` and gives the stored approval again |
| after a takeover is accepted (`takeover-accepted`) and after the start under it decided to clear consensus storage (`seating-decided`) | starts as the validator in the new term |
| a rewind after the discarded submissions are reported (`rewind-reported`) and after history is cut back (`rewind-cut`) | completes the rewind and reports each submission once |

After each restart the test checks that every request the killed process saw
finalized has a receipt that verifies, that its signer's sequence moved past
it once, and that sending the signed request again is refused. A kill while
Commonware destroys or refills an archive, or inside a journal write, is not
among the points. The node's admission by the device list has no point:
admission is worked out again from state at every start.

Once the node has stopped, by `stop` or by itself, its directory is free and
another node can start on it. That holds while clones of its `LocalRpc` are
still alive: the node releases the method table they share, and their calls
return `LocalRpcError::Stopped`.

`failed` resolves if the node stops by itself. An embedded node never exits the
host process: the finality watchdog stops the node with an error instead. It
trips when the node has finalized before and then finalizes nothing for ten
minutes, checked every 30 seconds. An idle node keeps finalizing heartbeat
blocks, so idleness is not a stall.

## Files and ports

Everything is under `EmbeddedConfig::data_dir`: `validator.key`, `secrets.json`,
`solo-genesis.json`, `native-genesis.bin`, `commonware/` and
`history/regolith/`, and `term.json`, which records the
[term](active-term.md#what-a-device-stores) and the role consensus storage was
last opened in. A start that clears consensus storage for a switch also keeps
`kept-finalizations` there until it is done; see
[Consensus storage across a switch](active-term.md#consensus-storage-across-a-switch).
The first two are absent when
[the host holds the key material](#key-material-held-by-the-host) and on a
[backup](#backup-devices), which keeps `transport.key` instead unless the host
holds that key too. The directory must not be shared with another store; a host
that also embeds DefraDB gives each its own directory.

With the `post-quantum` feature the directory may also hold
`mldsa65-activation.json` and `committee-evidence/` (the finality pin and the
committees verified under it), `mldsa65-voters/` and `mldsa65-transport/`
(owner-only ML-DSA-65 seeds the host did not supply in memory) and
`device-transport-proof.json` (a backup's certified transport binding); see
[Post-quantum finality and credentials](#post-quantum-finality-and-credentials).

A single validator dials no peers, but the consensus network still binds
`p2p_listen`. The listener cannot be switched off: Commonware's
`authenticated::discovery` network takes a required listen address, always
starts its listener actor, treats a failed bind as fatal and stops when the
listener stops. The node's other actors are wired to that network, so it
stays.

For a deployment that no other validator reaches, pass `127.0.0.1:0`. The
listener then binds loopback on a port the operating system chooses, so the
host reserves no port and nothing outside the machine can connect;
`EmbeddedNode::p2p_addr` reports the port. A
connection from the same machine is accepted only from a peer the node tracks,
after the authenticated handshake. Use another address only when other
validators or the account's backups must reach the node. A node that they
reach at another address, through a forwarder or address translation,
announces that one with `p2p_dialable`; see
[Devices behind a forwarder](#devices-behind-a-forwarder).

The embedded listener states the local discovery settings, which admit
loopback and private addresses, instead of the daemon's recommended profile
([settings](operating.md#configuration-knobs-operators-own)). `EmbeddedConfig`
does not expose them.

### The consensus listener's address

`EmbeddedNode::p2p_addr` returns the address the consensus listener is bound
to, with the port the system chose when `p2p_listen` asked for port 0. It is
the address another device dials, unless the node announces `p2p_dialable` in
its place. A host that sets port 0 starts the active device, reads the
address and gives it to its backups (`EmbeddedConfig::backup`) and to the
other devices' `Switching::devices`; it reserves no port itself.

`start` binds `p2p_listen` before it starts the node thread, so an address in
use fails the start with `EmbedError::P2pBind`. Commonware's network binds its
listener itself and does not report the address, so the node binds first to
learn the port and releases it to Commonware's listener as the node's runtime
starts. Between the two binds the port is free: another process that takes it
in that moment fails the start with `EmbedError::Stopped`, as an explicit
address in use would without the first bind. A failed start is retried with
port 0 again. Nothing short of a Commonware network that accepts a bound
listener, or reports the one it bound, closes that window.

`take_over` and `follow` start the node again on the address the first start
bound, so `p2p_addr` does not change across a switch and the other devices
keep dialing it. The port is free while the node restarts in place, the
moment any explicit address is. A new `start` with port 0 chooses a port
again. A restarted active device makes itself known to the backups its host
has addresses for ([An active device that moved](#an-active-device-that-moved)),
and a restarted backup dials the active device itself. When both restarted
on new ports, one host gives the other device's new address, or both
configure explicit ports.

## Disk

`EmbeddedConfig::pruning` sets how much consensus archive and state journal the
node keeps. The default, `EmbeddedConfig::RETENTION`, keeps 512 revisions of
consensus archives (two epochs) and 256 of state journals, pruned every 64
revisions. `None` keeps everything, as the daemon does without a `[pruning]`
section. A lone validator has no peer that needs older consensus data from it.

Finalized history, which serves receipts and historical lookups, has its own
setting. `EmbeddedConfig::history_retention` names how many revisions below the
head it keeps: by default `EmbeddedConfig::HISTORY_RETENTION`, 16,384 revisions,
64 epochs of 256 blocks, or 45.5 hours of heartbeats at the default 10 s.
`None` keeps all of it, and then it is what still grows. The node removes older
records on the same cadence as consensus pruning; the oldest revision it keeps
is the first of its epoch. Receipts and light blocks below it are unavailable on
every device of the account: `vera_getReceiptProof` returns `null` for such a
submission, as for an unknown one, and height-based reads fail with JSON-RPC
code `4444`. A caller that names the head it read before sending the submission
gets `4444` for the receipt too (see
[pruned receipts](history-storage.md#pruned-receipts)). The value must be at least `minimum_history_retention` for the
deployment, 2,560 revisions with 256-block epochs, or `start` fails with
`EmbedError::HistoryRetention`. A backup started on an empty directory imports
the history behind the active device's newest block down to the active device's
floor, after it has started, and keeps the same window. See
[retention and the floor](history-storage.md#retention-and-the-floor).

Its length does not lengthen a start: a start rereads the newest 1,024
revisions and at most 128 epoch boundaries, which took about 15 ms of history
recovery on an Apple M5 Max whether the history held 10,000 revisions or
1,000,000. A start checks the
whole chain, at about 4 µs a revision, after a backup imports history and after
a crash that left finalized history ahead of the recovered state by revisions
carrying requests. See
[the validated head](history-storage.md#the-validated-head).

Measured on an Apple M5 Max with a release build: an idle node at the daemon
cadence (`pacing: None`, about 6.6 revisions a second) for five minutes, about
1,970 empty revisions, one run each.

| Retention | Directory after 5 min | Growth per revision | Of which finalized history |
| --- | --- | --- | --- |
| none | 10.6 MB | about 5.1 kB | about 1.05 kB |
| 512 consensus, 256 state | 5.3 MB and levelling off | about 1.05 kB once the window is full | about 1.05 kB |

At the default heartbeat of one revision every 10 s, 360 an hour, that is
about 1.8 MB an hour without retention and about 0.4 MB an hour with it, all
of it finalized history. Both figures are computed from the per-revision
growth above, not measured at this cadence; the retention window takes about
85 minutes of idling to fill, and until then the node grows at the first
rate. Revisions that carry requests are larger.

The history store itself, measured on the same Apple M5 Max with a debug
build, one run: a solo deployment at the daemon cadence (about 5.7 revisions a
second in this build) with `history_retention` at its minimum of 2,560.

| Revisions | History directory | Per revision |
| --- | --- | --- |
| 100 to 1,495, idle | 0.11 MB to 1.69 MB | 1.13 kB |
| 1,501 to 1,702, 100 policy writes | 1.70 MB to 2.01 MB | 1.9 kB a revision carrying one write, after the idle growth of the other 101 |

All of it was still in the write-ahead log, below the 4 MiB write buffer. Once
the floor began to move, near revision 2,816, the directory reached 3.63 MB,
fell to 2.61 MB at revision 3,321 when the write buffer was flushed and
compacted, and grew again to 4.38 MB at revision 4,817, where the run ended.

Whether the directory stops growing was measured with the release-build cost
fixture (`retention_cost_against_a_moving_floor` in `vera-node`), which appends
idle revisions under the embedded history budgets with a maintenance pass every
64 revisions; its records grow the log by 1.23 kB a revision, close to the
node's 1.13 kB. Regolith's background compaction reclaims the swept records
without help: the directory rises and falls but does not trend upward.

| Retention | Revisions | Directory once the floor moves | After a full compaction |
| --- | --- | --- | --- |
| 2,560 | 20,000 | between 2.5 MB and 8.5 MB | 1.21 MB |
| 16,384 (default) | 80,000 | between 9.6 MB and 25.5 MB; 11 MB to 19 MB over the last 20,000 | 7.68 MB |

The falls come with the store's own flushes and compactions, about every
12,000 revisions with the default retention: 33 hours of heartbeats, or about
30 minutes at the daemon cadence. Until then the swept records still occupy
the directory.

A maintenance pass, with synced writes in the same fixture: about 3 µs when
the floor does not move; 7.4 ms on average and 11.9 ms at most over 68 passes
that raised the floor by an epoch and swept its 256 heights; 19 ms for a first
pass that raised the floor by four epochs and swept 1,024 heights.

## Memory

`EmbeddedConfig::sizing` sets the two allocations a node makes when it starts,
before any request. The embedded defaults are `NodeSizing::EMBEDDED`; the
daemon uses `NodeSizing::DAEMON`.

| Size | Embedded default | Daemon |
| --- | --- | --- |
| `channel_burst`: burst of each peer channel's rate limit | 1 | 64 |
| `page_cache_pages`: 4 KiB pages shared by the state and consensus journals | 256 | 4,096 |

Commonware allocates each of the 16 peer channels an inbound queue of tracked
peers times the burst, and the router the sum of those, whether or not a peer
connects. A solo deployment tracks 100 peers, so a burst of 64 reserves about
56 MiB for a validator that has none. The embedded sizes assume no peers; a
deployment that gains validators needs the daemon's. A node with a backup or
an active device to follow keeps the daemon's burst on the block-fetch
channel, about 3.5 MiB of it, and a burst of eight on the eight state and
history transfer channels, by the same proportion about 3.5 MiB more, and a
burst of four on the epoch probe channel, about 0.2 MiB more, so a backup can
catch up. The last two figures are computed, not measured.

Measured with
`PROFILE_WRITES=1000 cargo test --release -p vera-node --test embedded_solo_profile -- --ignored --nocapture`
on an Apple M5 Max (18 cores, 64 GiB, macOS 27.0.1), one run per row, selected
with `PROFILE_CHANNEL_BURST` and `PROFILE_PAGE_CACHE_PAGES`. Memory is the peak
resident size of the test process, which measured 8.0 MiB before the node
started. The restart is a stop followed by a start on the same directory.

| Burst | Cache pages | After start | After 1,000 policy writes | Receipt p50 | Restart |
| --- | --- | --- | --- | --- | --- |
| 64 | 4,096 (daemon) | 105.7 MiB | 132.8 MiB | 193 ms | 436 ms |
| 1 | 4,096 | 50.2 MiB | 75.0 MiB | 191 ms | 424 ms |
| 1 | 1,024 | 38.8 MiB | 62.8 MiB | 195 ms | 441 ms |
| 1 | 256 (default) | 35.3 MiB | 59.7 MiB | 195 ms | 453 ms |
| 1 | 64 | 34.8 MiB | 59.3 MiB | 194 ms | 483 ms |

Below 256 pages the saving is under 1 MiB. The state these runs build is small
(1,000 policies), so they do not show what a small cache costs once the state
no longer fits in it.

`EmbeddedConfig::history_memory` bounds what the finalized-history store keeps
in memory. The embedded defaults are `HistoryMemory::EMBEDDED`; the daemon
keeps Regolith's own sizes.

| Budget | Embedded default | Daemon |
| --- | --- | --- |
| `block_cache_bytes`: decompressed table blocks kept for reads | 8 MiB | 512 MiB |
| `write_buffer_bytes`: records held before a flush | 4 MiB | 64 MiB |

Both fill with use, the cache on reads and the buffer as revisions finalize.
Regolith also keeps flushed buffers for reuse, so memory attributable to the
write buffer can reach a few times its budget. A smaller buffer flushes more
often and writes smaller tables.

Everything else about the store is as the daemon opens it, including the
64 MiB value limit and the background worker. Regolith's `Options::embedded()`
preset is not used: it caps a value at 256 KiB, and one history record holds a
whole block, up to 17 MiB, with its receipts. A record larger than the write
buffer is accepted and stays in memory until it is flushed. A block cache of
zero disables the cache. `start` rejects a write buffer of zero, the one size
Regolith refuses.

The table below predates `NodeSizing` and was taken with the daemon's start-up
sizes. Measured with
`cargo test --release -p vera-node --test embedded_solo_profile -- --ignored --nocapture`
on an Apple M5 Max (18 cores, 64 GiB, macOS 27.0.1), two runs of the first row
and three of the second. The first row sets `PROFILE_HISTORY_CACHE_MIB=512 PROFILE_HISTORY_BUFFER_MIB=64`.
The figures are the peak resident size of the test process, which holds the
node, the test harness and its Tokio runtime; that process measured 8.3 MiB
before the node started.

| History budgets | After start | After 100 policy writes | After 30 s idle |
| --- | --- | --- | --- |
| 512 MiB cache, 64 MiB buffer | 107.2 to 109.6 MiB | 121.1 to 121.2 MiB | 121.3 MiB |
| 8 MiB cache, 4 MiB buffer (default) | 107.0 to 109.0 MiB | 119.4 to 120.0 MiB | 119.4 to 120.0 MiB |

This workload leaves about 0.3 MiB of history on disk and reads little of it
back, so neither pair of budgets is reached and the rows do not differ beyond
run-to-run variation. The budgets limit growth over a longer life; they do not
lower the starting footprint, which the start-up sizes above set. The
machine was running other builds (load average 9 to 30), which does not change
what the node allocates but did make the system reclaim idle memory: the
current resident size fell as low as 36 MiB during the idle period in some
runs while the peak stayed put. Receipt latencies from these runs are not
comparable with the table under [Proposal pacing](#proposal-pacing).

## Proposal pacing

`EmbeddedConfig::pacing` controls how the lone validator paces proposals. The
default has two parts:

- **Idle wait.** With no request pending, the proposer waits up to
  `EmbeddedConfig::HEARTBEAT` (10 s) for a first request, then proposes an
  empty block as a heartbeat. A request ends the wait at once; requests
  already in an unfinalized block do not. The wait must stay below the leader timeout, 12 s by
  default, and that below the certification timeout and the solo genesis stall
  timeout of 30 s; `start` rejects settings that would not.

  The heartbeat cannot be dropped: a client that verifies state against
  finalized headers refuses a state older than its freshness limit, which is
  30 seconds in Backbone's light client. The wait runs before the proposal
  request reaches the actor that processes finalization, so a block's header,
  light block and current evidence are published as it finalizes, tens of
  milliseconds after it is proposed. With the 10 s default an idle node's
  newest published state is therefore at most about 10 seconds old, which
  leaves room for one late heartbeat. A host that lengthens the idle wait must
  keep twice the wait inside the limit its clients use.

  The first proposal after a start does not wait for a request, so a node
  that just started publishes a current state at once, after asking its
  other devices if it lists any.

  Block timestamps follow the device's clock. A solo genesis lifts the limit
  on how far a timestamp may advance past its parent's
  (`timestamp_step_secs`, five seconds on other deployments), which would
  otherwise leave an idle or paused deployment further behind the clock at
  every block.

  The leader timeout is also how long a lone validator waits before it tries
  again after a proposal it could not build.
- **Batch window.** Once a request has arrived the proposer collects more
  before it builds. While an earlier block is still being finalized it
  collects for `SoloPacing::batch`, 50 ms by default: the new block cannot
  finalize before that one, and each block costs about 50 storage syncs, so
  fewer, fuller blocks finalize sooner. With every earlier block finalized it
  collects for `SoloPacing::settled`, 8 ms by default, which gathers requests
  sent together with the first and spares a lone request the longer wait. An
  empty heartbeat block follows a finalized parent, so heartbeats are about
  10.01 s apart.

`pacing: None` keeps the standalone daemon's cadence.

Measured on one Apple-silicon laptop with a release build: 100 sequential
policy creations, each timed from submission to a verified certified receipt,
then 30 seconds idle. Reproduce with
`cargo test --release -p vera-node --test embedded_solo_profile -- --ignored --nocapture`
(`PROFILE_IDLE_MS` and `PROFILE_BATCH_MS` select a row).

| Idle wait | Batch window | Receipt p50 | Receipt p95 | Idle blocks/s | Idle disk growth |
| --- | --- | --- | --- | --- | --- |
| none | 100 ms (daemon) | 281 ms | 340 ms | 6.97 | 158 MB/h |
| 1.5 s | 100 ms | 280 ms | 340 ms | 0.67 | 12.4 MB/h |
| 1.5 s | 50 ms | 185 ms | 244 ms | 0.67 | 11.9 MB/h |
| 1.5 s | 25 ms | 148 ms | 202 ms | 0.67 | 12.4 MB/h |
| 1.5 s | 15 ms | 220 ms | 377 ms | 0.67 | 12.7 MB/h |
| 1.5 s | 5 ms | 377 ms | 604 ms | 0.73 | 15.6 MB/h |

The idle wait was 1.5 s when those rows were measured. The 10 s default was
compared with it afterwards on an Apple M5 Max, with the same 100 writes and
five minutes idle (`PROFILE_IDLE_SECONDS=300`), one run each. The 1.5 s row
ran without retention; the 10 s row ran with the default retention, whose
512-revision window does not fill in a run this short, so neither row shows
pruning at work:

| Idle wait | Batch window | Receipt p50 | Receipt p95 | Idle blocks/s | Idle disk growth |
| --- | --- | --- | --- | --- | --- |
| 1.5 s | 50 ms | 194 ms | 260 ms | 0.65 | 14.9 MB/h |
| 10 s (default) | 50 ms | 187 ms | 253 ms | 0.10 | 2.4 MB/h |

The settled window was added afterwards; before it every block waited out
the batch window. Measured with
`cargo test --release -p vera-node --test embedded_commit_latency -- --ignored --nocapture`
on an Apple-silicon machine shared with other builds, one writer sending 150
policy creations one at a time and reading each receipt as the header of its
block arrived (`LATENCY_WAIT=headers`), settings alternated over two rounds:

| Settled window | Block built | Receipt p50, round 1 | Receipt p50, round 2 |
| --- | --- | --- | --- |
| 50 ms (earlier behavior) | 53.6 ms | 182 ms | 280 ms |
| 8 ms (default) | 11.6 ms | 165 ms | 254 ms |

The block is built 42 ms sooner. The rest of the path waits for storage
syncs, about 50 per block, which on macOS are `F_FULLFSYNC` drive-cache
flushes; their cost follows the whole machine's write activity, which is why
the two rounds differ by about 100 ms. With eight writers sending 40 requests
each, an 8 ms settled window kept blocks as full as a 50 ms one (41 and 42
blocks for 320 requests), while no settled window doubled the block count
(83). Latency and throughput of those runs varied more between runs than
between settings.

No run abandoned a view. With a batch window below roughly 25 ms the receipt
latency rises again on this machine; that point depends on how fast the disk
commits, so the default leaves margin. These are single-process results on one machine. They
are not a capacity or multi-validator measurement.

## Limits

- One validator. A stopped or lost device stops the deployment until a
  backup takes it over with a term certificate; see
  [Terms and the active device](active-term.md). A majority of the listed
  devices approves the certificate, so the devices of one side of a
  partition move the role only when they are a majority; a home with a
  single listed device, or whose reachable devices are not a majority,
  needs the account key.
- Running a second device as validator forks the deployment while the two
  cannot reach each other, and without `switching` for as long as both run;
  see [A second device](#a-second-device).
- An idle deployment still produces a heartbeat block about every 10 s. With
  the default history retention the history store stops growing once it holds
  16,384 revisions; receipts and light blocks older than that are unavailable
  on every device. See [Disk](#disk).
- Memory was measured for short workloads on one machine; see
  [Memory](#memory). Growth over hours, larger states and Linux are not
  measured, and the embedded page cache has not been measured against a state
  larger than it.
- The smallest workable `max_blocking_threads` has not been established.
  Blocking tasks that wait on storage hold threads that storage needs, so a
  bound that is too small can stall the node. On one Apple-silicon laptop a
  debug build with one worker started, finalized a policy and idled with bounds
  of 1, 2, 4 and 16, filling the bound each time, and used 46 blocking threads
  under the default bound. Resharing at an epoch boundary was not part of that
  run.
