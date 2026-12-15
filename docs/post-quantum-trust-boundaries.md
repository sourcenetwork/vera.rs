# Post-quantum trust boundaries

> **Vera 0.3.0 preview** · This guide covers [the implementation in #406](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/README.md).
> The 0.2.1 release does not include these features.

This is the trust-boundary review that release gate 3 of the 0.3.0 line
requires. It covers the code of the post-quantum line as it is. For each boundary it states the inputs and who
supplies them, what is trusted, the checks made before use (file:line),
what happens on failure, the residual risk and the tests that pin the
refusals. Paths are relative to `crates/`.

[Decisions](#decisions) lists the rules that settle the review's findings,
and [home custody](#home-custody) what holds for a home's keys.

## 1. Activation of ML-DSA-65 finality

**Inputs.**

| Input | Supplied by | Trusted? |
| --- | --- | --- |
| Genesis ID, epoch length, BLS group key | Genesis, distributed out of band | Yes |
| `Mldsa65ActivationPin` (`epoch`, `"scheme"`, `commitment`, optional `archive`) | Operator, `mldsa65-activation.json` or `EmbeddedConfig::finality_pin` | Yes, except `archive` |
| Activation and successor evidence (`RecordResponse`) | Any RPC peer: the pin's archive, a backup's proof RPC | No |
| Committee directories in state | Operators (`PublishMldsa65Checkpoint`, `PublishMldsa65Successor`), BLS- or ML-DSA-finalized | Only once verified |

**Checks.**

- The pin is read bounded to 4 KiB (`vera-node/src/checkpoint_capture.rs:71`).
  The pin in configuration and the pin on disk must agree, and evidence on
  disk without a pin stops startup (`MissingPin`). The pin's
  `deny_unknown_fields` and the `CommitteeScheme` serde names make
  `"scheme"` required and refuse an unknown value
  (`vera-crypto/src/committee_scheme.rs`).
- The activation record must lie under the Vera root of a block whose
  certificate is BLS, from an epoch before the activation, and whose
  height-to-epoch mapping matches the genesis epoch length
  (`vera-permission/src/mldsa65.rs:68`, `vera-domain/src/light_block/mldsa.rs:162`).
  Its directory must hash to the pinned commitment, which binds genesis,
  epoch, scheme byte and the ordered `(identity, key)` list
  (`light_block/mldsa.rs:41`). `Mldsa65EpochTrust::new` refuses an empty or
  oversized committee, unordered identities and a shared key (`:121`).
- The certified epoch must equal the pin's epoch
  (`vera-client/src/administration_evidence.rs:49`, `:142`). The scheme the
  committee names must equal the pin's (`checkpoint_capture.rs:643`).
- A successor is accepted only from a record certified in the epoch right
  before it, under that epoch's committee (`light_block/mldsa.rs:488`,
  `vera-permission/src/mldsa65.rs:104`). A 32-byte successor must be the
  digest of the predecessor's directory and keeps its scheme. A full
  successor is decoded with its scheme byte checked first (`:38`), and it
  must name the same genesis and epoch.
- No fallback: `Mldsa65TransitionTrust::verify_certified`
  (`light_block/mldsa.rs:513`) verifies BLS below the activation epoch and
  the epoch's committee at or above it. An epoch without a committee fails
  with `UntrustedFinalityEpoch`, and so does a pinned activation that is
  still pending (`:536`). ML-DSA epochs refuse attached BLS epoch material
  (`:209`). The node's scheme selector returns no side for a post-quantum
  epoch whose committee it lacks (`vera-node/src/runtime_scheme.rs:144`).
- A certificate is the proposal, a signer bitmap of exactly the committee's
  size with at least a 2f+1 quorum, and one signature per signer, with no
  trailing bytes. Each signature is checked over the epoch's finalize
  namespace, which is bound to genesis (`light_block/mldsa.rs:221`).
- History recovery binds its cursor to `root_commitment` (epoch length,
  historical key, activation commitment) and refuses a cursor written under
  another policy (`vera-node/src/history/finality.rs:44`, `:82`).

**Failure.** A wrong pin, a wrong scheme, a pin naming an archive that
serves another deployment, or evidence for the wrong epoch: the evidence
does not verify, and startup or the read fails naming the epoch. An archive
that is absent or has nothing yet is retried for 30 seconds
(`checkpoint_capture.rs:605`). Then the node stops with
`MissingCommittee`. The archive source is never trusted: everything it
serves is verified against the pin.

**What a client with only the genesis key and the pin accepts.** BLS
certificates of epochs before the pin's epoch. The pinned committee's
certificates in that epoch. Later epochs only through successors verified
one epoch at a time. Nothing else.

**Residual risk.**

- A verifier configured with the BLS key alone (`ConsensusPublicKey` as
  `FinalityTrust`, no pin) accepts BLS certificates of every epoch,
  including those after activation. The BLS shares are still dealt in ML-DSA
  epochs. Post-quantum finality therefore holds only for verifiers that
  hold the pin.
- A node without a pin does not notice a checkpoint published in its own
  finalized state. It keeps BLS for the activation epoch and stalls. It is
  not silently downgraded, because peers do not sign BLS there.
- `install_verified` replaces a shorter schedule with a longer one without
  comparing their common prefix (`checkpoint_capture.rs:665`). Both are
  rooted in the pin, and each successor is certified by its predecessor, so
  two different prefixes would need an equivocating committee.

**Tests.**

- `vera-permission/src/mldsa65.rs` `a_checkpoint_of_an_unknown_scheme_is_refused_by_its_byte`
- `vera-crypto/src/committee_scheme.rs` `only_known_bytes_name_a_scheme`
- `vera-node/src/checkpoint_capture.rs` tests (pin conflicts, missing pin, scheme)
- `vera-domain/src/light_block/tests.rs` (wrong epoch, skipped epoch, altered proofs)
- `vera-client/tests/mldsa65_successor.rs`
- `vera-light-client/tests/live_finality.rs`
- `vera-node/src/activation_archive_tests.rs` (unpinned certificate refused by the mixed codec)
- `vera-node/tests/embedded_backup.rs` `a_hybrid_backup_joins_a_deployment_past_its_pinned_epoch`

## 2. Hybrid native command signing

**Inputs.**

| Input | Supplied by | Trusted? |
| --- | --- | --- |
| Native request (BLS or hybrid wire) | Any RPC caller or gossiping peer | No |
| `CommandKeyChange` enrolment | The key holder, approved by operators | Only with operator approval |
| `CommandKeyChange` rotation | The enrolled signer, under its current hybrid key | Only once authenticated |
| Genesis `hybrid_command_keys` | Genesis | Yes |

**Checks.**

- Both signatures of a hybrid command (type `0x47`) cover one message: a
  domain string, the request type, the genesis ID, the key generation and
  the exact native signing data: chain ID, sequence, BLS key, target and
  calldata (`vera-domain/src/hybrid_native.rs:89`, `:177`). A zero genesis
  or a zero generation is refused. Decoding is bounded by `MAX_TX_BYTES`
  (`:117`). Type `0x46`, whose BLS half signed the native signing data
  alone, is refused as an unknown request type.
- `authenticate_native_tx` (`vera-executor/src/executor/native_authentication.rs:62`)
  looks up the signer's record in parent state and applies these rules:
  - a BLS-only request from an enrolled signer is refused;
  - a hybrid request from a signer that is not enrolled is refused;
  - the generation must equal the record's;
  - both signatures must verify under the deployment's genesis.

  Admission rechecks the binding under the admission lock, so a request
  admitted before an enrolment or a rotation is dropped
  (`vera-executor/src/mempool.rs:183`).
- Enrolment:
  - needs operator approval;
  - starts only at generation 0 and only for a signer without a record;
  - verifies possession over (genesis, signer, generation, key)
    (`vera-modules/src/vera/command_keys.rs:78`, `:130`).
- Rotation:
  - must be authenticated by the signer under its current key (the signer DID
    of the hybrid request, `:154`);
  - names the current generation, and must be a new key;
  - is refused in the block that last changed the key, so two rotations
    cannot share a block.
- A command key must not be bound to any other purpose. A validator's
  transport or finality key, enrolled or at genesis, must not be a command
  key (`command_keys.rs:214`, `vera-modules/src/vera/mldsa65.rs:361`, `:391`).

**Failure.** The request is refused at admission (`InvalidTx`). A block
carrying it fails verification. A rotation or enrolment error is a refused
receipt.

**Replay.**

- Across deployments: both halves bind the genesis. A BLS half stripped
  from a hybrid command does not verify as a BLS-only request anywhere,
  including in a deployment that shares the chain ID.
- Across signers: each signer's own enrolled key verifies its command.
- Across sequences: both halves cover the sequence, and the sequence check
  runs after authentication.
- Downgrade: stripping the ML-DSA half yields a BLS request, which is
  refused for an enrolled signer.

**Residual risk.**

- BLS-only requests of unenrolled signers stay bound to the chain ID, as
  on the classical line: another deployment that shares the chain ID
  accepts such a request from the same BLS key at a matching sequence.
  Hybrid commands are not affected.
- Operators can enrol a key for any BLS signer without the signer's consent.
  This locks the signer out of BLS-only requests. It cannot forge a command,
  because the BLS half is still required.
- The policy applies from the block after the change. Requests in the same
  block were authenticated against parent state, as documented.

**Tests.**

- `vera-domain/src/hybrid_native_tests.rs`: `the_signing_message_is_fixed`
  (vector), `the_bls_half_is_bound_to_the_genesis` (stripped half, another
  genesis's BLS half, a BLS half over the plain signing data),
  `rejects_malformed_envelopes_and_the_earlier_type`
- `vera-executor/src/executor/native_authentication_tests.rs`
  `a_stripped_bls_half_is_no_request_in_a_deployment_that_shares_the_chain_id`
- `vera-modules/src/vera/command_keys_tests.rs`
- `vera-executor/src/mempool/tests.rs` `cached_bls_admission_is_invalid_after_certified_enrollment`
- `vera-executor/src/executor/native_authentication_tests.rs`: stripped half, another genesis, another key, old generation, another sequence, unenrolled signer, another signer's key
- `vera-modules/src/vera/devices/tests.rs` `validator_and_command_keys_require_distinct_keys`
- `vera-e2e/tests/native_hybrid_commands.rs`

## 3. Hybrid transport

**Inputs.**

| Input | Supplied by | Trusted? |
| --- | --- | --- |
| Handshakes | Any network peer | No |
| Validator transport directories | Operators, finalized | Only once verified |
| Device transport bindings | Operators, finalized | Only once verified |
| The node's own seeds | Local disk | Yes |
| `device-transport-proof.json` | A backup's host | Only once verified |

**Checks.**

- One namespace per network binds the genesis block ID (`/runtime/v1/`) or
  the ceremony's launch configuration (`/bootstrap/v1/`)
  (`vera-node/src/validator_transport/upgrader.rs:62`). SAKE V2 commits the
  namespace, the scheme byte and both names. A relay between two names, or a
  peer of another deployment or of the ceremony, fails under either suite.
- Every tracked set registers one suite per peer
  (`upgrader.rs:510`, `vera-node/src/transport_suites.rs:174`).
  Commonware's `sake::Multi` refuses a scheme that the peer's registered
  suites do not include. Vera maps the authenticated suite back to the
  registered one, and `lease` re-checks the hybrid key (`upgrader.rs:613`).
- The set before a suite change stays tracked for one epoch and is evicted
  with the next epoch's set (`vera-node/src/devices.rs:246`). A restart in
  the change epoch registers the set before it as well.
- Validator key enrolment:
  - the possession proof binds purpose, genesis, operator sequence, address,
    identity, admission and key;
  - the validator must be active under that admission and consensus key;
  - one key serves one identity and purpose (`vera-modules/src/vera/mldsa65.rs:335`, `:404`);
  - a command key is refused (`:361`).
- Device key enrolment:
  - the proof binds genesis, operator sequence, device, admission and key, and
    the admission must be live;
  - a key is never enrolled twice, even after removal;
  - a command key is refused (`vera-modules/src/vera/devices/transport.rs:161`).
- A removed or rotated device binding closes that device's sessions. A
  backup checks its own proof against the deployment's finality before it
  connects (`vera-client/src/devices.rs:37`, `upgrader.rs:214`).

**Failure.** The handshake is refused, or `lease` returns `UnknownPeer`. A
node that lacks a seed it needs after activation does not start.

**Residual risk** (documented in [post-quantum](post-quantum.md#limits) unless noted).

- Unnamed validators: a validator that a directory does not name stays
  classical and is accepted classically. A node that cannot sign the hybrid
  suite registers every peer classically. That includes named validators,
  which an attacker able to forge Ed25519 could then impersonate to it. The
  docs describe only the reverse direction.
- Key rotation gap: a rotated-out validator key remains accepted for the
  overlap epoch.
- Epoch skips: the overlap keeps the set just before the newest one. If a
  node's tracked epochs skipped, the old suite would outlive one epoch
  (`devices.rs:246`, `transport_suites.rs:174`). Glue enters epochs in order.
- Bootstrappers: a bootstrapper is dialed under the classical suite until a
  tracked set names it (`upgrader.rs:854`). This affects dialing only.
- Validator key re-staging: a validator stages again only its
  current key; a key a rotation or its removal retired is refused
  (`vera-modules/src/vera/mldsa65.rs`, `refuse_retired_key`).

**Tests.**

- `vera-node/src/validator_transport/upgrader_tests.rs`:
  - `a_listener_accepts_each_suite_a_tracked_set_registers_and_refuses_a_downgrade`
  - `the_sets_of_an_epoch_register_the_suites_of_its_directory`
  - `a_node_without_its_seed_stays_classical_until_the_seed_arrives`
  - `finalized_device_removal_retires_only_its_authenticated_sessions`
  - `a_peer_of_another_deployment_or_of_the_genesis_ceremony_fails_either_suite`
- `vera-node/src/devices_tests.rs`: the overlap and eviction tests
- `vera-node/src/validator_transport/staged_tests.rs`
- `vera-modules/src/vera/devices/tests.rs`: device enrolment binding, retired keys, distinct keys
- `vera-modules/tests/mldsa65_checkpoint.rs` `a_validator_stages_again_only_its_current_key`
- `vera-e2e/tests/hybrid_transport_rollout.rs`
- `vera-node/tests/embedded_hybrid_rollout.rs`

## 4. Sealed bulletin payloads

**Inputs.**

| Input | Supplied by | Trusted? |
| --- | --- | --- |
| Recipient devices | The publisher | Yes, for its own post |
| Reader key and its possession proof | The device, through the namespace owner | Only once the device's signature verifies |
| Reader key records, device records, ACP reader relations | Certified state, served by any RPC node | Only once verified |
| Envelope | The publisher | Checked at execution, opened by recipients |

**Checks.**

- Recipient selection (`vera-client/src/bulletin/sealed.rs:113`):
  - every record is read with a state proof under the caller's
    `FinalityTrust`;
  - all records must share one root (`:163`, `:182`, `:203`);
  - each key must match its device and digest (`:319`);
  - revoked records are left out (`:170`), and the admission must be the
    live one;
  - the reader must hold `receive_encrypted_post`.

  Sealing refuses a revoked key or a binding mismatch (`:567`).
- Encryption (envelope `VSB2`):
  - the body AEAD's associated data is the header: deployment, genesis,
    namespace, publisher, a random envelope ID, the nonce, the commitment to
    the content key, and the sorted recipients with their admission, key
    epoch and digest;
  - each wrap's associated data is the header, the ciphertext digest and the
    wrap's index (`sealed.rs:635`);
  - `open` refuses a content key whose domain-separated SHA-256 differs from
    the header's commitment (`sealed.rs:530`,
    `vera-modules/src/bulletin/sealed.rs` `key_commitment`).

  Wraps cannot be swapped between posts, reordered, dropped or duplicated
  without failing, and every recipient that opens a post opens it under the
  committed key. An envelope of another version is refused
  (`EnvelopeError::UnsupportedVersion`).
- Execution:
  - the namespace, the publisher (as the canonical signer), the deployment
    and the genesis must match the request;
  - every recipient must be admitted under the stated admission and hold the
    current, unrevoked key record;
  - every recipient must hold the ACP reader permission
    (`vera-modules/src/bulletin/sealed_commands.rs:233`).

  The marker `sealed/post/...` is written only for an accepted publication
  (`:243`). A sealed payload sent as an ordinary post is refused.
- Reader keys:
  - only the namespace owner sets them;
  - the device must be admitted;
  - the call carries the device's Ed25519 signature over the genesis, the
    namespace, the device's current admission and the key digest
    (`sealed_commands.rs:155`, `vera-modules/src/bulletin/reader_possession.rs:92`);
    without one that verifies, the call is refused
    (`BulletinError::ReaderPossession`, refusal kind `InvalidProof`);
  - a new key, a new admission or a re-grant raises the key epoch;
  - revocation removes the ACP relation (`sealed_commands.rs:140`) and
    carries no proof.

**What the node learns.**

- The namespace and the publisher.
- The recipients' device keys, admissions and key epochs.
- The envelope ID.
- The exact plaintext length: the ciphertext is the plaintext plus 16 bytes,
  with no padding.

It does not learn the body or the content key.

**Failure.** The publication is refused (`Unauthorized`) and nothing is
stored. A reader key without a valid proof is refused (`ReaderPossession`)
and nothing is stored. `open` fails with `Context`, `RecipientKeys`,
`Authentication` or `KeyCommitment`.

**Residual risk.**

- The reader proof shows that the device accepted the key, not that it
  holds the X-Wing private key: a KEM key cannot sign. A device that signs
  for a key it does not hold only denies itself the posts.
- Revocation: a revoked reader keeps every wrap issued to it before the
  revocation. Revocation stops new wraps only.
- Load: `prepare` reads up to 49 records at the node's head and needs them
  all at one root. Under load it fails with "retry".
- Corrupt records: a sealed reader record that does not decode is a refused
  receipt, not a block fault, as for other bulletin records.

**Tests.**

- `vera-modules/src/bulletin/sealed_commands.rs`:
  - `sealed_publication_checks_recipient_state_and_marks_only_accepted_posts`
  - `only_bulletin_registers_objects_in_its_sealed_reader_policy`
  - `a_publication_for_another_context_or_admission_is_refused`: another publisher, deployment, genesis, namespace or admission; another signer; a non-owner setting a reader
  - `a_reader_key_needs_the_devices_proof_for_this_genesis_namespace_admission_and_key`:
    no proof, a short proof, another key's signature, another genesis,
    namespace, admission or key, a tampered signature, a proof checked
    under another genesis, a revocation with a proof
- `vera-executor/src/dispatch/bulletin.rs` `sealed_calls_fault_on_unreadable_device_state`
- `vera-modules/src/bulletin/sealed_tests.rs`: fixed key commitment and
  header encoding, a missing commitment, envelopes of versions 1 and 3
- `vera-modules/src/bulletin/reader_possession_tests.rs`: fixed signed message,
  signing by another key, another device
- `vera-executor/src/dispatch/bulletin.rs`
  `a_reader_key_without_the_devices_proof_is_refused_as_an_invalid_proof`
- `vera-client/src/bulletin/sealed/tests.rs`:
  `sealing_commits_to_the_content_key`,
  `a_content_key_other_than_the_committed_one_is_refused`
- `vera-client/src/bulletin/sealed/tests/eligibility.rs`
- `vera-e2e/tests/native_bulletin.rs` `sealed_bulletin_survives_restart_rotation_and_revocation`,
  including a reader key without the device's proof and one signed by
  another device

## 5. Term certificates

**Inputs.**

| Input | Supplied by | Trusted? |
| --- | --- | --- |
| `TermCertificate` (operator or device approvals) | Any device or RPC peer | No |
| `HybridTermCertificate` and `HybridTermEvidence` (light block at the cut, credential proofs, complete device-list proof) | Any device or RPC peer | No |
| Operator policy, device list | The verifier's own finalized state | Yes |

**Checks.**

- Device majority:
  - `term_device_quorum` is n/2+1 with a floor of 2
    (`vera-domain/src/term_device.rs:23`);
  - approvals are strictly ordered, so no device counts twice;
  - every approval must count and verify;
  - the holder must count.
- Hybrid approvals:
  - each signs with Ed25519 and ML-DSA-65; the ML-DSA signature covers the
    Ed25519 signature;
  - the digest binds deployment, term, holder, cut and admission
    (`vera-domain/src/hybrid_term.rs:74`, `:105`);
  - keys must be distinct;
  - at most 16 approvals.
- Hybrid evidence:
  - the cut must be exactly the finalized block under the caller's trust, in
    a lower term (`vera-permission/src/hybrid_term.rs:209`);
  - credentials and the complete device list are proven at its root
    (`:229`);
  - signers must be a majority of the list at the cut (`:130`).
- Classical devices on the node (`vera-node/src/term/actor/devices.rs:84`):
  devices are judged under the node's own list, read in the term of its
  newest block (`DeviceSet::counts`). A removal above the cut defeats the
  removed device for a node that finalized it in a lower term.
- Hybrid devices on the node: the same rule applies to hybrid
  certificates (`devices.rs:132`, `vera-node/src/term/actor.rs:730`,
  `vera-permission/src/hybrid_term.rs:71`).
- Monotonicity:
  - take-over and follow refuse a term at or below the one held;
  - one approval per term, shared by classical and hybrid approvals;
  - after a hybrid term, a certificate approved by devices with Ed25519
    alone is refused (`TermError::AfterHybridTerm { term }`); an
    operator-approved one is accepted, so the account key settles a
    contest and recovers a home that lost its majority
    (`vera-domain/src/term_certificate.rs` `check_after_hybrid`, called by
    the node's `devices.rs` `verify` and the light client's `adopt`).
- An account-approved takeover naming a successor with a certified
  transport enrollment must include the holder proof at the cut. The
  requirement comes from finalized state. Reopen an enrolled device so
  its host loads the local transport credentials before it requests
  account-approved recovery.
- Hybrid-only devices: once every listed device holds a transport key
  enrolled for its admission (`DeviceRecords::hybrid_only`), a classical
  certificate approved by devices is refused
  (`TermError::HybridDevices { listed }`, `vera-permission/src/term.rs`).
  The node reads the device records of its state; the client and the light
  client read them with one complete-prefix proof of `device/`, so the list
  and its transport keys share a root.
- `HybridRpcRoute`: binds term, admission, a fresh single-use challenge and
  the address (`vera-domain/src/hybrid_route.rs`,
  `vera-client/src/rpc_endpoint.rs:68`, `:104`, `:159`).
- Anchored deployments:
  - judge a classical certificate against devices registered by the
    anchoring deployment's operators, every one counting at any cut
    (`vera-permission/src/term.rs:32`);
  - check the size before decoding (`vera-executor/src/dispatch/anchor/mod.rs:207`).

**Failure.** `TermRefusal`: the certificate is not stored and nothing is
rewound.

**Residual risk.**

- The account key's approval is classical after a hybrid term, as every
  administrative approval is.
- A device admitted without a transport key reopens classical device
  certificates until it enrolls one, and a list with no transport keys
  accepts them.
- After an operator-approved term that follows a hybrid term, the node
  holds no hybrid authorization, so it signs no `HybridRpcRoute` until the
  next hybrid term.
- Anchoring:
  - the anchoring deployment records only classical term certificates;
  - its registered devices stay as registered until its operators register
    again, so a device removed from the anchored deployment still counts
    there (documented in [anchoring](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/docs/anchoring.md)).
- Light client: it applies the cut evidence and reads in the certificate's
  term, where removals above the cut are allowed, so it cannot apply this
  rule.

**Tests.**

- `vera-domain/src/term_device_tests.rs`
- `vera-domain/src/term_certificate_tests.rs`, including `only_an_operator_certificate_follows_a_hybrid_term`
- `vera-domain/src/hybrid_term_tests.rs`
- `vera-permission/src/term_device_tests.rs`, including `devices_that_all_hold_transport_keys_approve_only_hybrid_certificates`
- `vera-modules/src/vera/devices/records_tests.rs`
- `vera-client/src/term_device_tests.rs` `devices_that_all_hold_transport_keys_approve_only_hybrid_certificates`
- `vera-light-client/src/term.rs` `a_verified_hybrid_change_voids_the_old_head_and_admits_the_successor` (device certificate refused, operator certificate accepted after a hybrid term)
- `vera-light-client/tests/support/device_terms.rs` `devices_that_all_hold_transport_keys_approve_no_classical_term`
- `vera-client/src/hybrid_term_tests.rs`, including `devices_removed_above_the_cut_do_not_certify_for_a_verifier_that_finalized_the_removal`
- `vera-node/tests/embedded_approve_term.rs`
- `vera-node/tests/embedded_device_changes.rs`
- `vera-node/tests/embedded_device_terms.rs`

## 6. Client-side verification

**Trust anchors.** `FinalityTrust` is implemented by the following:

- `ConsensusPublicKey`: BLS only.
- `Mldsa65EpochTrust`: one pinned committee.
- `Mldsa65TransitionTrust`: BLS before activation and committees from it.
- `Mldsa65LiveFinality`: pending until the pinned activation is verified,
  then following successors one epoch at a time
  (`vera-client/src/administration_evidence.rs:379`, `:433`).

The light client takes one of these (`vera-light-client/src/proof_client.rs:64`, `:77`).

**Checks.**

- Every certified read verifies the light block under the configured trust,
  then the record, prefix or permission evidence against that block's
  module root, then the caller's minimum height.
- Evidence responses are size-bounded before decoding.
- `vera_getMldsa65CommitteeEvidence` and `vera_getMldsa65TransportEvidence`
  answer `null` when the node keeps no archive. The archive restores map
  `null` to `MissingArchivedEpoch` and never to an absence. A record's absence is
  proven only by an absence proof.
- Paged and prefix reads prove completeness at one root.
- The portable verifier (`vera-domain`, `vera-permission` on
  `wasm32-unknown-unknown`) shares the same code paths, and CI builds it.

**Unauthenticated reads.** `vera_call`, `vera_simulateNativeCall` and the
typed queries built on them (`VeraClient::devices`, `get_policy`, ...) are
documented as unauthenticated. No post-quantum code path uses them to admit,
approve or seal: sealing, term verification and key reads use certified
reads.

**Residual risk.** A client is only as post-quantum as the trust it is
given. A client built with `ConsensusPublicKey` accepts BLS certificates
of any epoch (boundary 1).

**Tests.**

- `vera-light-client/tests/finality.rs`
- `vera-light-client/tests/live_finality.rs`
- `vera-client/tests/bulletin_trust.rs`
- `vera-client/tests/mldsa65_successor.rs`
- the wasm check in CI

### Freshness after an idle period

A finalized header authenticates a revision even when the header is old.
A native read can renew freshness only after verifying the block and a
response bound to the epoch commitment, block identifier and fresh nonce.
The timer includes transit time. A four-member committee needs three
distinct voters. A home needs the holder authenticated by its current term.
The RPC status supplies a candidate height and cannot appoint a signer.

The backup checks its authenticated peer, challenge and term before relaying
the proof. The active device rechecks its hold and head after signing.
An unanswered challenge cannot refresh the cache. The first certified
revision after takeover prevents a client from relying on the prior
holder's signature at the cut. See [the protocol](post-quantum.md#on-demand-proposals)
and [the regression commands](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/docs/release-qualification.md#december-15-runtime-checks).

## 7. Commonware fork pin and storage format

**Supply chain.**

- On the December 15 integration branch all Commonware packages resolve to
  `iverc/commonware-upstream` at `d7c10151c65983d46c7fb1214f21819fcdf20b30`.
  Check each consumer lockfile using the [release procedure](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/docs/release-qualification.md#final-integration-run).
- `deny.toml` permits the Commonware fork and `sourcenetwork/regolith`.
  The node uses Regolith tag `v0.2.6`.
- Requalify [epoch selection and synchronization](post-quantum.md#upstream-migration)
  after a fork refresh. SDK publication requires compatible registry packages.

**Storage format.**

- `STATE_LAYOUT_VERSION` is 3 (`vera-backend/src/native.rs`).
- A 2026.10 directory carries layout 2 in `native-genesis.bin` or
  `native-genesis.intent`. It is refused with `UnsupportedVersion` before
  any journal opens, and nothing in it changes.
- A 2026.10 peer fails the SAKE V2 handshake.
- 2026.10 proofs do not decode.

**Tests.**

- `vera-node/src/node/genesis_tests.rs`, the state layout version tests,
  including the 2026.10 directory test
- `cargo deny` in CI

## 8. Home committees

A home finalizes with one ML-DSA-65 signature by a device voter key its
epoch's committee record lists (`CommitteeScheme::HomeMlDsa65`). Only the
device holding the term of a block, by the term certificates a verifier
holds, signs that block or certifies the next committee. What a peer serves
is verified before it is kept or applied on every path: votes, blocks
fetched from peers, snapshot floors, committee evidence and a node's own
files.

**Inputs and who supplies them.**

- Voter enrollment: the device generates its key and signs the proof of
  possession; the operator policy submits it.
- Committee records: the deployment writes them at each epoch's last block.
- Home certificates: the device that signed, relayed by any node or RPC
  server.

**Checks before use.**

- Enrollment (`vera-modules/src/vera/devices/voter.rs:207`):
  - the genesis, an active device and its current admission must match;
  - one voter key per device admission (`:231`);
  - the proof of possession signs domain ‖ genesis ‖ sequence ‖ device ‖
    admission ‖ key (`:233`);
  - a command key is refused (`:234`), and the shared ML-DSA binding map
    refuses a key already bound to a validator, transport or voter purpose,
    including a removed device's (`:238`).
- Removal (`vera-modules/src/vera/devices/commands.rs`, `remove_device`):
  - removing the home's only voter is refused (`DeviceError::LastVoter`);
  - removing the device that proposed the executing block, the holder of
    its term, is refused (`DeviceError::TermHolder`): its voter key would
    leave the next committee and the home would finalize nothing until a
    term change, so the owner changes the term first. The executor passes
    the block's leader to the module (`BlockContext::proposer`);
  - the voter key record is deleted, and its binding stays, so the key is
    never enrolled again.
- Records (`vera-modules/src/vera/mldsa65/home.rs:49`):
  - the committee of `E + 1` is the listed devices with a voter key at the
    last block of `E`, at most `MAX_DEVICES` (16), equal to
    `MAX_HOME_VOTERS`;
  - the carry-forward at `:71` cannot be reached, because the last voter
    cannot be removed;
  - no operator command writes a home's finality committee:
    `PublishMldsa65Checkpoint`, `PublishMldsa65Successor` and validator key
    enrollment for finality are refused in a home
    (`VeraModule::refuse_home_finality`, `vera-modules/src/vera/mldsa65.rs`).
- Successor committees (`vera_permission::verify_mldsa65_successor`, over
  `vera_domain::HomeTerms`: the creator and the term changes the verifier
  holds), for every verifier:
  - the record is proven in a block the committee before it finalized, and
    the successor keeps the scheme (`LightBlockError::SchemeChange`);
  - the certifying block lies where the terms held place a block of its
    term: not in a term above the newest certificate
    (`TermNotCertified`), not at or below its own term's cut
    (`TermBelowCut`), not above a later term's cut (`VoidedTerm`);
  - the block's signer is the holder of its term when the verifier knows
    that holder (`NotTermHolder`);
  - a committee that differs from the one before needs that holder known
    (`TermHolderUnknown`); an unchanged committee, which the verifier holds
    already, is also taken from a listed key of a term whose holder the
    verifier does not know.
  `Mldsa65EvidenceStore`, `Mldsa65LiveFinality` and the light client's
  `FollowedSchedule` hold the terms (`with_home_terms`, `hold_term`).
  `advanceCommittee` builds them from the creator the registration names
  (`FinalityRegistration::creator`) and the terms the anchoring deployment
  recorded (`vera-executor/src/dispatch/anchor/committee.rs`).
- Certificate (`vera-domain/src/light_block/home.rs:24`): exactly one index
  byte and one signature (`:33`), the index looked up in the record
  (`:40`), and the signature verified over the finalize namespace.
- Node:
  - the consensus engine accepts votes only from the holder of the newest
    term the node knows (`vera-node/src/home_scheme.rs`, `Accepts::Holder`),
    and the validator signs under its own index;
  - marshal takes a finalization from a peer under the same holder
    (`RuntimeSchedule::scoped`, `vera-node/src/runtime_scheme.rs`). Only in
    the epochs through the cut's, while the node's newest block is below
    the cut, any listed key verifies there, because earlier holders signed
    those blocks; a holder the committee does not list verifies nothing
    (`HomeScheme::closed`); the block consensus starts on is the one
    exception, and it is judged as a floor;
  - every node refuses a device that its finalized state holds as removed
    (fed by `device_roster.rs`);
  - the node keeps the change of every certificate it accepted
    (`term-holders.json`, `vera-node/src/term/holders.rs`), so the holder of
    a replaced term stays known;
  - before a finalized block is acknowledged, the sink requires the holder
    of the block's term to have certified it (`NodeSink::unheld`,
    `vera-node/src/sink.rs`): the block's own finalization is signed by that
    holder, or, for a block marshal took as an ancestor, the finalization
    that certifies it is, and the block lies where the terms held place one
    of its term. A signer that cannot be named refuses the block;
  - an epoch's last block without a finalization of its own must publish
    the committee the node verified already
    (`CheckpointCapture::agree`); nothing is installed from it;
  - committee evidence on channel 15 is verified only from the device the
    node follows, one message at a time against the committee held in
    memory, never queued, and not again before the next ask after one that
    failed (`vera-node/src/committee_peer.rs`);
  - committee evidence a later term voided is removed at start
    (`CheckpointCapture::drop_void_evidence`), and evidence kept for an
    epoch that conflicts with the node's own finalized block is removed
    when that block is finalized;
  - the finalization a node starts consensus on or synchronizes from is
    judged against its epoch's certified committee and the terms the node
    holds (`vera-node/src/home_floor.rs`): by the block's term and height
    when the node holds the block, by its epoch otherwise, and again by
    term, height and signer once synchronization fetched the block. A start
    on a refused floor fails.
- Peers: a node tracks the holder of the newest term it knows, a backup
  the device it follows, as the only primary peer of every epoch
  (`vera-node/src/devices.rs:150`); other devices are accepted and not
  dialed.
- Light client: header sync refuses a revision of the held term that the
  holder did not sign (`vera-light-client/src/term.rs:146`, called at
  `header_sync.rs:302`). It also refuses a revision above a cut that
  carries an earlier term (`term.rs:88`), and a later term needs its
  certificate first. A listed non-holder device therefore cannot move
  the light client's head. Every certificate it verifies is given to its
  followed schedule, which admits a changed committee only from the holder
  of the certifying block's term.

**Failure.**

- Enrollment and removal refusals are administrative refusals; nothing is
  written.
- A certificate that fails is not accepted. Header sync logs the header
  and skips it.
- A finalization a peer serves to marshal that the holder did not sign is
  invalid: it is not stored and the node goes on.
- A block the sink refuses is not acknowledged and the node stops with a
  `TermRefusal`: `NotTermHolder`, `LaterTerm`, `HolderUnknown`, `Unheld`,
  `Uncertified`, `CommitteeRefused` or `CommitteeConflict`. `LaterTerm` asks
  the other devices for the certificate; `CommitteeConflict` leaves the
  stores, since the conflicting evidence is removed; the others mark the
  stores to be taken again from the holder.
- Committee evidence that does not verify is dropped; nothing is written.

**Residual risk.**

- A verifier without term information accepts a revision by any listed
  key: `Mldsa65TransitionTrust` alone and a `VeraClient` that holds no term.
  A `VeraClient` that holds
  a term (`hold_term`, or a certificate it verified) refuses a revision of
  that term by another device in its certified reads, and
  `VeraClient::verify_signed_revision` names the signer
  (`vera-client/src/held_term.rs`). Such a verifier still follows no
  changed committee: without the creator and the term's certificate it
  extends a home's schedule only by unchanged committees of term 0.
- A node holds only the certificates it accepted. A block of an earlier
  term whose certificate it never held is refused (`HolderUnknown`) and the
  node takes its stores again from the holder; committee evidence certified
  in such a term is taken from the followed device and the node's own
  files only (`HomeTerms::from_followed_device`).
- A device that holds a term can still certify a committee it chose, since
  it writes the blocks. The account key bounds this: device changes need
  the operator policy, and a term change replaces the holder.
- An anchoring deployment keeps a committee once it is recorded. A home
  whose recorded committee was certified in a term that a later certificate
  voids is not corrected there.
- A removed device's key stays in its epoch's record until the next epoch.
  Nodes refuse it from the removal; a verifier that reads only records
  accepts it until `E + 1`.
- The node's removed set is applied to every height, not only from the
  removing block. It is filled from finalized state, which every
  certificate a node verifies lies above, so no legitimate certificate
  is refused.

**Tests.**

- `vera-node/src/home_scheme_tests.rs`: holder-only acceptance, removed
  devices, `check_holder`, a floor by an earlier holder or an unlisted key,
  and `marshal_takes_a_finalization_from_the_holder_alone_past_the_cut`
- `vera-node/src/home_floor_tests.rs`: the floor's committee, signer, cut,
  epoch and term holder, and a floor whose block the node holds
- `vera-node/src/term/holders.rs`: the kept certificates and the refusal of
  every signer but the known holder of a block's term
- `vera-node/src/committee_peer.rs`
  `only_the_followed_device_is_heard_and_a_refused_answer_waits`
- `vera-node/src/checkpoint_capture.rs`
  `a_boundary_without_a_finalization_installs_no_committee`
- `vera-domain/src/light_block/tests/home_terms.rs`: placement, holders and
  the certifier of a changed and an unchanged committee
- `vera-executor/tests/executor/anchor_mldsa.rs`
  `a_changed_committee_is_admitted_only_when_the_holder_of_its_term_certified_it`
- `vera-node/src/devices_tests.rs`
  `a_known_holder_is_the_only_primary_peer_and_the_participants_stay_accepted`
- `vera-domain/src/light_block/tests/home.rs`: certificate length, index
  and signer naming
- `vera-light-client/src/term.rs`: `check_signer` against the held term
- `vera-client/src/held_term_tests.rs`: the held term's holder, another
  term, the signer named
- `vera-modules/src/vera/devices/tests.rs`: voter enrollment and distinct
  validator, command and voter keys
- `vera-modules/src/vera/mldsa65/home_tests.rs`: committee records, the
  last-voter refusal and
  `no_operator_command_changes_a_homes_finality_committee`
- `vera-modules/src/vera/devices/tests.rs`
  `the_device_that_holds_the_term_is_not_removed`

## Decisions

The rules below settle the findings of this review; each is described where
its boundary is.

- **Reconnecting after a home changes holders.** An embedded client starts
  with the genesis trust root and the terms its local node has already
  verified (`EmbeddedNode::accepted_home_terms`, `with_home_terms`).
  A committee signed by a later holder requires evidence that the signer
  held that term. An RPC endpoint's claim about the current holder cannot
  substitute for that evidence. For one missed hybrid handoff,
  `FollowedSchedule` can fetch the latest certificate and verify its cut
  under the previous holder, authenticate device approvals at that cut,
  then retry the original committee proof. Both changes are installed
  together. The node serves only its latest certificate. Missing earlier
  terms, classical handoffs and unavailable proofs still require verified
  history from another source. The native regression
  `recover_one_hybrid_handoff_at_a_committee_boundary` uses QMDB proofs
  and an in-memory RPC transport.
  The [DefraDB regression](https://github.com/sourcenetwork/defradb.rs/commit/de4e99d4dfff9a33d52620f051b6c425ed6251ae)
  waits for the first new epoch after takeover before opening the local RPC
  client. It checks the pending registration is applied exactly once.
- **The account key after a hybrid term.** An operator-approved
  `TermCertificate` follows a hybrid term, on the node and in the light
  client; a device-approved classical one is refused with
  `TermError::AfterHybridTerm { term }`. The account key's approval is
  classical, as every administrative approval is, so it settles a contest,
  recovers a home that lost its majority and moves the role of a home left
  with one device.
- **Key commitment for sealed posts.** The header carries
  `SHA-256("vera/bulletin/sealed/v2/key-commitment\0" || content key)`
  (32 bytes, never zero), authenticated as part of the body's and every
  wrap's associated data. `open` refuses a wrapped key that does not match
  (`SealedPostError::KeyCommitment`). The envelope prefix is `VSB2`; another
  version is refused with `EnvelopeError::UnsupportedVersion` and cannot be
  stored as an ordinary post in an enabled namespace. Callers that build
  `Header` themselves, such as DefraDB's provider, pass
  `key_commitment: [0; 32]`; `seal` sets it.
- **The BLS half is bound to the genesis.** Both halves of a hybrid command
  sign `"vera/native-command-hybrid/v2\0" || 0x47 || genesis ID ||
  generation || native signing data`; type `0x46` is refused. A BLS half
  stripped from a hybrid command is no valid BLS-only request in any
  deployment. `HybridNativeTx::sign` takes a closure that makes the BLS
  half. BLS-only requests stay bound to the chain ID.
- **Reader keys carry the device's proof.**
  `setSealedReader(string,bytes32,bytes,bytes)` carries the device's 64-byte
  Ed25519 signature over `"vera/bulletin/sealed/v2/reader-possession\0" ||
  Borsh(genesis ID, namespace, device, admission, key digest)`
  (`ReaderPossessionScope`). Execution refuses a key without a proof that
  verifies under the listed device key for the deployment's genesis and the
  device's current admission (`BulletinError::ReaderPossession`, refusal
  kind `InvalidProof`). The client makes the proof with
  `ReaderPossession::sign` or `VeraClient::prepare_sealed_reader`.
- **Ed25519-only device certificates.** Once every listed device holds a
  transport key for its admission, `verify_term_certificate` refuses a
  device-approved classical certificate with
  `TermError::HybridDevices { listed }`, on the node, in `VeraClient` and in
  the light client.
- **A validator's retired ML-DSA key.** Each identity's current key per
  purpose is recorded (`mldsa65-validator-key-current/v1/`, written at
  staging and for genesis transport keys, cleared when the validator is
  removed), and a key bound to the identity that is not its current key is
  refused.
- **The fork pin.** Source builds use the exact tested revision. The SDK
  release must resolve its production dependencies from the registry.
- **Verifiers that hold a term.** `VeraClient` holds the newest term
  certificate it verified (or one the caller gives it with `hold_term`), its
  certified reads refuse a revision of that term signed by another device
  (`LightBlockError::NotTermHolder { term }`), and `verify_signed_revision`
  returns the `HomeSigner`. A node's engine and its marshal accept votes
  and finalizations only from the holder of the newest term it knows, and
  every home node, backups included, refuses a finalized home block that
  the holder of the block's term did not certify. A block whose holder the
  node cannot name is refused, not applied.
- **A home's next committee.** A changed committee is admitted only when
  the known holder of the certifying block's term certified it, on the
  node, in `VeraClient`'s stores, in the light client and in
  `advanceCommittee`; a successor never changes the scheme. An unchanged
  committee is also admitted from a listed key of a term whose holder the
  verifier does not know. A verifier therefore holds the home's creator and
  the certificates of the terms it crosses.
- **Committee refresh during a handoff.** The in-memory and file-backed
  clients verify and install a successor under one schedule lock. A handoff
  that arrives during a fetch can still change the schedule before verification.
  Learning a new cut, individually or in a set of verified terms, drops
  committees certified above it. A boundary at the cut stays valid.
  Replaying an already held term preserves committees verified since the
  handoff. The regression is `a_new_home_term_rechecks_committees_after_its_cut`.
- **Committee evidence between devices.** A backup verifies evidence only
  from the device it follows, one message per ask after a failure, and
  keeps no file a peer sent that its own finalized block contradicts.
- **Operator commands and a home's committee.** No operator command writes
  a home's finality committee, and `RemoveDevice` does not remove the
  device holding the term: the owner changes the term first.
- **A home's anchor registration names its creator.**
  `FinalityRegistration::creator` is required for a home and must be a
  device its first committee lists; anchors of term 0 are the creator's.

## Home custody

- A record lists only the devices listed with a voter key at the previous
  epoch's last block, so a removal takes effect in records at `E + 1`.
  Nodes refuse a removed device at once; record-only verifiers do not
  (section 8).
- The light client refuses a revision of the held term unless the holder
  signed it. It judges a hybrid certificate by its holder evidence at the
  cut, where removals above the cut are allowed.
- With one home voter the majority rule is unchanged: term changes need a
  majority of listed devices, or the account key, which is accepted after a
  hybrid term too.
- A voter key and a transport key cannot be the same: both claim the shared
  ML-DSA binding map under different tags.
