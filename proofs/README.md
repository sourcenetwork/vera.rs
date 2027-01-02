# Vera validator handoff model

The bounded TLA+ model covers two devices, one handoff, and three possible
cuts. It enumerates authorized and unauthorized proposals and interleaves
certification, stops, restarts, activation, and finalization attempts.
Both devices start online. Each learns the certificate independently and retains it across a stop. A previously active device can
restart before it learns it was replaced. The model abstracts consensus
verification as a check of the certified holder.

Run all six models and their counterexamples with
`TLA_TOOLS_JAR=/absolute/path/to/tla2tools.jar bash proofs/check-models.sh`.
CI uses TLC 1.7.4 and checks the exit code and the specific failed property
for each counterexample. To run just the handoff model from the repository root:

```sh
java -cp "$TLA_TOOLS_JAR" tlc2.TLC -workers 1 -metadir "$(mktemp -d)" \
  -config proofs/tla/Handoff.cfg proofs/tla/Handoff.tla
```

| Configuration | Expected result |
| --- | --- |
| `Handoff.cfg` | All invariants hold |
| `HandoffNoAuthorization.cfg` | `AuthorizationBound` fails |
| `HandoffCopySecrets.cfg` | `KeysStayLocal` fails if activation copies the old keys |
| `HandoffNoFence.cfg` | `OldHolderFenced` fails |
| `HandoffReachability.cfg` | `NoStoppedSuccessorFinalization` fails, giving a trace where both devices stop, then the successor finalizes |

The model checks control flow within this bound. It assumes the underlying
certificate verifier validates signatures, and it abstracts away network
delivery, quorum formation, and cryptographic implementations. The
key-custody invariant records the model assumption that device start and
recovery do not transfer keys. The implementation evidence for that
assumption is the two-device test's absence checks after pairing, promotion,
and restart. An existential reachability trace is evidence that successful
handoff is possible under the model's assumptions.

| Property | Implementation regression |
| --- | --- |
| The replacement starts at the certified cut and the former holder cannot resume voting | `an_announced_handover_loses_no_block_and_the_successor_crosses_the_epoch` |
| Interrupted handoff resumes from certified state | `a_handover_killed_once_announced_is_certified_on_the_next_start` |
| Both devices agree on the recovered cut and the successor never has the old validator's keys | Gents `a_stale_stopped_backup_recovers_after_an_uncertified_attempt` |

## Certificate schemes across the epoch transition

`EpochTransition.tla` models an authenticated committee schedule, a BLS to
ML-DSA boundary, and a later cut at the end of an epoch. It also allows
the outgoing holder to finalize above the proposed cut before activation.
Activation restores the certified prefix. A successor commit requires the
device to have verified the committee of that epoch and to use its signature
scheme.

Run TLC with `proofs/tla/EpochTransition.tla` and these configurations.

| Configuration | Expected result |
| --- | --- |
| `EpochTransition.cfg` | The certified prefix, epoch scheme, and successor-only finalization invariants hold |
| `EpochTransitionWrongScheme.cfg` | `EveryCertificateUsesItsEpochScheme` fails |
| `EpochTransitionNoFence.cfg` | `SuccessorEpochFenced` fails |
| `EpochTransitionReachability.cfg` | `NoSuccessorEpochCommit` fails, witnessing a finalized successor block |

The bounded model treats committee verification and signature validity as
primitives. It assumes an authorized cut from the handoff model. The
`hybrid_transport_recovers_mldsa65_finality_and_sealed_bulletin` regression
exercises actual BLS and ML-DSA certificates across the activation boundary.
The embedded handover regression exercises the real successor keys and
former-holder fence after the cut.

# Handover cut confirmation model

`HandoverCutConfirmation.tla` models the interaction between a solo validator's
`CERTIFICATE_CHANNEL` rate-limiter burst limit and handover cut confirmation
while `ProposalHold` suppresses proposals above the cut:

1. A solo validator (`quorum = 1`) emits `Notarization(cut)` and microseconds
   later `Finalization(cut)` within one millisecond on `CERTIFICATE_CHANNEL`.
   With `BurstSize = 1`, `LimitedSender` silently drops `Finalization(cut)`.
2. `hand_over()` settles `ProposalHold` (freezing block `cut + 1`) and polls
   `Message::Query(standing)` on `TERM_CHANNEL` until `ANSWER_TIMEOUT`. Without
   calling `marshal.hint_finalized` on the backup when `asking.height > head` in
   the same term, a dropped `Finalization(cut)` leaves `confirmed()` looping
   `Query` -> `Status(Behind)` until `TermRefusal::SuccessorNotCurrent`.

Run TLC from the repository root with a fresh metadata directory for each run:

```sh
java -cp "$TLA_TOOLS_JAR" tlc2.TLC -workers 1 -metadir "$(mktemp -d)" \
  -config proofs/tla/HandoverCutConfirmation.cfg \
  proofs/tla/HandoverCutConfirmation.tla
```

| Configuration | Expected result |
| --- | --- |
| `HandoverCutConfirmation.cfg` | `TypeOK`, `NoRateLimiterDrop`, `NoCrossTermHint`, and `HandoverEventuallyConfirms` all hold |
| `HandoverCutConfirmationRedBurstOne.cfg` | `NoRateLimiterDrop` fails (`BurstSize = 1` drops `Finalization(cut)` in the same millisecond window) |
| `HandoverCutConfirmationRedNoHintFinalized.cfg` | `HandoverEventuallyConfirms` fails (livelock reproducing `TermRefusal::SuccessorNotCurrent` when `Finalization(cut)` is lost) |
| `HandoverCutConfirmationRedCombined.cfg` | `HandoverEventuallyConfirms` fails with zero external packet loss (`BurstSize = 1` + no `hint_finalized`) |
| `HandoverCutConfirmationRedCrossTermHint.cfg` | `NoCrossTermHint` fails (unconstrained `hint_finalized` fires on a cross-term query) |

# Holder head query model

`HolderHeadQuery.tla` models the backup-to-holder `HolderHeadQuery` and
`WitnessQuery` exchange on the unreliable `TERM_CHANNEL`
(`crates/vera-node/src/term/actor.rs`):

1. A backup keeps at most one open query (`(challenge, term, holder, witness)`)
   in `head_query`, sends it (tolerating initial local backpressure/drops), and
   retransmits with bounded exponential backoff (`200ms` to `1s`) while open.
2. The holder answers `HolderHeadQuery` only when `!backup && !holds_back() &&
   !hold.is_held() && demoted.is_none()`, and spawns its single async
   witness-signing task for `WitnessQuery` only when `!backup && !asking &&
   signing.is_none() && !hold.is_held() && contested.is_none() &&
   demoted.is_none()` (suppressing duplicate wake-probe retries for the same
   `(peer, challenge)` while `holds_back()` remains true), emitting the signed
   reply only if its term, hold-back, demotion, and head checks still hold.
   Otherwise queries are silently dropped.
3. Without retransmission, a single query that arrives while the holder
   transiently holds back (`asking` during a wake probe) or is dropped on
   `TERM_CHANNEL` leaves the backup's `head_query` parked until caller timeout.
4. While a query is open, `reply.closed()` reclaims a cancelled caller's slot
   immediately; durable authority changes (`Accept::Follow`, `Accept::TakeOver`,
   or voided `notice()`) clear `followed_holder` and fail the open query with
   `TermRefusal::Holder`; `TermGuard` advances fail the open query on
   reconciliation; and an authenticated reply from `followed_holder` matching
   `query.challenge` with a mismatched term fails fast with
   `TermRefusal::Holder` without modifying local term state.

**Fairness and abstraction boundary:** Liveness assumes finitely many send or
wire drops (`MaxDrops`) and transient holder `asking` windows (`MaxAskings`)
that eventually clear (`WF_vars(HolderClearAsking)`). Persistent hold-back
(for example, a permanently stale idle wake gate for passive `HolderHeadQuery`,
a contested deployment, or a demoted/handed-over holder) is not assumed to
clear; those waits are bounded by caller deadlines.

Run TLC from the repository root with a fresh metadata directory for each run:

```sh
java -cp "$TLA_TOOLS_JAR" tlc2.TLC -workers 1 -metadir "$(mktemp -d)" \
  -config proofs/tla/HolderHeadQuery.cfg \
  proofs/tla/HolderHeadQuery.tla
```

| Configuration | Expected result |
| --- | --- |
| `HolderHeadQuery.cfg` | `TypeOK`, `AnswerMatchesQuery`, `NoAnswerWhileHoldingBack`, `SlotFreeWhenSettled`, `QueryEventuallySettles`, and `CancelledSlotEventuallyFrees` all hold |
| `HolderHeadQueryRedSingleShot.cfg` | `QueryEventuallySettles` fails with zero packet loss when the holder transiently holds back (`Retransmit = FALSE`) |
| `HolderHeadQueryRedPacketLoss.cfg` | `QueryEventuallySettles` fails when `TERM_CHANNEL` drops a single request or reply frame (`Retransmit = FALSE`) |
| `HolderHeadQueryRedNoReplyCheck.cfg` | `AnswerMatchesQuery` fails when replies are accepted without matching peer, term, and challenge |
| `HolderHeadQueryRedNoHolderGuard.cfg` | `NoAnswerWhileHoldingBack` fails when the holder answers while holding back |
| `HolderHeadQueryRedNoCancelOnChange.cfg` | `QueryEventuallySettles` fails when authority supersession or `TermGuard` advance does not cancel the open query |
| `HolderHeadQueryRedNoTermMismatchFail.cfg` | `QueryEventuallySettles` fails when the holder advances its term independently and the backup ignores the mismatched-term reply |

| Property | Implementation regression |
| --- | --- |
| Retransmission recovers `HolderHeadQuery` after transient hold-back, initial backpressure, and packet loss | `holder_head_query_recovers_after_hold_back_backpressure_and_loss` |
| Holder drops plain `HolderHeadQuery` when held, demoted, or holding back | `holder_drops_plain_head_query_while_held_demoted_or_holding_back` |
| Retransmission recovers `WitnessQuery` without duplicate signing or probe amplification | `witness_query_recovers_without_duplicate_signing_or_probe_amplification` |
| Mismatched-term holder reply fails fast; foreign/wrong-challenge replies ignored; durable follow supersedes open query | `holder_head_fails_fast_on_term_mismatch_term_advance_and_authority_supersession` |
| Dropping the caller frees the `head_query` slot immediately without leaked retries | `dropping_caller_frees_head_query_slot_immediately` |

# P2P listener startup model

`P2pListenerStartup.tla` models embedded and daemon consensus listener startup
against a concurrent external process competing for loopback ports:

1. Binding the listener once up front (`ReservedListener`) before durable
   role/rewind writes (`settle_role` / `rewind`) ensures an occupied explicit
   port fails fast with `EmbedError::P2pBind` without mutating durable state
   and never silently falls back to another port.
2. Handing that already-bound listener directly to Commonware's
   `discovery::Network` (`PreboundNetwork`) eliminates the release-then-rebind
   TOCTOU window where an external process could steal the port and trigger
   Commonware's `failed to bind listener: BindFailed` panic.
3. Waiting for Commonware's spawned `listener::Actor` to claim the bound
   listener before exposing RPC and reporting ready prevents `start()` from
   returning while listener startup has not completed or has failed, and
   releases any unclaimed listener on pre-claim exit or cancellation.

| Configuration | Expected result |
| --- | --- |
| `P2pListenerStartup.cfg` | `TypeOK`, `ReadyImpliesListenerBound`, `NoBindPanic`, `ExplicitPortExactOrRefused`, `NoDurableMutationOnBindFailure`, `StoppedReleasesSocket`, and `StartupEventuallyTerminates` all hold under pre-claim exits and cancellations |
| `P2pListenerStartupFaultFreeLiveness.cfg` | All safety invariants plus `EphemeralStartEventuallyReady` hold without pre-claim faults |
| `P2pListenerStartupEarlyReportReady.cfg` | `ReadyImpliesListenerBound` fails when only `WaitForListenerClaim = FALSE` (reporting ready before `listener::Actor` claims the socket) |
| `P2pListenerStartupReleaseBeforeBind.cfg` | `NoBindPanic` fails when only `HandOffBoundListener = FALSE` (releasing the socket before `listener::Actor` binds allows a contender to steal the port) |
| `P2pListenerStartupReleaseLiveness.cfg` | `EphemeralStartEventuallyReady` fails when only `HandOffBoundListener = FALSE` (port theft after release breaks ephemeral startup liveness) |
| `P2pListenerStartupDurableBeforeBind.cfg` | `NoDurableMutationOnBindFailure` fails when only `BindBeforeDurableMutation = FALSE` (durable role/rewind runs before explicit bind fails) |
| `P2pListenerStartupExplicitFallback.cfg` | `ExplicitPortExactOrRefused` fails when only `AllowExplicitFallback = TRUE` (falling back to another port violates the explicit-port contract) |

Before running TLC, the runner checks every tracked `*.cfg` under `proofs/tla` against the expanded cases. Each must exist and appear exactly once. Run `bash proofs/test-inventory.sh` to exercise this check without Java.
