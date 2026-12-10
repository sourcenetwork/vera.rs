# Vera validator handoff model

The bounded TLA+ model covers two devices, one handoff, and three possible
cuts. It enumerates authorized and unauthorized proposals and interleaves
certification, stops, restarts, activation, and finalization attempts.
A certificate persists across a stop. A previously active device can
restart before it learns it was replaced. The model abstracts consensus
verification as a check of the certified holder.

Run TLC from the repository root. Use a fresh metadata directory for each run.

```sh
java -cp "$TLA_TOOLS_JAR" tlc2.TLC -workers 1 -metadir "$(mktemp -d)" \
  -config proofs/tla/Handoff.cfg proofs/tla/Handoff.tla
```

| Configuration | Expected result |
| --- | --- |
| `Handoff.cfg` | All invariants hold |
| `HandoffNoAuthorization.cfg` | `AuthorizationBound` fails |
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
