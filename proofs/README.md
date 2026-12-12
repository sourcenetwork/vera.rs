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
