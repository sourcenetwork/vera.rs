# Post-quantum measurements

> **Vera 0.3.0 preview** · This guide covers [the implementation in #406](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/README.md).
> The 0.2.1 release does not include these features.

[Interactive replays](#recorded-replays) · [100 wake-ups](#one-hundred-wake-ups) · [Run the extended benchmark](#run-the-extended-benchmark) · [Programs](#programs)

Two measurement gates of
[#405](https://github.com/sourcenetwork/vera.rs/issues/405) are covered here:

1. Command authentication efficiency: the hybrid BLS + ML-DSA-65 native
   command signed per command, against signed batches of 1, 8 and 32 commands,
   for 1, 8 and 32 concurrent signers.
2. Dissemination load (release gate 4, the part that concerns certificates):
   what ML-DSA-65 attributable certificates cost against BLS threshold
   certificates, in votes and certificates per view, block and epoch, in
   client reads and catch-up, and on a running four-validator deployment.

Every figure below is either **computed** from an encoding (the formula or the
program that encodes it is named) or **measured** by a named command. Timings
from shared machines are indicative and carry the load average they were
taken under; byte counts and message counts are not affected by load.

## Recorded replays

These animations slow down recorded events. Use the clocks for elapsed
time. To scrub, change samples or isolate verification, open the
[offline replays](../tools/request-race/README.md) in a browser from a checkout.

### DefraDB worker restart

![Two DefraDB workers sign, journal, recover and verify the same 256-byte payload](../tools/request-race/index.gif)

[Interactive worker replay](../tools/request-race/index.html) ·
[Probe source](../tools/request-race/probe.rs)

Nine paired runs used DefraDB `faa03f4c` with Vera 0.2.1 and DefraDB
`29231235` with Vera preview `a62c8aa8`. Two local test processes
received a start signal, signed the same payload, reopened their workers,
checked that pending bytes matched and verified the signer. No RPC or
consensus time is included. Each column reports its own median.

| Signing path | Wire bytes | Sign and journal | Recover | Verify | Total |
|---|---:|---:|---:|---:|---:|
| BLS | 435 | 11.52 ms | 40.50 ms | 0.60 ms | 52.38 ms |
| BLS + ML-DSA-65 | 3,753 | 15.55 ms | 40.59 ms | 0.71 ms | 57.53 ms |

The hybrid request added 3,318 bytes. Reopening the worker took about
40 ms in both builds. The two builds differ, so the 5.15 ms gap in total
medians cannot be attributed to cryptography alone.

### Four validators and one policy

![Four validators report matching policy receipts under BLS and ML-DSA-65 finality](../tools/request-race/cluster.gif)

[Interactive cluster replay](../tools/request-race/cluster.html) ·
[Six recorded writes](../tools/request-race/cluster.json)

Both phases ran on one local 0.3.0 development cluster. The replay aligns
each pair at submission. A spoke marks when the client observed a receipt.
It does not measure individual votes or the path between validators.
Each row summarizes three pre-signed policy creations. Times end at the
last matching receipt. RPC response sizes include JSON encoding.

| Finality | Request | Certificate | Median light block RPC | All four receipts, median |
|---|---:|---:|---:|---:|
| BLS threshold | 374 B | 131 B | 3,167 B | 271.9 ms |
| ML-DSA-65 | 3,692 B | 9,972 B | 28,769 B | 399.4 ms |

The larger certificate is visible in the proof response. Three writes
per phase illustrate the flow and cannot establish sustained throughput.

## Programs

The recordings and CSV work on `main`. To run the preview Rust examples,
tests or extended benchmark, use a separate checkout with the matching
[measurement harness](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/crates/vera-e2e/tests/pq_dissemination_load.rs).
Run these commands from the repository root, then run the benchmark
commands in that checkout. Use fresh test directories.

```sh
git fetch origin ce4e990bf736bedb96006e44033fb3ec3eb1b9b0
git worktree add --detach ../vera-measurements ce4e990bf736bedb96006e44033fb3ec3eb1b9b0
cd ../vera-measurements
```

| Program | What it does | Command |
| --- | --- | --- |
| `crates/vera-e2e/examples/pq_command_auth.rs` | Signs and verifies one command stream per method and signer count, and models when each command is authenticated | `cargo run --release -p vera-e2e --features post-quantum --example pq_command_auth [rounds] [commands]` |
| `crates/vera-node/examples/pq_dissemination_sizes.rs` | Encodes Commonware Simplex votes and certificates of both schemes for 1, 4, 7 and 16 validators, plus light-block epoch material and the ML-DSA-65 committee directory | `cargo run --release -p vera-node --example pq_dissemination_sizes` |
| `crates/vera-e2e/tests/pq_dissemination_load.rs` (ignored) | Runs one local four-validator deployment under BLS threshold finality, activates ML-DSA-65 finality as operators do, and runs the same load again | `VERAD_BINARY=… cargo test --release -p vera-e2e --features post-quantum --test pq_dissemination_load -- --ignored --test-threads=1` |
| `.github/workflows/pq-measurements.yml` | Runs all three on a hosted `ubuntu-24.04` runner (4 vCPU) for a pull request that changes them, and on dispatch | — |

The signed batch exists only in the benchmark. Nothing in this document
changes the protocol.

## Scale the committee and offered load

Run the optimized harness from the current 0.3.0 branch. The earlier
snapshot linked above predates the committee size option. Choose a fresh
output directory on a host with sufficient memory for all validators.

```sh
python3 tools/performance/committee_load.py target/committee-load \
  --nodes 4 7 10 16 --rate 100 --seconds 15 \
  --burst-rate 2000 --burst-count 2048
```

The runner starts a fresh cluster per size, sequentially. It measures BLS
and hybrid policy creations from 1, 8 and 32 signers under each finality
scheme, followed by a 32-signer hybrid burst per scheme. The example
targets 22,096 writes per cluster. For comparable DKG windows it uses
64-block epochs and two-view terms at every size. Between workloads the
runner stages each voter's pin and key, stops the committee and restarts
all nodes together. This keeps the old quorum from advancing through
activation while some nodes have yet to enable checkpoint capture.
Restart time is outside the measured windows. The benchmark does not
qualify a rolling upgrade.

To measure delays at epoch boundaries, run the same workload twice
on one host, keeping the validator count, daemon, timeouts and signer
counts fixed. Use a fresh cluster for each run.

```sh
python3 tools/performance/committee_load.py target/ten-64 --nodes 10 --epoch-length 64
python3 tools/performance/committee_load.py target/ten-128 --nodes 10 --epoch-length 128
```

Each directory includes `10-intervals.csv`. For each workload, this records
the time between changes to the finalized height observed by the submitting
client. The first observation has no preceding interval. Multiple heights
seen in the same millisecond share one row. The receipt count covers the
measured requests only. The JSON report retains individual heights.

The timing table separates the time to submit all requests from the
remaining wait for the last observed finalization (drain). It counts
requests whose receipt heights the watcher first saw after submission
ended, even though receipt lookups run later. A poll can lag actual
finality. These counts include polling delay and cannot measure queue
depth inside a validator. The workload block count ends at the last
receipt height and excludes subsequent blocks during receipt lookup.

Compare intervals that include the first revision of an epoch
(`crosses_epoch=True`) with intervals inside the same epoch. An interval
includes client polling and scheduling delays. It cannot identify time
spent on individual consensus or storage operations. A burst may finish
entirely within one epoch, so check its actual heights before comparing
throughput between runs. Epoch length also changes the number of revisions
until a scheduled membership change takes effect.

### Interpreting a ten-validator burst

Two local runs of the same optimized macOS arm64 daemon on December 15
used 64-revision epochs and 32 hybrid signers. Both finalized all 2,048
policy creations in nine revisions under ML-DSA-65 finality. The first
run committed 121.4 commands/s (p95 14.73 s), the second 475.5 commands/s
(p95 1.76 s). The saved histories place the commands at heights 978–986
and 1197–1205 respectively. Neither range crosses an epoch boundary.
The client saw 24 revisions advance during the first run and 10 during
the second, including revisions without those commands. The first run
had no per-height timing, so the history alone cannot attribute the delay.

The repeat added client-side height observations. For ten complete
intervals spanning epoch boundaries under load, the median wait was
5.17 s under BLS and 4.88 s under ML-DSA-65 (five observations each).
These are shared-host measurements with all ten validators writing to
the same disk. The epoch effect warrants separate measurement from
signature costs. A single burst is not a sustainable capacity estimate.

The paired runs used the same release daemon (Vera `d655e1b1e1`,
SHA-256 `3010a3ae8bc0be9a7e56825f8256b6586292c25cc5ae0dd0a01d050789a55175`)
with coordinated restart and per-height diagnostics in the test harness.
Both runs committed all 22,096 commands each. The regular rate below
divides 9,000 commands by the sum of the six measured submission-to-finality
windows at 100 commands/s per finality scheme. Burst rates cover a separate
2,048 commands offered at 2,000/s. The submitting client reached 754/s
in the 64-revision ML-DSA-65 burst. One validator was sampled for three
seconds at the 383–384 transition in the 64-revision run. Other local
workloads were running during both tests.

| Revisions per epoch | Finality | Regular commands/s | Burst commands/s | Burst p95 |
| ---: | --- | ---: | ---: | ---: |
| 64 | BLS | 71.6 | 549.6 | 1.41 s |
| 64 | ML-DSA-65 | 72.4 | 475.5 | 1.76 s |
| 128 | BLS | 77.0 | 509.6 | 1.50 s |
| 128 | ML-DSA-65 | 76.4 | 409.6 | 2.38 s |

Longer epochs reduced the frequency of boundary events but did not remove
the pauses. The 128-revision run included three complete BLS boundary
intervals of 4.59–6.24 s and one ML-DSA-65 interval of 3.31 s. These
samples are too few to choose a production epoch length.

### Isolating the epoch pause

Ten local validators on one macOS host finalized 200 revisions without
client load in each of two fresh runs. The same instrumented release
binary wrote DKG snapshots directly in the first run and through a
buffer in the second. Both flushed the complete JSON before file sync,
atomic replacement and directory sync. The client polled every 25 ms.

| Measurement | Direct writes | Buffered writes |
| --- | ---: | ---: |
| Median JSON write time before sync | 845 ms (511 samples) | 8 ms (520 samples) |
| Median file sync | 12 ms | 16 ms |
| Height 63 to 64 | 3,472 ms | 1,333 ms |
| Height 127 to 128 | 6,946 ms | 1,290 ms |
| Height 191 to 192 | 5,391 ms | 1,351 ms |

The serializer issued many small writes while the validators shared a
disk. Buffering reduced time spent writing snapshots and left the
durability sequence unchanged. Three transitions per run give a local
diagnostic only. Use the ten-validator command above to measure the
effect under load on the deployment hardware.

The uninstrumented release build at `63a12f8d7a` (daemon SHA-256
`92000391bd81ca6cf3d93c453108cf25b5aa1d8504607e179440fb61cbb5f1d5`)
committed all 22,096 commands in the same ten-validator, 64-revision
workload. The intervals below cover consecutive heights at epoch changes
observed during the measured windows.

| Finality | Median boundary interval | Regular commands/s | Burst commands/s | Burst p95 |
| --- | ---: | ---: | ---: | ---: |
| BLS | 1.38 s (5 samples) | 94.7 | 418.3 | 2.85 s |
| ML-DSA-65 | 1.22 s (4 samples) | 94.7 | 388.3 | 2.94 s |

Regular throughput rose in both cases relative to the earlier 64-revision
run. Both bursts were slower. The BLS burst crossed height 512, while
the ML-DSA-65 burst stayed within one epoch. The client submitted 884
and 830 commands/s respectively, below the 2,000/s target. These runs
do not establish a change in peak capacity.

### Repeated bursts

Run multiple bursts before and after activation in one deployment.
The default is one burst per scheme. Each repeat uses fresh policy names
and continues the same 32 signers’ sequences. The CSV `run` column is
the one-based position in the JSON `runs` array.

```sh
python3 tools/performance/committee_load.py target/ten-repeat --nodes 10 --seconds 2 --burst-repeats 5
```

With the same buffered daemon, all 22,880 commands finalized, including
ten bursts of 2,048 hybrid requests. Each regular window lasted two
seconds instead of fifteen, so the dataset at the first burst was smaller.
The table summarizes five observations per scheme on one host.

| Finality | Median committed/s | Range committed/s | Range of burst p95 |
| --- | ---: | ---: | ---: |
| BLS | 485.3 | 392.5–532.6 | 1.48–3.09 s |
| ML-DSA-65 | 500.0 | 474.5–522.5 | 1.47–1.88 s |

The slowest BLS burst first observed height 320, an epoch boundary.
There was no preceding poll interval in that window. All five ML-DSA-65
bursts stayed within epochs. Their submission windows lasted 2.56–2.69 s,
with another 1.29–1.76 s until the last observed finalization. The
earlier 388.3/s burst took 2.47 s to submit and another 2.81 s to finish.
The extra time came after submission. These observations do not isolate
which validator operation caused the delay.

A separate four-validator run with `--nodes 4 --seconds 2 --burst-repeats 3`
finalized all 14,688 commands. The three ML-DSA-65 bursts took 1.80–1.85 s
to submit and another 3.28–3.85 s to finish. At the end of submission,
1,178–1,296 of 2,048 requests had yet to be observed as finalized.
In the last burst, heights 1358–1361 contained no measured receipts,
then heights 1364 and 1365 each contained 256. The interval was inside
one epoch. The observer cannot tell which requests were available or
eligible at each proposer.

### Peer forwarding under concurrent load

```sh
python3 tools/performance/committee_load.py target/four-clients --nodes 4 --clients 4 --seconds 2 --burst-repeats 5
```

Each signer uses one client throughout a window. Clients submit concurrently
to node zero at a shared target rate. The sender now waits for the next
quota slot if Commonware has limited **all** recipients. It waits at most
one replenishment interval (1 ms at 1,000 messages/s) per attempt, rechecks
whether the request is still pending and retries once. Concurrent callers
can also wait in the sender queue. Partial delivery and longer outages
still rely on periodic reannouncement.

Two fresh four-validator clusters on macOS used the same 64-revision epochs,
32 hybrid signers and five bursts of 2,048 requests per scheme at a target
of 2,000/s. Both finalized all 22,880 requests including regular windows.
Throughput and p95 columns are medians of the five bursts. The final column
counts heights without measured receipts **between** the first and last
receipt heights, summed across bursts.

| Forwarding | Finality | Submitted/s | Committed/s | Burst p95 | Interior heights without receipts |
| --- | --- | ---: | ---: | ---: | ---: |
| Immediate | BLS | 1,997 | 283 | 6.12 s | 67 |
| Bounded wait | BLS | 956 | 541 | 1.44 s | 3 |
| Immediate | ML-DSA-65 | 1,996 | 304 | 5.29 s | 69 |
| Bounded wait | ML-DSA-65 | 992 | 584 | 1.52 s | 3 |

At every such height the recorded proposals selected zero candidates.
No selected candidate was dropped during execution. This matches gaps
in peer delivery under quota pressure. The submitting node can retain
requests that other proposers have yet to admit. Slower submission reduced
the wait after submission and improved completed throughput.

The paired diagnostic used Commonware `f8bbe919` with `PQ_PROPOSAL_TRACE=1`
and a three-second idle window in the Rust harness. The command above uses
the standard 65-second idle window and omits diagnostic logging. The
release daemon SHA-256 values were
`d3e50cce02474e9128f9abf712119e846e99f973cae0b7435911b17422e4499f`
(immediate) and
`0231f19ffe0766b3b01385546c32e97990be43c52fb46f9712a35a9522702bbb`
(bounded wait). Other builds shared the host. Recheck on deployment
hardware before setting capacity limits.

### Reading the results

Compare the target against actual submission attempts per second. By default one
client sends pre-signed commands sequentially, so slow RPC responses can
limit the achieved rate. Committed throughput includes drain time. Timing
ends when the submitting node first reports the receipt height finalized.
These numbers exclude signing. The runner flags missing counters, refused
or unfinished operations and fails on a reverted policy creation. Keep
the Markdown, JSON, logs and provenance together. Results on one host
include competition for CPU and disk between validators.

## Comparing the release with Vera 0.2.0

The [preview measurement workflow](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/.github/workflows/pq-measurements.yml)'s manual dispatch also builds
Vera 0.2.0 and the candidate from their locked sources. It runs four
fresh loopback validators for each turn in baseline, candidate, candidate,
baseline order. Each version uses its own compatible workload driver.
The shared workload registers objects, checks certified receipts and ACP
reads across replicas, and restarts a replica to verify recovered receipts
and state. The job retains the raw observations and records source,
lockfile, executable and host provenance.

This release comparison uses the common BLS request and finality path.
Use the separate BLS-to-ML-DSA activation measurement to quantify the
change in finality scheme and hybrid request envelopes. Vera 0.2.0 has
no matching ML-DSA, hybrid transport or sealed bulletin baseline.

A local sample on an 18-core Apple Silicon host used Rust 1.99.1,
release builds of `966394b4ff` and `c88f79f5b2`, 600 registrations per
run at 40/s, and two runs per version. Every run verified all 600
operations. The restarted replica had zero receipt or state mismatches.

| Metric | Vera 0.2.0 | Vera candidate |
| --- | ---: | ---: |
| Committed registrations/s | 39.03 | 39.21 |
| Certified receipt p95 (ms) | 519.72 | 424.88 |
| Registration and verified read p95 (ms) | 520.28 | 429.02 |
| Permission read p95 (ms) | 1.85 | 2.86 |
| Restart to probe observed (ms) | 2856.15 | 1716.26 |

The first runs shared the host with test and build activity. Per-run
receipt p95 ranged from 466–573 ms on 0.2.0 and 363–487 ms on the
candidate. Permission read p95 ranged from 1.64–2.06 ms and 1.28–4.45 ms,
respectively. These samples characterize this loopback run.

## 1. Command authentication: per command against signed batches

### What is compared

- **Per command** is the shipped envelope, `vera_domain::HybridNativeTx`:
  a native BLS request plus an ML-DSA-65 signature over the domain, genesis
  identifier, key generation and the request's signing data. The benchmark
  calls `BlsSigner::sign_hybrid_native_tx_with_sequence` to sign and
  `HybridNativeTx::decode_wire` + `verify` to check, as admission does.
- **Batch k** (k = 1, 8, 32) is a measurement-only format
  (`pq_command_auth/batch.rs`): one BLS and one ML-DSA-65 signature over a
  header that binds the deployment's genesis identifier, the key generation,
  the BLS signer, the chain, an expiry, the command count and an ordered
  binary Merkle root. Each leaf binds its position and the command's exact
  signing data (deployment, sequence, signer, target, calldata), so each
  command keeps its own identity, sequence and receipt. Every command of a
  batch has the same signer; sequences must strictly increase. The tests in
  `batch_tests.rs` refuse reordered, duplicated, changed or foreign commands,
  a wrong signer, genesis, generation or expiry, a corrupted signature, and
  malformed or misplaced inclusion proofs.
- A signer's queue flushes a batch when it is full or 5 ms or 20 ms after its
  first command. Batch 1 flushes at once.

### The budgets

The budgets are the ones set for this comparison on 5 December (the plan
behind the earlier component results in #405). A batch configuration passes
when, at the same offered load and signer count:

1. it carries materially fewer bytes per command than the per-command
   envelope (below 90 %), and
2. it costs materially less verification CPU per command (below 90 %), and
3. its p99 **added** authentication latency, paired per command against the
   per-command envelope in the same round, stays within its flush window
   (5 ms or 20 ms).

Batch 1 has no flush window; it is reported for the cost of the batch
encoding alone.

### Computed: bytes per command

From the encodings (256-byte calldata, the size the operation baseline
submits; s = 337 bytes of signing data for such a command):

| Form | Formula | Bytes per command |
| --- | --- | ---: |
| BLS-only native request | 1 + RLP(chain, sequence, 48-byte key, target, calldata, 96-byte signature) | 435 |
| Hybrid per command | 1 (tag) + 8 (generation) + 3,309 (ML-DSA-65) + 435 | 3,753 |
| Batch of k | (3,471 + k · (4 + s)) / k, where 3,471 = 1 + 8 + 8 + 1 + 48 + 96 + 3,309 | k = 1: 3,812; k = 8: 774.9; k = 32: 449.5 |
| Author proof for one batched command | 3,471 + 1 + s + 32 · ⌈log₂ k⌉ | k = 8: 3,905; k = 32: 3,969 |

The ML-DSA-65 public key (1,952 bytes) is not in any of these: validators and
outside verifiers take it from the certified command-key binding.

These are also the bytes a block carries per command, since a block carries
requests as submitted. On the network each request travels twice per peer:
the admitting validator forwards it to the other n − 1 validators
(`TxGossip`), and the leader broadcasts the block that carries it to n − 1
peers. With four validators that is 6 copies: 22,518 bytes per hybrid
command against 2,610 per BLS-only command, 4,649 per command in full
batches of 8, and 2,697 in full batches of 32.

### Computed: verifications per command

Each validator authenticates a native request twice: once at admission (RPC
on the receiving node, `TxGossip` on the others) and once when the block is
built or re-executed (`authenticate_native_tx` in the executor). A deployment
of n validators therefore runs 2n hybrid verifications per command, each one
BLS verification and one ML-DSA-65 verification. A batch would need 2n per
batch, not per command.

### Measured: component benchmark (hosted runner)

[Run 47990981932](https://github.com/sourcenetwork/vera.rs/actions/runs/47990981932),
job "Command authentication and certificate sizes" (`pq_command_auth 3 1024`):
Intel Xeon 6975P-C, 4 vCPU, Linux x86-64, rustc 1.99.1, 3 interleaved rounds
of 1,024 commands per row; load average 4.15 / 2.16 / 0.90 at start and
1.00 / 1.30 / 0.94 at end. An earlier run of the same program
([47985793924](https://github.com/sourcenetwork/vera.rs/actions/runs/47985793924),
AMD EPYC 7763, load average 4.62 at start) measured every primitive 30–110 %
slower and reached the same verdicts, except that it passed 32 signers at
10,000 per second with 32-command batches and a 20 ms window by 0.03 ms.

Thread CPU per primitive over one command's signing data (median of 201):

| Primitive | µs |
| --- | ---: |
| BLS sign (client, arkworks) | 453.0 |
| BLS verify (blst) | 1,004.2 |
| ML-DSA-65 sign (client, RustCrypto `ml-dsa`) | 556.0 |
| ML-DSA-65 verify (RustCrypto `ml-dsa`) | 156.2 |

BLS verification, not ML-DSA-65, dominates a hybrid verification: 1.17 ms
per command, of which 1.00 ms is BLS. Batching amortises both halves.

The latency model: a signer signs its dispatches one after another; one
verifier core checks them in the order they are signed. The p50/p99 columns
are the time from a command's arrival to its authentication; "p99 added" is
the p99 of the per-command difference against the per-command envelope in
the same round. One core verifies about 850 hybrid commands per second, so at
1,000 and 10,000 offered commands per second the per-command rows are queues
that grow for the whole run. A validator spreads verification over its cores,
so those rows show one core's limit, not a node's latency.

| Signers | Offered/s | Method | Mean batch | Bytes/command | Verify µs/command | p50 ms | p99 ms | p99 added ms | Passes |
| ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 1 | 100 | per command | 1.00 | 3,754.6 | 1,168.2 | 2.20 | 4.70 | — | — |
| 1 | 100 | batch 1 | 1.00 | 3,813.6 | 1,167.4 | 2.19 | 4.30 | 2.28 | no (not cheaper) |
| 1 | 100 | batch 8 / 5 ms | 1.00 | 3,813.6 | 1,169.1 | 7.19 | 9.31 | 7.31 | no |
| 1 | 100 | batch 8 / 20 ms | 2.00 | 2,078.1 | 584.1 | 15.57 | 23.82 | 21.75 | no (latency) |
| 1 | 100 | batch 32 / 20 ms | 2.00 | 2,078.1 | 583.9 | 15.53 | 23.81 | 21.74 | no (latency) |
| 1 | 1,000 | per command | 1.00 | 3,754.6 | 1,168.0 | 96.87 | 201.72 | — | — |
| 1 | 1,000 | batch 8 / 5 ms | 5.00 | 1,037.5 | 234.1 | 5.33 | 8.59 | 0.00 | yes |
| 1 | 1,000 | batch 8 / 20 ms | 8.00 | 776.5 | 146.3 | 5.84 | 10.24 | 0.00 | yes |
| 1 | 1,000 | batch 32 / 20 ms | 19.69 | 518.9 | 59.7 | 12.86 | 22.96 | 10.18 | yes |
| 1 | 10,000 | batch 8 / 20 ms | 8.00 | 776.5 | 146.3 | 26.50 | 49.85 | 0.00 | yes |
| 1 | 10,000 | batch 32 / 5 ms | 32.00 | 451.1 | 36.9 | 3.86 | 6.35 | 0.00 | yes |
| 8 | 100 | batch 8 / 20 ms | 1.00 | 3,812.0 | 1,166.9 | 22.19 | 24.46 | 22.33 | no (nothing batched) |
| 8 | 1,000 | per command | 1.00 | 3,753.0 | 1,168.5 | 88.42 | 172.78 | — | — |
| 8 | 1,000 | batch 8 / 5 ms | 1.00 | 3,812.0 | 1,167.5 | 93.30 | 177.42 | 7.46 | no (nothing batched) |
| 8 | 1,000 | batch 8 / 20 ms | 2.98 | 1,507.0 | 392.9 | 15.17 | 24.50 | 15.87 | yes |
| 8 | 1,000 | batch 32 / 20 ms | 2.98 | 1,507.0 | 392.6 | 15.16 | 24.49 | 15.87 | yes |
| 8 | 10,000 | batch 8 / 20 ms | 8.00 | 774.9 | 146.4 | 30.96 | 56.73 | 0.00 | yes |
| 8 | 10,000 | batch 32 / 20 ms | 21.33 | 503.7 | 55.1 | 16.40 | 29.00 | 15.34 | yes |
| 32 | 100 | batch 8 / 20 ms | 1.00 | 3,812.0 | 1,167.4 | 22.21 | 24.46 | 22.47 | no (nothing batched) |
| 32 | 1,000 | per command | 1.00 | 3,753.0 | 1,168.1 | 88.04 | 173.11 | — | — |
| 32 | 1,000 | batch 8 / 5 ms | 1.00 | 3,812.0 | 1,166.9 | 93.17 | 176.93 | 7.84 | no (nothing batched) |
| 32 | 1,000 | batch 32 / 20 ms | 1.00 | 3,812.0 | 1,168.5 | 108.57 | 193.07 | 23.01 | no (nothing batched) |
| 32 | 10,000 | per command | 1.00 | 3,753.0 | 1,171.0 | 548.69 | 1,086.39 | — | — |
| 32 | 10,000 | batch 8 / 5 ms | 2.00 | 2,076.5 | 585.0 | 254.38 | 498.72 | 7.01 | no (latency) |
| 32 | 10,000 | batch 8 / 20 ms | 6.40 | 883.3 | 182.7 | 55.59 | 108.96 | 21.81 | no (latency) |
| 32 | 10,000 | batch 32 / 20 ms | 6.40 | 883.3 | 182.6 | 55.52 | 108.66 | 21.80 | no (latency) |

The full table, every method for every signer count and rate, is the job
summary and the `pq-measurements-components-*` artifact of the run
(`command-auth.md`, with raw rounds in `command-auth.jsonl`).

A batch helps when one signer submits more than one command inside the flush
window. The offered rate per signer decides it, not the total: 1,000 commands
per second spread over 32 signers is 31 per signer per second, and a 20 ms
window then almost never holds a second command, so every batch is a batch
of one that waited for its window. The same holds for 100 commands per second
over 8 signers. The busy signer (1 signer at 1,000 or more per second, 8
signers at 1,000 or more) passes all three budgets with 8- and 32-command
batches and a 20 ms window.

These results agree with the 5 December component run reported in #405
(standalone ML-DSA-65 through AWS-LC on an Apple M5 Max, without the hybrid
BLS half): that run also had the single busy signer benefit and the
32-signer cases miss.

### Measured: finality latency of the hybrid envelope on four validators

`pq_dissemination_load` offers 600 policy creations at 40 per second from 1,
8 and 32 signers, BLS-only and hybrid, first under BLS threshold finality and
then under ML-DSA-65 finality, and a burst of 1,024 hybrid commands from 32
signers at 1,000 per second. Latency runs from submission to the moment node
0 first reports the block finalized (polled every 10 ms).

[Run 47990981932](https://github.com/sourcenetwork/vera.rs/actions/runs/47990981932),
job "Four validators, BLS then ML-DSA-65 finality": one hosted `ubuntu-24.04`
runner with 4 vCPU runs all four validators and the client; release `verad`;
64-block epochs with two-view leader terms; ML-DSA-65 finality from height
1,920. The load average is taken at the start of each run.

| Finality | Envelope | Signers | Offered/s | Commands | Request bytes | Committed/s | p50 ms | p95 ms | p99 ms | Load average 1/5/15 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| BLS threshold | BLS only | 1 | 40 | 600 | 375 | 39.9 | 104 | 218 | 236 | 1.40 / 3.18 / 2.10 |
| BLS threshold | BLS only | 8 | 40 | 600 | 374 | 40.0 | 104 | 214 | 231 | 1.53 / 3.13 / 2.10 |
| BLS threshold | BLS only | 32 | 40 | 600 | 374 | 39.9 | 103 | 217 | 240 | 1.82 / 3.12 / 2.12 |
| BLS threshold | Hybrid | 1 | 40 | 600 | 3,693 | 39.8 | 112 | 224 | 242 | 2.04 / 3.10 / 2.12 |
| BLS threshold | Hybrid | 8 | 40 | 600 | 3,692 | 39.9 | 107 | 224 | 246 | 2.33 / 3.11 / 2.14 |
| BLS threshold | Hybrid | 32 | 40 | 600 | 3,692 | 39.8 | 110 | 225 | 243 | 2.18 / 3.03 / 2.14 |
| BLS threshold | Hybrid | 32 | 1,000 | 1,024 | 3,692 | 213.3 | 539 | 1,032 | 1,121 | 4.60 / 3.55 / 2.33 |
| ML-DSA-65 | BLS only | 1 | 40 | 600 | 376 | 39.8 | 103 | 214 | 234 | 1.51 / 2.78 / 2.20 |
| ML-DSA-65 | BLS only | 8 | 40 | 600 | 374 | 39.8 | 103 | 216 | 239 | 2.43 / 2.92 / 2.25 |
| ML-DSA-65 | BLS only | 32 | 40 | 600 | 374 | 39.8 | 106 | 221 | 240 | 1.89 / 2.78 / 2.21 |
| ML-DSA-65 | Hybrid | 1 | 40 | 600 | 3,694 | 39.8 | 107 | 226 | 248 | 1.47 / 2.64 / 2.18 |
| ML-DSA-65 | Hybrid | 8 | 40 | 600 | 3,693 | 39.7 | 110 | 225 | 241 | 1.14 / 2.51 / 2.14 |
| ML-DSA-65 | Hybrid | 32 | 40 | 600 | 3,692 | 39.7 | 106 | 228 | 253 | 1.93 / 2.60 / 2.18 |
| ML-DSA-65 | Hybrid | 32 | 1,000 | 1,024 | 3,692 | 201.7 | 501 | 1,009 | 1,223 | 2.28 / 2.64 / 2.20 |

No command was refused or left unfinished. "Committed/s" counts finished
commands from the first submission to the last finalization; at 40 per
second it equals the offered rate. Request bytes are the encoded requests
(ACP policy creations, so a little smaller than the 256-byte-calldata
fixture).

At 40 commands per second the hybrid envelope added 3–8 ms to p50 and 3–15 ms
to p99 finality under BLS finality, and 0–7 ms to p50 and 2–14 ms to p99
under ML-DSA-65 finality. Moving finality to ML-DSA-65 changed p50 by −5 to
+3 ms for the same envelope and signer count. Every one of these differences
is within the run-to-run spread of a shared 4-vCPU runner; the 1,000-per-second burst is
bounded by the runner itself (four validators and the client on four
vCPUs), not by either scheme. The verdict on batches does not depend on this
table.

### Added finality latency of batches

Batches are not in the protocol, so their finality latency on a deployment is
not measured. It is the per-command finality latency above plus the batch's
added authentication latency in the component table: a batch adds its fill
delay (up to its flush window) and saves verification time on the critical
path. For the passing busy-signer rows the added latency is at most 15.9 ms
p99, against block finality measured in hundreds of milliseconds or more.

### Conclusion against the budget

- **Busy signers** (1 or 8 signers at 1,000 or more commands per second):
  batches of 8 and 32 with a 20 ms window pass all three budgets. Batches of
  32 carry 451–519 bytes per command against 3,753 and cost 37–60 µs of
  verification per command against 1,168.
- **Many sparse signers**: every batch setting misses the added-latency
  budget for 32 signers at every rate measured, and for any signer below about
  50 commands per second. Up to 1,000 commands per second over 32 signers a
  batch holds one command: it costs slightly more than the per-command
  envelope (3,812 against 3,753 bytes) and waits for its flush window. At
  10,000 per second (312 per signer per second) a 20 ms batch holds 6.4
  commands and cuts bytes by 76 % and verification by 84 %, but its p99 added
  latency is 21.8 ms, 1.8 ms over the window.
- **Batch 1** never pays: it is 59 bytes larger than the per-command
  envelope at equal CPU.

The budget is still missed for the 32-signer cases. The open decision is in
#405.

## 2. Dissemination: ML-DSA-65 attributable against BLS threshold certificates

### Computed: votes and certificates

`pq_dissemination_sizes` builds each message with Commonware's own types
(`Notarize::sign`, `Notarization::from_notarizes` and so on) and encodes it as
it goes on the wire (`Vote` and `Certificate` enums). BLS is Vera's
`vrf::Scheme<_, MinSig>` (a vote carries a partial vote and a partial seed
signature, 48 bytes each); ML-DSA-65 is Commonware's attributable
`simplex::scheme::ml_dsa` (one 3,309-byte signature per vote and per signer
in a certificate, plus a signer bitmap). The quorum is 2f + 1 of n.

Commonware's voter broadcasts, in a view that notarizes and finalizes a
block, its notarize vote, the notarization, its finalize vote and the
finalization, each to all n − 1 peers. So one validator sends
(n − 1)(notarize + finalize + notarization + finalization) per view, and the
deployment n times that. A view is one block when no view is nullified; an
epoch is 192 blocks unless genesis sets `blocks_per_epoch`.

| Validators | Quorum | Scheme | Vote | Notarization / finalization | Sent per validator per block | Sent by all per block | Sent by all per 192-block epoch |
| ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | BLS threshold | 133 | 132 | 0 | 0 | 0 |
| 1 | 1 | ML-DSA-65 | 3,346 | 3,355 | 0 | 0 | 0 |
| 4 | 3 | BLS threshold | 133 | 132 | 1,590 | 6,360 | 1.22 MB |
| 4 | 3 | ML-DSA-65 | 3,346 | 9,973 | 79,914 | 319,656 | 61.4 MB |
| 7 | 5 | BLS threshold | 133 | 132 | 3,180 | 22,260 | 4.27 MB |
| 7 | 5 | ML-DSA-65 | 3,346 | 16,591 | 239,244 | 1,674,708 | 322 MB |
| 16 | 11 | BLS threshold | 133 | 132 | 7,950 | 127,200 | 24.4 MB |
| 16 | 11 | ML-DSA-65 | 3,346 | 36,446 | 1,193,760 | 19,100,160 | 3.67 GB |

A nullify vote is 100 (BLS) or 3,313 (ML-DSA-65) bytes and a nullification
99 or 9,940 / 16,558 / 36,413 bytes for 4 / 7 / 16 validators. Transport
framing and encryption add the same per-message overhead to both schemes.

ML-DSA-65 multiplies the consensus traffic of a four-validator deployment by
50, of seven by 75 and of sixteen by 150: BLS certificates are constant size,
ML-DSA-65 certificates grow with the quorum, and every validator forwards
every certificate it assembles. At 16 validators each validator sends
1.19 MB per block for consensus alone.

Verification work moves the other way. On the hosted runner (run
47990981932, single-thread medians of 31, load average 4.15 at start), a BLS
vote takes about 920 µs to verify alone (Commonware batches them) and a
certificate about 920 µs whatever the committee; an ML-DSA-65 vote takes
39 µs and a certificate 117 / 193 / 431 µs for 4 / 7 / 16 validators (one
verification per signer).

### Computed: what clients and catch-up receive

A light block (`vera_getLightBlock`) and every proof built on it (receipt,
record, prefix and permission evidence) carry the block, the finalization and,
for BLS, the epoch material. Under ML-DSA-65 the epoch material is empty and
the verifier holds the committee instead, fetched and verified once per
committee change.

| Validators | Finalization, BLS | Finalization, ML-DSA-65 | BLS epoch material per light block | ML-DSA-65 committee directory, once per committee | Certificate bytes per light block, BLS | Certificate bytes per light block, ML-DSA-65 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 131 | 3,354 | 135 | 2,029 | 266 | 3,354 |
| 4 | 131 | 9,972 | 423 | 7,981 | 554 | 9,972 |
| 7 | 131 | 16,590 | 711 | 13,933 | 842 | 16,590 |
| 16 | 131 | 36,445 | 1,575 | 31,789 | 1,706 | 36,445 |

The RPC returns these as hex in JSON, so a response carries twice the bytes.
An unchanged committee is carried to the next epoch as a 32-byte digest
record (`carry_mldsa65_committee`); only a change costs a new directory.

State sync and snapshot catch-up transfer the same authenticated state in
both modes; finality adds one finalization at the target (131 against 9,972
bytes for four validators) and the committee directories from the pinned
checkpoint to the target, one per committee change. Block backfill through
marshal fetches a block with its finalization, so each backfilled block costs
9,841 bytes more for four validators. Each node retains one finalization per
block in marshal's archive and one in finalized history: 2 × 9,972 bytes per
block for four validators, about 3.8 MB per 192-block epoch, against
2 × 131.

### Measured: four validators in both modes

Same run. Counters come from each validator's resource snapshots
(`vera_resource_diagnostics=debug`, every 30 s): the runtime's outbound
bandwidth, which counts every byte written to a peer connection including
framing and encryption, and the p2p messages sent on the vote channel (0)
and the certificate channel (1). Each value is the growth between the first
and last snapshot of the window, divided by the blocks the node finalized
between them, and summed over the four validators. The idle window is 65 s
with no commands; the loaded window spans all the runs of one mode above.

| Finality | Window | Blocks counted per node | Commands | All validators' outbound bytes per block | Vote messages sent per block | Certificate messages sent per block | Load average 1/5/15 |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| BLS threshold | idle | 288, 289, 289, 290 | 0 | 10,514 | 23.9 | 24.1 | 1.40 / 3.18 / 2.10 |
| BLS threshold | loaded | 780, 779, 778, 779 | 4,624 | 95,591 | 24.0 | 24.1 | 3.53 / 3.46 / 2.34 |
| ML-DSA-65 | idle | 288, 288, 288, 288 | 0 | 332,490 | 24.8 | 24.6 | 1.56 / 2.81 / 2.20 |
| ML-DSA-65 | loaded | 1,044, 1,044, 761, 761 | 4,624 | 411,128 | 24.9 | 25.1 | 2.04 / 2.59 / 2.20 |

The message counts confirm the model: 4 validators × 3 peers × 2 votes = 24
vote messages and as many certificate messages per block; the excess over 24
is nullify votes and nullifications. The bytes agree with the encodings. Idle
under BLS, 10,514 bytes per block is the computed 6,360 bytes of votes and
certificates plus about 4.2 KB of everything else (empty block broadcast,
transport framing, peer discovery). Idle under ML-DSA-65, the computed
319,656 bytes plus the same 4.2 KB plus the measured excess of 0.8 nullify
votes (3,313 bytes each) and 0.6 nullifications (9,940 bytes each) gives
332,400 against 332,490 measured.

Clients read the same difference
(`vera_getLightBlock` and `vera_getCurrentRecordProof` response sizes, hex in
JSON): a light block was 2,547 bytes under BLS and 21,577 under ML-DSA-65,
and current record evidence 3,938 and 23,174 bytes. The finality evidence in each
is a 131-byte finalization plus 423 bytes of epoch material against a
9,972-byte finalization.

A local run of the same measurement on a shared Apple M5 Max (load average
between 30 and 206) completed; it counted 24 vote and certificate messages per
block plus more nullifications than the hosted run. Its timings are not
reported.

### Candidate rerun

[Run 48276473816](https://github.com/sourcenetwork/vera.rs/actions/runs/48276473816)
checked GitHub's merge revision `9f9d0940ca0966a3a9cca45e94a955273c720380`.
Both jobs passed. The four-validator rows below use the same hybrid request
format and 32 signers. Both schemes completed every offered command.

| Workload | BLS commits/s | ML-DSA-65 commits/s | BLS p95 | ML-DSA-65 p95 |
| --- | ---: | ---: | ---: | ---: |
| 600 requests at 40/s | 39.7 | 39.7 | 231 ms | 242 ms |
| 1,024 requests at 1,000/s | 161.4 | 155.1 | 910 ms | 4,053 ms |

All-validator outbound traffic across the loaded windows was 98,619 and
419,080 bytes per block, respectively. The ML-DSA-65 interval counted
986, 704, 706 and 707 blocks across the four nodes. The component job
measured verification of four-validator finalization certificates at
921.0 µs for a 132-byte BLS certificate and 116.4 µs for a 9,973-byte
ML-DSA-65 certificate. It reported a dirty checkout.

The cluster ran on one shared runner with different background load in the
two phases. The burst figures describe a finite backlog on this candidate.
Sustainable capacity and qualification of the final pinned build are separate
measurements.

### Recovery candidate rerun

[Run 48299220020](https://github.com/sourcenetwork/vera.rs/actions/runs/48299220020)
checked GitHub's merge revision `b0bb277251cbf2ccbd74786c064690f91561213f`
using Rust 1.99.1 on four hosted Linux vCPUs. Both jobs passed. The rows use
32 hybrid signers, and all offered requests committed in both phases.

| Workload | BLS commits/s | ML-DSA-65 commits/s | BLS p95 | ML-DSA-65 p95 |
| --- | ---: | ---: | ---: | ---: |
| 600 requests at 40/s | 39.9 | 39.5 | 239 ms | 266 ms |
| 1,024 requests at 1,000/s | 98.1 | 133.6 | 8,587 ms | 1,538 ms |

The loaded windows measured 122,219 and 414,022 outbound bytes per block
across all validators. The component job verified a 132-byte BLS finalization
certificate in 918.6 µs and a 9,973-byte ML-DSA-65 certificate in 116.6 µs
(single-thread medians). The burst order reversed relative to the previous
run while steady rates stayed similar. Treat the burst numbers as observations
from shared runners. This run used the provisional dependency graph, and
the component report marked its checkout dirty. The release workflow keeps
measurement output outside the checkout so it can record source cleanliness.

### Conclusion against release gate 4

- The encoded sizes match the running deployment: the idle per-block traffic
  measured in each mode is the computed vote and certificate traffic plus the
  same few kilobytes of other traffic, and the per-channel message counts
  confirm that every validator forwards every certificate.
- For four validators, ML-DSA-65 finality costs about 0.33 MB of
  consensus egress per block for the whole deployment, about 50 times BLS,
  and 9.4 KB more per light block or proof. At 16 validators it is 19 MB per
  block for the deployment. This is the constraint the plan names: the cost of
  votes and certificates is separate from how commands are disseminated, and
  early batch or coded dissemination does not reduce it.
- Not measured here, and still open for gate 4: the early VINC batch and
  coded proposal dissemination candidates (not built), preverification CPU,
  queue pressure, recovery time, and the fault exercises (unavailable
  providers, conflicting or malformed data, pruning and failover).


### Development benchmark after command-binding validation

[Run 48282938432](https://github.com/sourcenetwork/vera.rs/actions/runs/48282938432)
measured merge checkout `9ac3cd4638f2685516de3d01717594f906e81497` on a shared
hosted runner. Both phases used 32 hybrid request signers and four validators.

| Measurement | BLS finality | ML-DSA-65 finality |
| --- | ---: | ---: |
| Committed requests/s, offered 40/s | 39.9 | 39.6 |
| Write confirmation p95, offered 40/s | 246 ms | 266 ms |
| Committed requests/s, 1,024-command burst | 126.6 | 95.8 |
| Write confirmation p95, 1,024-command burst | 3,525 ms | 8,531 ms |
| Loaded outbound bytes/block across all validators | 126,278 | 428,964 |
| Median certificate verification | 917.9 µs | 116.4 µs |

The burst offered 1,000 requests/s and all 1,024 finalized in each phase.
One-minute host load during the burst was 3.56 for BLS and 5.28 for
ML-DSA-65. These are development measurements on the pinned Git dependency.
Repeat them with the release binary and the registry dependency graph.

## One hundred wake-ups

On 15 December 2026, four local validators activated ML-DSA-65 finality
and one stopped. Each run submitted 100 signed policy creations, one at
a time, after 33 seconds of inactivity per write. The first followed a
verified read. The other 99 resumed directly. Timing starts at submission
and includes receipt polling every 20 ms on all three live validators.
The stopped member caught up without a further write and scheduled key
rotation passed in both runs.

| Leader / notarization | Median | p95 | p99 | Max | Over 1 s |
|---|---:|---:|---:|---:|---:|
| 500 / 1,000 ms | 1,014.5 ms | 1,125 ms | 1,569 ms | 1,647 ms | 53/100 |
| 3,500 / 4,000 ms | 413.5 ms | 482 ms | 489 ms | 501 ms | 0/100 |

[All 200 samples](idle-wakes-20261215.csv) are in milliseconds in
submission order. The median averages the middle pair. p95 and p99
use nearest ranks. The debug daemon was built from `149083f16a`
(SHA-256 `848dafb05e85cb69eeeae2d50e20b4dd00b17bcaeb0e1bfb82552c1fd62a133a`).
Harness revision `06a25b7a4d` ran the shorter timeout first, with
16-view terms, 128-block epochs, 2-second nullification retries and
debug resource snapshots. Each run used a fresh cluster.

**Keep current defaults.** The longer timer performed better on this
fixed schedule. The [earlier burst test](#does-the-first-write-delay-recur)
recorded a 2,742 ms wake with the same longer timer. Fixed pauses can
repeatedly hit a favorable part of a leader term. Vary pause lengths,
outage timing and run order before generalizing to real traffic.

## Run the extended benchmark

From the [preview checkout](#programs) with the native [build prerequisites](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/README.md#development),
choose a new output directory and allow roughly two hours plus compilation.

```sh
python3 tools/performance/idle_wakes.py target/idle-wakes
```

The runner builds an optimized daemon and runs the two configurations
sequentially. It records the revision, working tree status, toolchain,
lockfile and executable hashes, both logs and a CSV. Rebuild the table
without starting validators with
`python3 tools/performance/idle_wakes.py --summarize-only target/idle-wakes`.
The recorded debug runs above are a reference for the procedure. Keep
optimized results separate. See [storage measurements](#repeated-wake-ups-and-disk-usage)
for the separate journal pruning test.

## Demand-driven finality after activation

Four local validators ran the debug daemon from `f6b75a6d` with ML-DSA-65
finality. Each run held height 193 for 185 seconds. A client whose freshness
window had expired rejected two witnesses, refreshed with a quorum and read
ACP at the same height. A write then reached all four validators and the
scheduled key rotation completed. Neither run grew the history WAL.

| Leader / notarization timeout | Nullifications/s | Runtime writes/s | Outbound/s | First write to all four |
| --- | ---: | ---: | ---: | ---: |
| 500 / 1,000 ms | 1.85 | 37,956 B | 74,180 B | 619 ms |
| 3,500 / 4,000 ms | 0.28–0.29 | 5,734–5,871 B | 11,230–11,497 B | 321 ms |

Rates are per validator over five or six 30-second intervals at the idle
height. Runtime writes count bytes written, not retained disk space.
Simplex still advances views when no proposal arrives. Longer timeouts
reduced that traffic by about 85% here, but can delay recovery from a
silent leader. The two single write observations cannot establish a
latency improvement. Production timeouts are unchanged.

Run each configuration separately with `VERAD_BINARY` set to the built daemon.

```sh
for timeout in 500 3500; do
  PQ_QUIET_SECONDS=185 PQ_QUIET_LEADER_MS=$timeout \
    cargo test --locked -p vera-e2e --features post-quantum \
    --test pq_dissemination_load idle_quorum -- --ignored --exact --nocapture
done
```

### Does the first-write delay recur?

The debug daemon at `149083f16a` ran three bursts of 32 hybrid-signed ACP
policy creations each. Every burst followed 33 seconds without writes.
The same four local processes used 128-block epochs and the default 16-view
terms. In the outage runs the fourth validator stayed down across all bursts,
then recovered the last receipt before key rotation. Each run passed recovery
(where applicable) and rotation.

Elapsed time starts at submission of a pre-signed request and ends when all
online validators serve successful receipts, polled every 20 ms. The next
request waits for that result. The first burst followed a verified read.
The next two resumed directly from idle. All times below are milliseconds.

| Online | Leader / notarization | First write of each burst | Other 93 median | p95 | Max |
| --- | --- | --- | ---: | ---: | ---: |
| 4/4 | 3500 / 4000 | 347, 514, 385 | 328 | 384 | 429 |
| 3/4 | 3500 / 4000 | 286, 2742, 481 | 298 | 331 | 374 |
| 3/4 | 500 / 1000 | 422, 484, 547 | 293 | 366 | 1085 |

The longest delay occurred after the second idle period with no restart.
These three samples per configuration cannot establish how often it occurs.
The earlier idle byte measurements used shorter terms. Measure both traffic
and tail latency under the deployment's actual leader schedule before tuning.

Set `VERAD_BINARY` and run the following for each timeout. To run with
all validators online, replace the exact test name with `idle_quorum`.

```sh
PQ_QUIET_DEFAULT_TERMS=1 PQ_QUIET_SECONDS=33 PQ_QUIET_LEADER_MS=3500 \
  PQ_QUIET_WRITES=96 PQ_QUIET_BURST=32 \
  cargo test --locked -p vera-e2e --features post-quantum \
  --test pq_dissemination_load idle_quorum_with_offline_validator \
  -- --ignored --exact --nocapture
```

### Idle traffic with default leader terms

On 15 December 2026 we repeated the four-validator loopback test above
with `PQ_QUIET_DEFAULT_TERMS=1` on both runs. This selects 16-view terms
and 128-block epochs. The debug daemon was built from `149083f16a`
and the test harness from `73015e27bf`. Both runs held height 385 for
185 seconds, rejected insufficient witnesses, refreshed a verified read
without advancing height, finalized the write and completed scheduled rotation.

Each row uses five consecutive 30-second intervals per validator at the
idle height. Rates are per validator. The last column is one observation.

| Leader / notarization timeout | Nullifications/s | Runtime writes/s | Outbound/s | First write to all four |
| --- | ---: | ---: | ---: | ---: |
| 500 / 1,000 ms | 1.85 | 37,820 B | 73,915 B | 677 ms |
| 3,500 / 4,000 ms | 0.28–0.29 | 5,734–5,871 B | 11,231–11,498 B | 504 ms |

Across all four validators the longer timers reduced both byte counters
by 84.7% over the sampled intervals. History WAL size stayed constant in
both runs. Retained storage growth needs a longer measurement. Keep the
current timers until repeated pauses with an offline leader establish the
tail latency cost of waking up. The burst results above show why one
successful wake-up is insufficient.

### Repeated wake-ups and disk usage

For a wake-only sample, set `PQ_QUIET_WRITES=100` and `PQ_QUIET_BURST=1`
in the offline-validator command above. Run each timeout separately.
Allow about an hour per run. Report the nearest-rank p95 and p99 of all
100 writes, the maximum, and the number exceeding one second. A partial
run cannot establish the tail. Check that the restarted validator recovered
the final receipt and rotation completed before accepting the run.

For a separate storage run on Unix, set `PQ_QUIET_STORAGE=1`. This switches
the validators to warning-level logging and disables debug resource snapshots.
In the 500 ms offline-validator run, these opt-in snapshots accounted for
over 99.9% of stdout on each live validator. The storage run therefore
measures file sizes without collecting the runtime counters used above.
On 15 December, four local debug validators running the pacing change
in `87affe0c15` reached two maintenance revisions with 16-view terms and
500/1,000 ms timeouts. The test verified the same empty revision from
every validator at each height. The table reports the range of Commonware allocations
across validators at 180 seconds and at the first complete sample where
all four had reclaimed space.

| Revision | At 180 s | After pruning | Elapsed to sample |
| --- | ---: | ---: | ---: |
| 386 | 7.48–7.55 MiB | 5.52–5.85 MiB | 304 s |
| 387 | 7.04–7.10 MiB | 6.08–6.61 MiB | 337 s |

The client then refreshed its expired head, checked access, submitted
a write and verified the scheduled rotation. The run used sequential
startup before activation. Other workloads shared the host. These two
cycles demonstrate reclamation, but do not establish a long-term bound.

#### 24-hour idle storage qualification, 15–16 December 2026

Four local validators running [`903ef6428c`](https://github.com/sourcenetwork/vera.rs/commit/903ef6428cb5a7fcd32df3630b92fa7d316472dd)
completed **306 maintenance cycles** with ML-DSA-65 finality. The observation
lasted 86,542 seconds (24 h 02 min 22 s). The previous cycle ended at
86,261 seconds. All four validators stayed at the same height during each
180-second idle check, then verified the same maintenance revision with
no user commands. The median cycle took 281 seconds.

Commonware allocation fell within the 30-second pruning window in
**1,224 of 1,224** validator comparisons. These figures measure allocated
disk space immediately after each successful pruning check.

| Validator | Commonware after first cycle | Median reclaimed per cycle | Commonware after cycle 306 | Finalized history, first → last |
| --- | --- | --- | --- | --- |
| 0 | 7.28 MiB | 2.08 MiB | 10.72 MiB | 2.04 → 5.04 MiB |
| 1 | 7.35 MiB | 2.13 MiB | 10.68 MiB | 2.04 → 5.04 MiB |
| 2 | 7.23 MiB | 2.17 MiB | 10.59 MiB | 2.04 → 5.04 MiB |
| 3 | 7.18 MiB | 2.22 MiB | 10.58 MiB | 2.04 → 5.04 MiB |

Retained allocation rose between heights 1538 and 1843. This run establishes
that maintenance repeatedly reclaimed space, leaving the long-term storage
ceiling open. The largest valid Commonware sample across all phases was
13.89 MiB. Files disappeared during 26 Commonware scans. One initial scan
was excluded and 25 maintenance scans were retried before the cycles passed.

After another 33 seconds idle, two peers alone could not refresh an expired
client view. A quorum refreshed it and the client verified an absent ACP policy
and read the administration record without advancing height. All four validators
returned a successful receipt for the first hybrid write in **539 ms**.
This is a single observation with all validators online.

The [24-hour samples](idle-storage-20261215-24h.csv) include the
[12-hour checkpoint](idle-storage-20261215-12h.csv) as their first 612 rows.
Each row pairs the idle measurement at height `h - 1` with the first successful
four-node pruning check at height `h`. Subtract `maintenance_commonware_bytes`
from `idle_commonware_bytes` to reproduce the reclaimed amounts. Phase times
are relative to cycle start and `total_seconds` is cumulative. Initial scans
and intermediate retries are outside this paired dataset.

#### Reproduce the storage run

Run two maintenance cycles on four local validators with default terms.
Keep the host awake and run this separately from latency measurements.

```sh
cargo build --locked --release -p verad
VERAD_BINARY="$PWD/target/release/verad" PQ_QUIET_DEFAULT_TERMS=1 \
  PQ_MAINTENANCE_CYCLES=2 PQ_QUIET_WRITES=1 PQ_QUIET_STORAGE=1 PQ_QUIET_LEADER_MS=500 \
  cargo test --release --locked -p vera-e2e --features post-quantum \
    --test pq_dissemination_load idle_quorum -- --ignored --exact --nocapture \
    >target/idle-storage.log 2>&1
```

For the 24-hour run replace `PQ_MAINTENANCE_CYCLES=2` with
`PQ_MAINTENANCE_SECONDS=86400 VERA_E2E_DEADLINE_SCALE=16`. This uses a
512-revision epoch so the same certified committee covers the observation.
The clock starts after activation. The test completes the cycle in progress
at the deadline and prints cumulative elapsed seconds after each cycle.

Each cycle samples the data directories at the start and after 180 seconds
at the same height. The test checks that all four nodes agree on one
certified revision with no user transactions, then requires each node's
Commonware allocation to fall below its idle sample within 30 seconds.
The client then exercises quorum refresh, a write and voter rotation.
Keep `PQ_QUIET_SECONDS` shorter than a maintenance cycle for those checks.

Each `idle_storage` JSON line identifies a node, height, component, phase
and elapsed seconds. Compare the `idle` and `maintenance` samples for each
node separately. Report Commonware and finalized history separately.
Logs are diagnostic output. Older whole-directory samples included logs
and should not be used to estimate retained consensus storage.

Use `allocated_file_bytes` for filesystem allocation and `logical_bytes`
for file lengths. Neither counter measures total bytes written. A scan
with an error has no usable value. Repeat it before drawing conclusions.
Leave sampling disabled for latency runs because directory scans can
affect cache state and wake timing.

## Active ring across validator key rotation

On 17 December 2026, four local Vera validators ran revision
`376d17d86ac2700b90b0c69cf7f993c56123f897`. Three registered participants
confirmed the main and PET public keys of a two-of-three ring under BLS
finality. The validators switched to ML-DSA-65, rotated all four voting
keys and recovered a validator from a snapshot. The validator identities
and ring membership stayed fixed.

The Rust regression compares the entire certified ring record against
its original active state at activation, after voter key rotation and on
the validator that imported the snapshot. Run it with the matching daemon.

```sh
cargo build --locked -p verad
cargo test --locked -p vera-e2e --features sealed-bulletin,post-quantum \
  --test native_hybrid_commands \
  finalized_validator_boundary_rotates_and_recovers_mldsa65_snapshot -- --exact
```

### Managed Orbis gateway verification

These checks cover the optional managed Orbis deployment. Vera 0.3.0
and embedded Gents homes run independently of Trust API. The ML-DSA
committees certify Vera history. The Orbis ring uses its own threshold
scheme, recorded for each run.

A local check ran the native Go client from
[Trust API 73a1f2f](https://github.com/sourcenetwork/trust-api/commit/73a1f2febd9b29adafade41375dfe452e5092865)
against a running validator's live RPC endpoint. Each read started
a new process with the historical public key, deployment anchor, activation
pin and committee evidence through the indicated epoch.

| Verified by Trust | Epoch | Certified height | Result |
| --- | ---: | ---: | --- |
| First ML-DSA-65 committee | 3 | 100 | Original active record |
| Successor committee | 4 | 130 | Same record and both public keys |

The test participants signed confirmations for fixture keys. The separate
[managed ring run](https://github.com/sourcenetwork/trust-api/actions/runs/49972908843)
exercised Orbis key generation and gateway restart with a fixed validator
committee.

### Managed ring across two ML-DSA committees

A local integration run on December 17 joined the two fixtures above.
Four Vera validators ran revision `376d17d`, three native Orbis nodes ran
[4b9dc16](https://github.com/sourcenetwork/orbis-rs/commit/4b9dc166464f674171f804529c9fb928597c7eea)
with BLS12-381, and Trust API ran `73a1f2f` with Go 1.27.5. DefraDB
`2e6f673` ran in Docker. The local test harness connected the services
to the same deployment and waited for both rings to become active before
enrolling the validator keys.

The gateway exercised direct and relayed creation, denied a different
actor and recovered the original outcomes after restart. The fixture
checked both generated rings on all four validators. It then retained
one complete record for comparison against fresh certified reads.

| Trust client read | Epoch | Height | Result |
| --- | ---: | ---: | --- |
| ML-DSA-65 activation | 5 | 161 | Same active ring and both public keys |
| All four voter keys rotated | 6 | 193 | Identical record after recovery |

The gateway process exited before activation. The reads used new Trust
client processes with the deployment anchor and epoch evidence. This
checks continuity of the existing ring. Creating a new ring after rotation
and keeping a gateway connected throughout the transition remain untested.

Two follow-up checks identified operational limits.

* A second ring matched at heights 162 and 193. Orbis nodes started
  with only the historical key could no longer decode protocol-state
  proofs during resharing. One node exceeded the ten-second shutdown
  deadline. A successful Trust read alone does not qualify resharing.
* Stopping Orbis before activation passed the three store checks with
  production key derivation. The Trust client verified height 643 in
  epoch 20. While the nodes restarted, the committee evidence staged
  through epoch 21 fell behind. The next Trust read refused epoch 24.
  The restart check ended during initialization, before readiness.

For continuous operation, test authenticated evidence refresh while
services are running and when startup spans multiple epochs. Require
fresh protocol-state reads, successful resharing and clean shutdown.
Keep rejecting reads beyond the last verified committee.

### Refreshing a running verifier (December 18)

A follow-up local run used the same validator and service revisions with
the updated Vera client linked into the Trust verifier and the restarted
Orbis nodes. The service trust directory pointed at a surviving validator's
continuously updated committee evidence. The operator supplied the genesis,
historical key and activation pin separately.

The gateway completed both ring creations and its restart checks. Orbis
stopped before activation. The first Trust read verified the retained
record at height 225 (epoch 7). After the voter rotation and removal of
one validator from the test network, the three Orbis processes reopened
their existing stores using a surviving endpoint. All three reached
readiness and exited cleanly. A single Go client verified the same ring
at heights 258 and 345 (epochs 8 and 10) without reloading its configuration.

This run covers a planned restart and subsequent committee refresh. It
does not establish that a new resharing ceremony completed or that a
gateway stayed online across initial activation. A service with only a
historical key still needs a provisioned transition configuration. Remote
deployments must arrange delivery of successor proofs.

The repository's four-validator regression above now keeps a service
verifier open across the voter rotation. It stages the successor proof
separately from activation. The client regression also tests a missing
proof, a proof for the wrong epoch and concurrent reads across two epochs.

```sh
cargo test --locked -p vera-client --features post-quantum --test mldsa65_successor
```
