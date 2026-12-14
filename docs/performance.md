# Performance measurements

[Watch the recorded replays](post-quantum-measurements.md#recorded-replays) · [Compare wake latency](post-quantum-measurements.md#one-hundred-wake-ups) · [Run the extended benchmark](post-quantum-measurements.md#run-the-extended-benchmark)

For the 0.3.0 preview see [post-quantum measurements](post-quantum-measurements.md),
including separate figures for first writes after idle and subsequent
writes. Repeat capacity qualification with the selected binaries before
applying older workload budgets to this release.

For the current local operating budgets and their measured margins, see
[qualified workload and storage envelope](storage-resource-envelope.md).
It combines completion, verified receipt/read latency, restart, sampled RSS and
retained-file gates for the growing 90,000-operation and fixed 360,000-operation
profiles. Historical measurements below keep their original sources and scopes.

See the [measurement provenance and storage accounting](measurement-provenance-20261014.md)
for the current source-bound measurement set, build recipes and raw artifacts.

See the [October 14 growing-state and overload measurements](native-qualification-20261014.md)
for 90,000 verified registrations, measured latency and memory curves, four-worker
backlog recovery and the earlier recovery deadline that remains unexplained.

See [native admission saturation](native-pressure.md) for the focused queue-full
resource and recovery fixture, separate from ordinary offered-load measurements.

See the [October 13 two-hour compaction follow-up](native-qualification-20261013.md#two-hour-compaction-follow-up)
for 360,000 verified operations, lower observed memory use, the measured chart
and the remaining resource limits.

See the [October 12 native candidate measurements](native-qualification-20261012.md)
for the final Regolith source, 90,000-operation growing workload, recovery results
and independently checked executable provenance.

See the [matched Go/Rust and allocator measurements](performance-20261011.md)
for the independently checked October 11 runs and their qualification limits.

## Nuclei RPC comparison

The optional `nuclei-rpc` feature runs the validator's HTTP and WebSocket
JSON-RPC transport on Nuclei sockets. JSON-RPC request handling and Commonware's
consensus runtime still use Tokio. Nuclei 0.5 requires Rust 1.99, while the
standard build remains on the repository's pinned toolchain.

```sh
cargo +1.99.0 build --locked --release -p verad --features nuclei-rpc
```

The Performance workflow can compare this build against the ordinary Tokio RPC
build on one Linux runner, using the same source, Rust version and native workload.
Both binaries are built before the interleaved passes, and their checksums,
backend selection, workload results and host details are retained as artifacts.

[The October 29 epoll comparison](https://github.com/sourcenetwork/vera.rs/actions/runs/40759601379)
ran two interleaved passes per variant at a fixed offered load. Registrations
completed at about 19.9 workflows/s for both variants; p95 time to certified
receipt was 220–221 ms with Tokio and 220–222 ms with Nuclei. This limited
run does not establish a throughput ceiling or a performance advantage. It does
not measure the io_uring backend or WAN behavior.

```sh
gh workflow run performance.yml --ref main \
  -f nuclei_rpc_comparison=true -f nuclei_rpc_backend=epoll
```

Select `io_uring` to test that backend on a host that permits it. A forced
unsupported backend fails; it does not silently fall back. The comparison
measures the recorded offered workload, not maximum throughput or WAN behavior.

Vera provides these workload drivers:

- `operation_baseline`: four local members; certified native ACP writes,
  optional verified permission reads, per-member resource samples, replica
  reconciliation, and hard-restart checks. Growing registrations and repeated
  updates to a fixed object set exercise different memory behavior.
- [`mixed_policy_workload`](mixed-policy-workload.md): four local validators;
  nested-policy grants, revocation, regrant, certified permission and owner
  checks, and a hard restart over a growing dataset.
- `wan_baseline`: externally provisioned members, with explicit network and
  deployment settings. See [WAN gates](wan-gates.md).

The [Performance workflow](../.github/workflows/performance.yml) runs after a
successful main-branch CI push, or through manual dispatch. It builds release
binaries before measurement and runs Regolith history on a
hosted runner. It measures 3,000 operations at 50 offered arrivals/s,
first with growing registrations and then with 128 repeatedly updated objects.
These are fixed-load baselines, not searches for maximum throughput. They are
not part of every pull request's test loop.

Before final-state reconciliation, `operation_baseline` selects the highest
measured receipt revision and waits up to 30 seconds for that exact receipt on
every replica. It compares the transaction hash, block hash, height and status
before checking final ownership and permissions. Earlier receipts alone do not
establish that later updates are visible. The `replica_state_barrier` record
reports the selected receipt, replica count and wait duration separately from
workload latency and throughput. Existing receipt, state and restart assertions
remain required.

## Hosted Linux baseline on October 6, 2026

[Performance run 37446569842](https://github.com/sourcenetwork/vera.rs/actions/runs/37446569842)
built the daemon and workload runner from clean source
[`04206becaac360b8d22b6e032f2319b1d28c0000`](https://github.com/sourcenetwork/vera.rs/commit/04206becaac360b8d22b6e032f2319b1d28c0000)
with Rust 1.98.0, `--release --frozen`. Both history backends passed growing
registrations and archive/unarchive updates over 128 fixed objects. Each run
offered 3,000 writes at 50/s, with one certified current-permission check per
write, and completed all 3,000 workflows in 60.09–60.18 seconds including drain.

| History | Workload | Completed/s | Receipt p95 (ms) | Permission p95 (ms) | Workflow p95 (ms) | Sampled member RSS (MiB) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| RocksDB | Growing registrations | 49.88 | 282.77 | 10.12 | 289.14 | 216.71–252.45 |
| RocksDB | Fixed 128 updates | 49.85 | 282.85 | 11.55 | 290.76 | 219.60–240.27 |
| Regolith | Growing registrations | 49.92 | 290.74 | 13.07 | 298.40 | 213.79–250.06 |
| Regolith | Fixed 128 updates | 49.88 | 290.43 | 12.58 | 297.53 | 216.86–238.38 |

All four runs recorded zero unsent, unknown, rejected, reverted, incomplete or
verification-failed operations and zero client/server throttles. Each fixed
workload checked 1,464 allowed and 1,536 denied permission outcomes. Each run
reconciled all 3,000 outcomes across four replicas, killed one member, committed
a probe with the remaining three, restarted the member, and checked all 3,000
outcomes again with zero receipt or state mismatches. Restart to observed probe
state took 1.08–1.32 seconds, outside the timed workload.

Each backend used a separate Ubuntu 24.04 hosted runner with four logical CPUs
and about 16 GB RAM, containing all four members and the workload client.
RocksDB ran on an AMD EPYC 7763 and Regolith on an AMD EPYC 9V74; differing host
models and background load prevent a controlled backend speed comparison.
The artifacts record clean source revisions, binary hashes, runner image,
configuration and observations. They use the `Normal` fixture preset (500 ms
leader and 1,000 ms notarization timeouts), pipelining with 16-view terms and
optimistic distance 4, a 100 ms proposal window,
192-revision epochs, 256 retained consensus revisions and 128 outstanding
workflows. Storage syscall tracing was disabled.

These approximately 60-second runs qualify the offered 50/s load on those
hosts; they do not establish maximum throughput, a soak result or a sustained
memory bound. RSS ranges cover 61 one-second samples per member during each
workload, with no missing members. Setup, signing, replica reconciliation and
restart checks are outside throughput timing. Receipt latency includes
scheduled-arrival delay and 50 ms polling, not just consensus finality. This
simple ACP workload does not replace mixed-policy, WAN or power-loss gates.

## Sustained fixed-object qualification on October 9, 2026

[Performance run 37911830367](https://github.com/sourcenetwork/vera.rs/actions/runs/37911830367)
passed on clean source
[`7779a601`](https://github.com/sourcenetwork/vera.rs/commit/7779a6016487d7828646b37b981f357a518a8cbd).
Each backend completed 90,000 certified archive/unarchive operations over 128
objects, offered at 50/s for 30 minutes, with one verified permission read per
operation. All four replicas agreed on receipts and final state, including
after a hard restart. There were no rejected, reverted, unknown or incomplete
workflows, verification failures, or restart receipt/state mismatches.

| History backend | Completed workflows/s | Scheduled arrival to certified receipt p95 | Permission read p95 | Restart to observed probe |
| --- | ---: | ---: | ---: | ---: |
| RocksDB | 49.9975 | 265.11 ms | 4.10 ms | 7.10 s |
| Regolith | 49.9965 | 294.08 ms | 13.05 ms | 13.09 s |

Each backend ran four validators and the client on a separate hosted Linux
machine, using normal release builds and pipelined Simplex. Receipt latency
includes arrival scheduling and client polling; it is not pure consensus
finality. Different host CPUs prevent a controlled backend comparison. These
results qualify this offered workload, not maximum capacity, WAN deployment,
complex-policy load or power-loss durability.

All members supplied 1,801 one-second RSS samples and at least 68 actual node
diagnostic snapshots. Per-member RSS started at 228–233 MiB and ended at
508–542 MiB for RocksDB and 537–568 MiB for Regolith. Anonymous RSS accounts
for nearly all growth; file-backed RSS stayed within about 0.32 MiB of its
initial value. RSS continued growing late in both runs, so a sustained memory
bound remains unproven even with a fixed live object set. Increasing absolute
journal offsets alone do not indicate retained memory: pruning boundaries
advanced with them. Numeric reports, resource series, charts and the interactive
replay are in the linked run's artifacts; raw node logs and keys are excluded.

## Regolith growing-state qualification on October 10, 2026

[Run 38056052301](https://github.com/sourcenetwork/vera.rs/actions/runs/38056052301)
measured source `b3131f408078107f59254cfe9e107e510b3139c2`, using the normal
release build, default glibc 2.39 allocator and periodic numeric diagnostics.
Four local validators certified all 90,000 distinct ACP object registrations
offered at 50 operations/s over 30 minutes. Permission checks, reconciliation on
all four replicas and a hard restart passed with zero unresolved operations,
receipt mismatches or state mismatches. The workload recorded no throttling or
missing member resource samples.

| Measurement | Result |
| --- | ---: |
| Completed workflows/s | 49.994 |
| Scheduled arrival to certified receipt p95 | 265.348 ms |
| Verified permission read p95 | 3.929 ms |
| Scheduled arrival to complete workflow p95 | 267.409 ms |
| Restart to observed certified probe | 12.915 s |
| Peak sampled RSS per validator, including final checks | 899.03–924.86 MiB |
| RSS growth per validator during minutes 20–30 | 148.28–177.16 MiB |

This establishes the offered load on one hosted machine, not maximum capacity or
WAN performance. The dataset grows throughout the run; live query state remains
in memory. Continued RSS growth does not identify a leak or establish a sustained
memory bound. These records predate the additional Regolith reserved-memtable and
arena-pool counters; retaining allocation owners still need attribution.

## Regolith fixed-state qualification on October 11, 2026

[Run 38138147078](https://github.com/sourcenetwork/vera.rs/actions/runs/38138147078)
measured clean source `9d5c2b9ea7cb971a7871028b7b0b22d488a7ecbf` with normal
release binaries and default glibc 2.39 arena settings. Four local validators and
the client shared one four-CPU hosted Linux machine. The workload offered 90,000
archive/unarchive updates at 50/s over 128 objects, with one verified permission
read per update. All 90,000 workflows completed, all four replicas agreed, and
hard-restart inspection found no receipt or state mismatches. No operation was
unsent, unknown, rejected, reverted, incomplete or verification-failed.

| Measurement | Result |
| --- | ---: |
| Completed workflows/s | 49.995 |
| Scheduled arrival to certified receipt p50 / p95 / p99 | 158.054 / 265.267 / 275.109 ms |
| Verified permission read p95 | 4.184 ms |
| Scheduled arrival to complete workflow p95 | 267.162 ms |
| Restart to observed certified probe | 6.586 s |
| First sampled RSS per validator | 220.22–224.05 MiB |
| Last and peak sampled RSS per validator | 531.03–551.32 MiB |
| Observed process write bytes per validator | 4.35–4.36 GiB |

Each member supplied 1,801 one-second resource samples and at least 68 numeric
node snapshots, with no missing workload resource samples. Heap and syscall
tracing were disabled; opt-in resource logging was enabled. Kernel process write
counters include all stores and journals in the validator. They do not establish
physical-device write amplification, per-backend cost or synchronization latency.

RSS continued growing during the final ten workload minutes. Sampled history
block-cache usage remained zero through the first 1,200 seconds of the recorder's
clock, while RSS grew; reducing that cache's budget does not explain this early
interval. Memtable, reusable arena-pool and allocator-reserved/free counters also
changed. Their byte scopes overlap and do not identify all allocation owners.
Diagnostic recording includes setup and final reconciliation, so its timestamps
must not be equated with the timed workload interval.

The tested daemon's SHA-256 is
`05c6aa09252762130d135fbdc187ccdc71e186e8095362cd5688ac5e913da7e1`, matching
the independently reproduced Linux release build. The artifact records source,
runner and binary provenance, raw outcomes, numeric snapshots, plots and an
interactive replay. This is a verified offered-load result; maximum capacity,
steady-state memory, complex-policy load, WAN behavior and power-loss durability
remain separate gates.

## Native-only cleanup comparison on October 11, 2026

[PR performance run 38124358684](https://github.com/sourcenetwork/vera.rs/actions/runs/38124358684)
compared source `9d5c2b9ea7cb971a7871028b7b0b22d488a7ecbf` against
`88ffe0faf1e46ace8dcdeda423669f199aae91c9`. Both normal release binaries ran
on the same four-CPU hosted Linux machine using Regolith and the same head
workload runner, in head/base/base/head order. Each pass ran 600 growing
registrations and 600 updates over 32 fixed objects, offered at 20 workflows/s.
All eight runs completed every operation, verified four replicas and passed
hard-restart inspection with no receipt or state mismatches.

| Candidate workload | Completed workflows/s | Scheduled arrival to certified receipt p95 | Permission read p95 |
| --- | ---: | ---: | ---: |
| Growing registrations | 19.85–19.95 | 225.29–227.75 ms | 6.11–6.19 ms |
| Fixed 32-object updates | 19.89–19.92 | 223.74–227.58 ms | 6.12–6.30 ms |

Peak member RSS was about 1.8% lower than the base. All measured component and
full-stack changes remained within the 5% advisory threshold. These thirty-second
runs show no material regression for this offered load; they do not demonstrate
a storage-stall reduction, maximum capacity, steady-state memory bound or WAN
performance. The artifact includes the raw outcomes, source/binary provenance,
comparison, plots and interactive workload replays.

## Local mixed-policy qualification

The [current-schema mixed-policy run](mixed-policy-workload.md#current-schema-local-qualification)
at `a1cbace6` completed all 512 workflows and grew to 2,048 objects on four local
validators. At 4 offered workflows/s and 16 outstanding workflows, its timed
phase lasted 129.988 seconds and completed 3.939 workflows/s. Each workflow
contains five serial certified submissions and 60 verified permission checks.
All 3,075 submissions across setup, workload and final checks succeeded; all
five replica-verification phases and hard restart passed. The 708.34-second
whole run includes those final checks. This is a separate workload and host from
the hosted Linux baseline, with detailed latency, resource and timing limits in
the linked report.

## Allocator retention comparison

`allocator_comparison=true` runs two fresh four-validator fixed-state workloads
on the same hosted runner: the default glibc arena setting, then
`MALLOC_ARENA_MAX=2`. Each case offers 90,000 operations at 50/s over 30 minutes
against 128 objects, using the same prebuilt Regolith release binaries.
The ordinary performance workflow
and production configuration retain their existing allocator settings.

```bash
gh workflow run performance.yml --ref <branch> -f allocator_comparison=true
```

The recorder changes only the workload process and its descendants, records the
selected arena setting and libc version, and rejects conflicting allocator
or loader overrides for these controlled cases. Cases retain distinct manifests,
resource snapshots, certified permission checks, all-replica reconciliation,
restart verification, latency reports and interactive replays. Results are under
`objects-128-allocator-default` and `objects-128-allocator-2` in the Regolith
artifact. Private node directories are removed after extraction between cases.
The comparison cannot combine with growing-state, archive-retention or
storage-attribution modes.

[Glibc arenas](https://sourceware.org/glibc/manual/latest/html_node/Memory-Allocation-Tunables.html)
provide an allocation-concurrency limit, not a heap or RSS cap. Reducing their
number may trade allocation contention for lower retained memory. Compare the
whole RSS timeline, late-run growth, useful-operation latency and correctness;
a smaller final RSS alone does not establish a memory bound or identify a leak.
The fixed case order and single hosted machine make this an exploratory result,
not a production allocator recommendation or maximum-capacity measurement.

## Manual sustained fixed-state run

The same workflow accepts `sustained_fixed_state=true` only through manual
dispatch. It selects one Regolith fixed-state run: 90,000 offered
operations at 50/s against 128 objects, a 30-minute arrival schedule within the
driver's 360,000-update bound. It retains the normal release profile, normal
deadlines, 128 outstanding workflows, one verified permission read per write,
100 RPC connections, pipelined consensus, 192-revision epochs and 256 retained
consensus revisions. Receipt verification, all-replica reconciliation, hard
restart checks, per-member RSS sampling and both static and interactive reports
remain enabled.

```sh
gh workflow run performance.yml --repo sourcenetwork/vera.rs --ref <branch-or-tag> \
  -f sustained_fixed_state=true
```

For a longer fixed-state qualification, `extended_fixed_state=true` selects one
360,000-update case at the same 50/s load over two hours, using two glibc arenas.
Numeric resource snapshots are enabled without per-revision span-close tracing.
The driver has three hours for setup, arrivals, complete replica verification
and restart checks; the hosted job allows four hours including compilation.
This mode cannot combine with the allocator comparison, growing-state,
archive-retention or storage-attribution modes. It does not change the production
allocator or interpret successful completion as a memory plateau.

```sh
gh workflow run performance.yml --repo sourcenetwork/vera.rs --ref <branch-or-tag> \
  -f extended_fixed_state=true
```

Workload selection is validated before dependency installation. Controlled cases
delete private node directories only after their workload, extraction and report
checks pass. Failed-case directories remain private on the runner; exported
manifests retain bounded failure locations, not panic payloads or raw node logs.

`sustained_growing_state=true` selects the same schedule against a growing
dataset (the driver's zero-seeded object mode) instead of 128 fixed objects.
The two sustained modes are mutually exclusive.

```sh
gh workflow run performance.yml --repo sourcenetwork/vera.rs --ref <branch-or-tag> \
  -f sustained_growing_state=true
```

`sustained_memory_attribution=true` combines with either sustained mode. The
recorder enables the opt-in `vera_resource_diagnostics` target and, after the run,
`tools/performance/snapshot_metrics.py` flattens each 30-second node snapshot
into numeric records (`diagnostics.jsonl`: history memtable used/reserved,
arena-pool, pinned-metadata and block-cache bytes, execution index bytes and counts, light
block cache entries and bytes, durable height). Raw node logs remain excluded
from artifacts; only the numeric extraction is uploaded.
The [resource-control runtime check](https://github.com/sourcenetwork/vera.rs/actions/runs/38164867967)
completed 2,000 fixed-object updates, four-replica receipt reconciliation and
restart checks with zero receipt or state mismatches. All four members supplied
numeric snapshots and their logs contained no per-revision diagnostic events.
This bounded check validates logging selection, not sustained memory or capacity.

This resource target leaves per-revision tracing disabled. Earlier measurements
using `vera_diagnostics=debug` enabled resource snapshots and per-revision events;
they remain instrumented measurements.

State durability histograms in the runtime snapshots measure successful barrier
completion from the first poll and from finalization entry. Commonware's
finalized-block timer stops before this wait; its duration cannot substitute for
the barrier measurement. The histograms exclude later pruning and history
publication, and do not isolate individual sync calls or write-lock holds. Use
sample-count, sum and bucket differences over the workload interval, excluding
startup and verification. Numeric collection still has measurement overhead.

Resource diagnostics also enable Regolith statistics at history-store opening.
`history_write_statistics` contains batch input bytes, WAL bytes/syncs,
flush/compaction output bytes and admitted capacity-stall microseconds. These
process-local counters are sampled independently; disabled statistics are
unavailable rather than zero. In the selected backend, the batch input ticker
counts committed put/delete user-key bytes and put values. Internal column-family
prefixes, range-delete endpoints and failed writes are excluded. Vera's previous
Regolith pin, `f6958cf0cea97f658dbdbc3572063a8122645101`, counted input before
commit and included column-family prefixes. Historical amplification
ratios retain that denominator and must not be compared directly with current
ratios. Use byte differences over successful-write intervals with a nonzero
denominator, and exclude startup/reopening when estimating history write
amplification. WAL/flush/compaction output is backend accounting, not
physical-device I/O, and does not include Commonware state journals. Capacity
stall time covers admitted waits, not every blocked or failed write. Enabling
backend statistics adds measurement overhead; it does not change synchronous
history writes or the selected cache/pool budgets.

```sh
gh workflow run performance.yml --repo sourcenetwork/vera.rs --ref <branch-or-tag> \
  -f sustained_growing_state=true -f sustained_memory_attribution=true
```

The Regolith recorder receives these arguments:

```text
--timeout-seconds 7200 90000 50 128 1 normal 100 192 0 128 256
```

The recorder's two-hour process allowance includes request signing, the arrival
schedule, draining, reconciliation and restart verification. The selected job
has a three-hour allowance for cold compilation, measurement and reporting;
neither allowance changes a request, consensus or restart deadline. Scheduled
arrival time is not the driver's measured arrivals-and-drain duration or total
job time. This option defines a workload; it does not assert a completed run,
sustained capacity or a memory bound. A fixed live object set does not freeze
retained history or receipts; memory growth still requires attribution.

All sustained modes are mutually exclusive with `storage_attribution`;
conflicting inputs fail before checkout or build. Without a sustained option,
manual and successful main CI runs retain the existing two 3,000-operation
baselines and 60-minute job limit.
The workflow uploads only the named measurement, provenance and report artifacts;
raw runtime logs, configuration, keys and state directories are excluded.
For a failed runner, the manifest includes its exit status and up to 16 panic
locations from known workload source files. The recorder scans only the last
1 MiB of stderr and records whether that scan was truncated. Panic messages,
thread names, arbitrary paths and raw stderr remain private. An empty location
list does not identify the failure cause.

Memory attribution retains each member's private logs until extraction. The
collector reads multiline resource snapshots from the four node stdout logs;
the workload runner's stderr does not contain these events. Every member must
supply at least 60 snapshots for a 30-minute run. Missing members, empty logs,
incomplete snapshots and insufficient coverage fail the job.
An eight-operation diagnostic smoke run checks the actual node output before
the sustained workload starts; its fixture and raw output remain private.

`diagnostics.jsonl` identifies the member and records the node's UTC timestamp.
`recording_elapsed_seconds` starts at the recorder's manifest timestamp and
includes fixture setup, verification and restart; it is separate from workload
latency. Labelled runtime metric series retain distinct identities through
label hashes, while raw labels and logs stay private. The collector does not
invent timestamps from the nominal 30-second sampling interval.

On GNU/Linux, opt-in resource snapshots also report glibc `mallinfo2` accounting:
reserved arena bytes, bytes treated as in use, free arena bytes, and directly
mapped allocation bytes. GNU/Linux builds require glibc 2.33 or later for this
API; the hosted release build uses Ubuntu 24.04. Other targets report unsupported
values as `null`.
The statistics are sampled on the blocking pool and do not trim memory or change
allocator settings. Older snapshots without these fields remain readable.

These counters distinguish allocator-held free space from allocator-accounted
usage; they are not RSS or requested application payload sizes. Thread-cache
blocks may count as in use. Compare their timelines with the backend, index and
buffer-pool counters before attributing growth. Sampling is non-atomic and locks
allocator arenas, so it remains an opt-in diagnostic rather than a capacity run.
These counters cover glibc; a replacement allocator can hold memory outside them.
See [glibc allocation accounting](https://sourceware.org/glibc/manual/latest/html_node/Statistics-of-Malloc.html).

The Linux lifecycle job checks numbered `nodeN` directories in retained harness
clusters before deleting its private node logs. Each must provide supported
allocator counters with consistent arena accounting, including a cluster with
at least four numbered nodes. The `linux-lifecycle-allocator-evidence` artifact contains only sample
counts and minimum, maximum and last allocator byte counters; paths, labels and
raw logs are excluded. These checks qualify collection, not a sustained memory
bound or a workload capacity result.

Snapshots preserve the node process ID during extraction. The bounded lifecycle
artifact reports the number of observed process IDs only when every sample has
one; older recordings retain an unknown count. Lifecycle CI requires IDs on every
sample. Compare allocation trends within
one process, using known restart boundaries as well as its ID because operating
systems can reuse IDs. Older datasets without process IDs cannot provide that
identity from these counters alone.

Regolith snapshots separately expose `history_memory_bytes.pinned_table_metadata`
from its [pinned metadata property](https://github.com/sourcenetwork/regolith/blob/e7cf2732d0178defb02d9306cd8d1dae6406e4d8/src/engine/mod.rs#L3354). This measures metadata held
outside the block-cache budget by SST readers in the current version; it does not
cover every allocation or metadata held through older versions. Historical
RocksDB recordings have no value for this backend-specific counter. The allocator recordings
below predate this field and cannot attribute their growth to that metadata.

### Completed allocator accounting on October 10, 2026

[Run 38041684110](https://github.com/sourcenetwork/vera.rs/actions/runs/38041684110)
measured source `5afe4fa4` with the default glibc arena settings, a normal release
build and opt-in resource diagnostics. Each history backend completed 90,000
operations against 128 fixed objects at 50 offered operations/s. All four replicas
verified every outcome; restart checks inspected every operation with zero receipt
or state mismatches. RocksDB completed the workload in 1,800.107 seconds and
Regolith in 1,800.152 seconds. These offered-load timings are not capacity results.

The retained artifacts contain 295 allocator samples for RocksDB and 296 for
Regolith. Every sample has supported counters and consistent arena accounting.
The following ranges cover all four nodes:

| History backend | RSS increase, workload minutes 20–30 | Free arena increase, recording minutes 20–30 | In-use arena change, recording minutes 20–30 |
| --- | ---: | ---: | ---: |
| RocksDB | 38.67–65.30 MiB | 54.85–79.65 MiB | −29.48 to −17.36 MiB |
| Regolith | 45.06–68.30 MiB | 23.47–32.86 MiB | +28.20 to +31.32 MiB |

Diagnostic recording includes startup and post-workload verification; its time
axis differs from the workload RSS samples. Counters are non-atomic and do not
provide an exact RSS decomposition. Free arena growth supports investigating
allocator retention, while the different in-use trends require examining allocation
lifetimes. Neither dataset establishes a leak or a sustained memory bound.

## ACP lifecycle components

`component_baseline` includes policy edits and deletions with 32, 256 and 2,048
objects. Each object has an owner, a direct grant, an incoming userset grant,
a registration commitment and an amendment event. A separate case holds the
target at 32 objects while adding 2,048 objects and their dependent records to
another policy. This exposes both target-policy cost and work caused by unrelated
state.

Every measured operation starts from a fresh shared snapshot. Timings exclude
fixture construction, snapshot cloning, result disposal and restoration checks.
Before sampling, the fixture checks grant pruning, unchanged unrelated records,
snapshot isolation, serialization restoration and absence of resurrected grants
when a removed relation is reintroduced. These are module costs; they exclude
consensus, durable storage and RPC/proof generation.

Fixture version 3 retains the previous eleven measurements and adds
`acp_policy_logical_edit_32` and `acp_policy_logical_edit_2048`. These hold the
policy definition fixed and time removal of one relation with 32 or 2,048 target
objects. Each object has an owner and one direct reader grant. Outside timing,
the fixture checks the exact removed count, immediate access revocation,
restoration and no resurrection after recreating the relation. Physical rows
remain throughout these checks; `end_blocker` cleanup is excluded from the edit
timing. The report includes the 2,048/32 cost ratio for each head pass.

Comparisons still accept version 1 or 2 baselines and show new measurements
without inventing a baseline. Matching measurements retain their comparisons;
missing measurements or inconsistent fixtures fail the report. These component
ratios do not measure service throughput or establish a production resource bound.

## Creation, registration and bulletin components

Fixture version 4 retains the thirteen earlier measurements and adds policy
creation, object registration, archive and unarchive, plus bulletin namespace
registration and post creation/reads. Bulletin registration has separate cold and
warm cases: cold includes lazy ACP policy initialization; warm uses an existing
module policy. Post cases use 1 KiB and 64 KiB payloads with 64 proof bytes and an
authorized collaborator.

Before sampling, the fixtures check creation metadata, permission changes,
collaborator rejection before a grant and after revocation, post payload/proof
restoration and unchanged source snapshots. Every mutation starts from a fresh
snapshot; owned command preparation and result disposal occur outside its timer.
Reads include record decoding, allocation and result disposal. These are in-memory
module costs. They exclude signing, executor dispatch, durable storage, consensus,
transport and proof generation; bulletin reads do not verify application proof bytes.
Existing component fixtures remain comparable, and added cases report no baseline
until the target revision contains them.

Fixture version 5 also measures caller operation-token signing, delegation
authorization, delegated object registration and authenticated outcome recovery
through another worker. The actor uses an ES256K operation token; workers have
separate BLS identities. Fixture checks establish ownership, exact outcome
binding, unchanged effects on retry, rejection of worker/operation substitution,
and rejection after revocation before sampling. Module snapshots and owned
commands are prepared outside the execution timer. Result disposal is outside
all four timers. Authorization includes signature verification, claim/deployment
and operation checks, and the current token-revocation lookup. Registration
includes the original outcome and token-usage writes; retry includes authorization
and outcome decoding. Native worker-signature verification, RPC, consensus and
durable persistence are separate costs. Existing fixture versions retain their
baselines; these four additions initially have no baseline.

## Local pipelined load measurement

On September 19, 2026, four validators on one macOS host used RocksDB history,
16-view leader terms, optimistic distance 4, and a 100 ms proposal collection
window. The driver offered 48,000 native ACP workflows at 400/s for 120 seconds,
with one verified permission read per write and 1,024 outstanding workflows.
Builds and profiling were excluded from the measurement interval.

44,335 workflows completed in 121.342 seconds including drain (365.37/s).
Certified-receipt p95 was 2,643.88 ms; permission-read p95 was 1,288.77 ms;
complete-workflow p95 was 3,605.19 ms. The driver did not send 3,665 scheduled
workflows, so **the 400/s offered-load gate failed**. The completed-subset rate
is not a sustainable-throughput qualification or a comparison against the Go
implementation. All four replicas reconciled all 48,000 expected outcomes,
including absence of unsent requests; hard restart found zero receipt or state
mismatches. These local results do not establish WAN performance or 300 ms
finality.

A follow-up with direct storage-lock wakeups completed 44,515 workflows in
122.931 seconds (362.11/s), leaving 3,485 unsent. Receipt p95 was 2,562.16 ms,
permission p95 1,187.61 ms, and workflow p95 3,388.75 ms. Replica and restart
checks again found no mismatches. This also failed the offered-load gate;
these single trials do not establish a throughput improvement from the wakeup
change.

## Pull request comparisons

The [PR performance workflow](../.github/workflows/performance-pr.yml) measures
code-changing same-repository PRs on one hosted Linux runner. It checks out the
exact PR head and base-tip revisions and builds both node binaries with Rust
1.98.0 in the release profile with Regolith history on both sides.
One head-built `operation_baseline` drives both
revisions, giving them identical workload generation and correctness checks.
Before measurement, each node's `validator --help` is checked for
`--rpc-listener-fd`. Listener inheritance is enabled for both sides only when both
support it; otherwise both use address-based startup. Probe failures fail the job.
The selected mode and each binary's capability are recorded in `comparison.json`,
and the workload configuration records the selected mode.
The `[network.discovery]` section of the generated node configuration is decided
for each side on its own: a side gets it exactly when its committed source has
`crates/vera-config/src/discovery.rs`. A node that predates the setting rejects
the section and always runs the local discovery values the section states, so
both sides run the same listener settings and the difference does not suppress
deltas. `comparison.json` records `discovery_setting` per side, each workload
configuration records `discovery_section`, and the comparison fails a pass whose
record differs from its node source.
Component executables remain specific to each revision. All binaries are preserved
before four passes run in head/base/base/head order, with no compilation or chart
rendering between them.
Fork PRs cannot run this job because the locked dependencies require credentials.

Each pass measures 600 operations at 20 offered arrivals/s on four local
validators: growing registrations and repeated updates to 32 objects, both with
verified permission reads. Receipt, permission and full-workflow p95, completed
workflows/s, and peak member RSS appear in the check summary. Every pass must
satisfy the existing completeness, certificate, replica and hard-restart gates.
A failed run is never presented as improved performance. Configuration changes
are listed explicitly and suppress full-stack percentage comparisons. The driver
also generates genesis/configuration and verifies native receipts and proofs.
Before running workloads, committed ACP source supplies the explicit relationship
namespace and matching record schema. Known `relationship/v3/`, `relationship/v4/`
and `relationship/v5/` schemas are mutually incompatible for permission verification.
The v5 schema requires relation generations and a mandatory `RelationshipRecord`
`incarnation: u64` without a deserialization default. A v5 `PolicyRecord` that
names `nonce: PolicyNonce` and `policy_hash: PolicyHash` is a separate schema
(`policy_origin`): its creation call takes a nonce and its id binds the creator
([policy-ids.md](policy-ids.md)), so a runner of either cannot drive or verify
a node of the other. For these boundaries,
baseline full-stack passes are recorded as **not run** in `unavailable.json`; both head passes still require every correctness and recovery
gate. Reports show head-only values, no baseline success and no full-stack delta.
Unknown or inconsistent schemas fail. Other interface errors and failures on a
compatible baseline still fail the job. There is no verifier relaxation or fallback
to a different workload driver. Component passes retain their existing independent
fixture and sampling checks. Earlier measurements do not qualify the v5 archive
or proof paths; this schema check supplies no new performance result.
Block limits printed by the driver are its compiled configuration assumptions, not measurements of the base node's
capabilities.

The component executable separately measures native BLS request verification,
ACP owner-read evaluation with read capture, and consensus-certificate verification
through `verify_light_block`. Fixed fixture construction and signing occur before
timing; each component warms for 200 ms then records nine 100 ms samples. These
are repeated hot-fixture costs, not distributed consensus latency, disk proof
construction, or representative complex-policy performance. A component newly
introduced by the PR is reported without a fabricated base measurement.

The report compares medians of two passes per revision. Changes below 5% are
within threshold; larger changes with overlapping pass ranges are inconclusive.
Within-revision pass spread above 5% also makes a larger change inconclusive.
Otherwise, separated ranges are labelled improvement or regression **signals**, not
statistical confidence. Performance changes are advisory on shared runners;
missing measurements, build failures and failed correctness gates fail the job.
The workflow summary and 30-day artifacts contain pass ranges, raw measurements,
separate node and workload-runner source revisions, binary hashes, workload
configuration, host provenance and per-pass charts. Version 2 comparison records
require the same head-sourced driver hash for every pass and reject dirty or
misattributed sources. Historical version 1 artifacts retain their original
per-revision runner identities when re-read. The workflow has read-only repository permissions and does not
post comments or publish a site. Throughput at this fixed offered rate is not a
maximum-throughput benchmark.

Run the same comparison locally after building each revision into separate
`binaries/head` and `binaries/base` directories. Each contains its own `verad` and
`component_baseline` when available; the head component executable is required.
Only `binaries/head` needs `operation_baseline`:

```sh
python tools/performance/run_pr.py --head /path/to/head --base /path/to/base \
  --binaries /path/to/binaries --output /path/to/new-results
```

Use an environment with `tools/performance/requirements.txt` installed. Both
checkouts must be clean and match their binaries. The main/manual Performance
workflow also retains the component samples alongside its Regolith
full-stack runs.

Each artifact includes:

- Node and runner checkout revisions, their dirty status and binary hashes,
  platform, CPU count, memory, runner image,
  load averages, backend selection, exact arguments, and process exit status.
- Raw versioned JSONL observations, including rejection, uncertainty, throttling,
  and incomplete workflows.
- A machine-readable report, Markdown summary, and SVG/PNG plots of certified
  receipt latency distribution and member RSS over the measured interval.
- Replica reconciliation and hard-restart results. Missing results or correctness
  failures fail report generation or mark the run failed, never successful.

Only measurement files are uploaded. Member data directories, identities, and
secret stores are outside the artifact directory. Artifacts retain 30 days of
results; no performance site is published by this workflow.

## Measured local results

Release builds with bounded parallel native verification produced these results
on an Apple M5 Max host (18 logical CPUs, 64 GiB RAM). Each run used four local
validators, QMDB state, RocksDB history, and growing ACP object registrations
with certified receipt verification. Permission reads were disabled. Signing
happened before timing.

| Preset | Offered duration | Offered writes/s | Operations | Completed writes/s | Median confirmation | p95 confirmation | p99 confirmation |
|---|---:|---:|---:|---:|---:|---:|---:|
| Normal | 30 s | 200 | 6,000 | 194.04 | 729 ms | 1,588 ms | 2,001 ms |
| Fast | 30 s | 200 | 6,000 | 195.88 | 783 ms | 1,975 ms | 2,390 ms |
| Fast | 120 s | 200 | 24,000 | 199.23 | 777 ms | 2,006 ms | 2,580 ms |
| Normal | 30 s | 400 | 12,000 | 388.54 | 1,143 ms | 2,675 ms | 4,179 ms |

Every offered operation completed. All four replicas agreed, and receipt/state
checks passed after a member was forcibly restarted. None of these runs had
uncertain, rejected, reverted or unverifiable outcomes. Bounded submission and receipt-read
retries handled admission throttling. The 400/s run observed 488 submission
throttles and 32,119 receipt-read throttles; these are individual retry responses,
not failed operations. This higher offered load increases the demonstrated load
point, but is not evidence that the optimization doubled capacity.

A two-minute follow-up at 400 offered writes/s did **not** pass the complete-load
qualification gate. It confirmed 47,961 of 48,000 scheduled writes; the driver
left 39 unsent when its 1,024-outstanding-workflow cap filled between 99.16 and
99.71 seconds. Submitted writes had no uncertain, rejected, reverted or
unverifiable outcomes, and replica/restart checks matched all expected results,
including absence for the unsent writes. The report correctly marks this run
failed. The short 400/s result therefore does not establish sustained capacity.
The failed run observed 2,154 submission and 127,746 receipt-read throttle
responses. These older counters combined local client saturation and remote
rejections; they cannot establish a server admission bottleneck.

A subsequent 30-second run with separate throttle-origin counters completed all
12,000 writes at 389.66/s (median 1,091 ms, p95 2,343 ms), including replica and
restart checks. It recorded 26,602 local client-capacity events and 1,495 remote
throttles. Its successful receipt calls, including client verification, took
6.93 ms median and 21.15 ms p95. This identifies client request scheduling as an
investigation target, but does not close the failed two-minute 400/s gate.
A separate run with per-receipt diagnostic logging dropped 4,319 offered writes;
it remains failed evidence and is excluded from the passing results above.

With bounded client request queuing enabled, a subsequent Normal-preset run
completed **48,000/48,000 writes at 400 offered writes/s for 120 seconds**.
Including drain, throughput was **392.49 writes/s**; certified confirmation was
**976 ms median, 1,897 ms p95, and 2,249 ms p99**. All four replicas and the
hard-restart checks agreed on all 48,000 operations. There were no unsent,
uncertain, rejected, reverted or unverifiable outcomes. Local client throttles
were zero; 11,356 remote receipt-read throttles resolved within the deadline.
HTTP concurrency remained 64 and outstanding workflows remained capped at 1,024.
This passes the previously failing two-minute workload with different client
admission behavior; a single trial does not establish a repeatable speedup or
maximum capacity. Permission reads and WAN operation remain unqualified here.

Adding one verified current-owner permission read after each registration produced
the following results with the same binaries and bounded client queue:

| Offered workflows/s | Duration | Completed / offered | Complete-load gate | Completed workflows/s | Permission read median / p95 | Full workflow p95 |
|---:|---:|---:|---|---:|---:|---:|
| 200 | 30 s | 6,000 / 6,000 | Passed | 191.59 | 2.66 / 76.35 ms | 1,572 ms |
| 400 | 120 s | 46,158 / 48,000 | **Failed** | 380.06 | 68.18 / 2,113.09 ms | 4,027 ms |

Both runs passed replica and hard-restart reconciliation with zero uncertain,
rejected, reverted or unverifiable outcomes. The 400/s run left 1,842 operations
unsent when the outstanding-workflow cap filled; its throughput and latency
describe completed operations only, not qualified capacity. It recorded zero
local client throttles, 51,333 remote permission throttles and 28,947 remote
receipt throttles. Remote retryable errors include evidence waits as well as
admission rejection, so these counts alone do not identify the server bottleneck.
Permission latency includes retries, queuing and proof verification. These reads
check owner access on new objects; they do not qualify revocation workloads or WAN
latency. The passing write-only 400/s result does not extend to this combined path.

A follow-up separated bounded permission waiting from shared proof generation
(described below), without increasing the eight-permit evidence budget. The same
two-minute combined 400/s workload completed 46,573/48,000 operations and left
1,427 unsent: it **still failed** the complete-load gate. Replica and hard-restart
reconciliation passed for all expected outcomes. Completed-subset throughput was
382.54 workflows/s; permission p95 was 1,423 ms and full-workflow p95 was 3,234 ms.
It recorded 9,184 receipt and 43,482 permission remote throttles, with no local
throttles or uncertain, rejected, reverted or unverifiable outcomes. These are
individual trials; the reduced receipt throttling does not establish a repeatable
speedup or qualified 400/s combined capacity.

For comparison, the earlier sequential-verification revision
`c1f9cff9ac399757684b5dc539252934241278fa` passed these Normal-preset runs on the
same host:

| Offered writes/s | Operations | Completed writes/s | Median confirmation | p95 confirmation | p99 confirmation |
|---:|---:|---:|---:|---:|---:|
| 20 | 600 | 19.65 | 625 ms | 1,316 ms | 1,566 ms |
| 100 | 3,000 | 96.58 | 671 ms | 1,351 ms | 1,645 ms |
| 200 | 6,000 | 196.66 | 775 ms | 1,682 ms | 2,176 ms |

These are individual fixed-load measurements, followed by draining
outstanding work. Completed writes/s includes that drain interval. They establish
a passing local load point, not maximum or sustained capacity, or a statistically
established throughput improvement. At 200 offered writes/s, Normal had lower
tail latency than Fast in the new runs. Confirmation includes admission, execution, consensus, polling and
proof verification; these measurements do not establish 300 ms consensus
finality. WAN deployment and write-plus-permission workflows require separate
qualification.

The new workload arguments were:

```text
6000 200 1024 0 normal 100 20 0 0 32
6000 200 1024 0 fast 100 20 0 0 32
24000 200 1024 0 fast 100 20 0 0 32
12000 400 1024 0 normal 100 20 0 0 32
# Two-minute gate: failed with fail-fast admission; passed with bounded queuing:
48000 400 1024 0 normal 100 20 0 0 32
```

All runs used 50 ms receipt polling, a 30-second workflow deadline, 20 revisions
per epoch, and retention of 32 consensus revisions. The earlier 20/s and 100/s
runs used an outstanding-workflow limit of 256.

Before parallel verification, a Fast diagnostic at 100 offered writes/s stalled
at height 20: repeated 256-operation proposals took approximately 294–298 ms to
execute, exceeding its 100 ms leader and 200 ms notarization deadlines. A focused
follow-up measured median authentication around 590 microseconds per operation,
versus 8 microseconds for dispatch. These diagnostic runs used extra logging;
they are not throughput baselines. Parallel verification retains the original
Fast timeouts. The two-minute follow-up at implementation revision
`ecd431aa092301161c41406e162e70554796dd0f` confirmed operations from revision 28
through 377 and passed recovery at revision 421. This crosses the previously
observed revision-179 failure point, but does not qualify prolonged overload,
all epoch-transition failure scenarios, or WAN operation.

## Run locally

Build both executables from the same checkout and record any dirty changes:

```sh
cargo +1.98.0 build --frozen --release -p verad
cargo +1.98.0 build --frozen --release -p vera-e2e --example operation_baseline
python3 tools/performance/record.py \
  --node target/release/verad \
  --runner target/release/examples/operation_baseline \
  --history regolith --output /tmp/vera-performance-run --timeout-seconds 900 \
  3000 50 128 1 normal 100 20 0 128 32
python3 -m venv /tmp/vera-performance-python
/tmp/vera-performance-python/bin/pip install -r tools/performance/requirements.txt
/tmp/vera-performance-python/bin/python tools/performance/report.py /tmp/vera-performance-run
```

The output directory must not already exist. For Regolith, build `verad` with
a normal build and label that exact executable `--history regolith`.
The recorder hashes binaries but cannot infer their source revision or features;
its source field describes the checkout. The workflow binds that checkout to its
own build steps. Do not label an older prebuilt executable with a new checkout.

The recorder defaults to a 900-second process deadline. For longer workloads,
set `--timeout-seconds 1800`, for example, to allow 30 minutes; the integer limit
is 1–86400 seconds and is recorded in the manifest. This does not change the
workload’s own deadlines. Timeout terminates the process group and records exit
status 124. Compilation, report rendering, and post-run correctness checks do
not contribute to the driver's measured workload
interval. See [workload semantics and arguments](native-workload.md).

For diagnosis, pass `--rust-log warn,vera_storage=info,vera_diagnostics=debug`.
The `native execution stages` event separates block-wide signature authentication
from ordered native dispatch. The `receipt proof stages` event measures finality
evidence lookup/assembly (`finality_us`) and receipt construction/size checking
(`assembly_us`), before transport serialization. These are server request costs,
not consensus finality latency. Nodes share one Commonware verification pool across
executor clones, capped at four workers (or the available CPU count if smaller).
Every signature is still verified independently; nonce checks, module mutations,
receipts and error selection retain their original transaction order.
The recorder stores the selected filter in the manifest. Additional logging can
affect throughput and latency; treat diagnostic runs separately from baselines.

For permission reads, use the separate filter
`warn,vera_storage=info,vera_permission_diagnostics=debug`. It samples one in 128
admitted current-permission requests per process, reporting completed storage-lock,
proof-construction and finality-evidence stages, total elapsed time, selection
attempts and the last phase. The proof stage includes snapshot capture and server
verification. A timed-out stage contributes to total elapsed time but not its
completed-stage counter; requests cancelled by their caller may emit no sample.
Admission rejections are excluded from these samples. This target does not enable
the per-receipt diagnostics, and its timings are diagnostic evidence only.

`vera_publication_diagnostics=debug` separately records per-revision database apply
and module-snapshot publication, followed by certificate lookup, durable history
writing (including blocking-pool scheduling), and query-index publication. These
durations include lock waits and executor scheduling; database apply is not a
disk-only measurement. Use this target without `vera_diagnostics` to avoid the
per-receipt trace. It observes existing ordering and never publishes an index
before its history write succeeds. Both publication and general diagnostics also
record marshal tip/block delivery to the stateful mailbox, its feedback, and sink
entry/completion. A tip is not a durable block delivery or an application
acknowledgement; missing delivery does not identify a network failure.

Durability completion records the original barrier result, time from its first
poll, and time since synchronization began. These are observed waits, including
scheduling, not isolated disk latency. The height is unknown until a database
apply has been observed with diagnostics enabled. Diagnostics do not wait for
or acknowledge a barrier earlier than the normal finalization path.

### Offline measured-run replay

Generate a standalone interactive HTML file from an existing recorded run; this
requires only Python, with no browser packages or external web dependencies:

```sh
python3 tools/performance/replay.py /tmp/vera-performance-run \
  --output /tmp/vera-workload-replay.html
```

PR and main-branch benchmark artifacts include `replay.html` alongside each recorded
run. Rendering runs after measurements, including for failed runs, so retained
artifacts show their actual outcomes without adding work to the measured interval.

The output must be a new file. The generator reuses `report.py` correctness gates
and exits unsuccessfully after writing a clearly labelled failed or incomplete
report when those gates do not pass. The scrubber shows measured RSS and receipt
observations, with receipt times derived from the known arrival schedule plus
recorded latency. RSS has a separate elapsed-clock origin; its exact offset is
unavailable. Missing samples remain gaps; untimed outcomes and post-run proof and
restart checks are not assigned invented timestamps. At most 1,000 actual receipt
points are drawn; totals include every observation. Exact recorded source hashes,
binary hashes and host details remain attached. Build details absent from the
manifest stay unknown. This is a replay, not live telemetry, a capacity result or
a measurement of consensus finality. Existing recordings retain their historical
source identity when rendered by a newer checkout.

## Interpret the charts

Receipt latency runs from scheduled arrival through verified confirmation. It
includes scheduling delay, admission, execution, consensus, polling, and proof
verification. It is **not** consensus finality latency. Workflow latency includes
any configured permission read after confirmation. Throughput counts completed
workflows over the driver's measured arrivals-and-drain interval.

The Rust client limits each instance to 64 concurrent HTTP calls, including
response decoding. `with_max_concurrent_requests` changes this bound. Calls
over the limit return `ClientCapacityExhausted` before transmission by default.
`with_request_queue` optionally enables FIFO waiting with a bounded waiter count
and timeout; cancellation releases capacity. It does not increase HTTP concurrency.
The workload enables this queue with its outstanding-workflow limit as the waiter
budget and a one-second admission timeout. Its configuration records these values;
older runs used fail-fast admission. Queue time remains included in measured RPC
and confirmation latency, within the unchanged workflow deadline. Client and
server throttle counters distinguish local admission failures from remote limits.
The outstanding-workflow limit is separate from the HTTP concurrency bound.

The server admits at most eight current-permission requests, including requests
waiting for storage publication. They acquire a separate shared proof permit only
after obtaining the partition read guards and selecting a sufficiently recent
revision. Publication retries release that proof permit. A generated proof keeps
its permit through finality lookup and size validation; at most eight shared
proof operations can hold evidence at once. This lets receipt requests use shared
proof capacity while permission requests wait for storage, without an unbounded
waiting queue or a higher evidence-allocation budget.

Current permission requests acquire all four native partition readers without
waiting while holding a partial set. If any writer is active or queued, the
request releases its acquired readers, waits only for the busy partition, and
retries the complete set. Storage availability does not require a publication
notification or a polling timer.
The existing two-second deadline, eight-request permission limit, shared proof
budget and authenticated root checks still apply.

RSS is sampled once per second. Missing samples are counted, not filled with
zero; short peaks may be missed. A short fixed-state run cannot establish a
memory plateau, and growing state has a different working set. Plots contain
measured data only and show failed-run status explicitly.

Linux benchmark samples also retain `VmRSS`, `RssAnon`, `RssFile` and `RssShmem`
in KiB under `sample.rss_breakdown`, from one bounded `/proc/<pid>/status` read
per member per tick. Values come from the same status read; the existing `ps`
rows are sampled separately and remain unchanged for older reports. Unavailable
components are `null` with a fixed availability label, including on non-Linux
hosts. Each read is limited to 16 KiB and two seconds, concurrent with the
existing sampler. These measurements distinguish anonymous, file-backed and
shared resident pages; they do not attribute allocations or establish a leak.
Older recordings have no component measurements. Node diagnostics and their
opt-in 30-second cadence are unchanged.

Hosted runner hardware and contention vary. Compare matching workload settings,
backends, toolchains, and host classes; repeat runs before drawing conclusions.
Load averages are context, not proof of exclusive CPU or storage access. There
is no automatic percentage-regression gate on these shared hosts.

## Finalization stage measurements

The [October 19 history evaluation](history-finalization-20261019.md) records
the refreshed dependency sources, measured stage costs and the decision to
retain synchronous persistence, with a compact machine-readable result.

With `RUST_LOG=warn,vera_resource_diagnostics=debug`, the node samples aggregate
finalization histograms every 30 seconds without enabling per-revision events.
The `finalization_*_seconds` series separate sink callback, certificate lookup,
blocking-pool queue delay, history append, pre-lock preparation, head-lock wait
and synchronous history batch time. Ordered state also records QMDB apply and
durability wait/completion histograms. Disabled diagnostics do not start these
history timers.

Snapshots include `history_wal_statistics`: Regolith's cumulative WAL timing
count, sum, minimum and maximum in microseconds. This includes append and
synchronization work; it does not isolate the fsync syscall. Its observations
can include recovery or other backend writes, so select the actual workload
window and original member process IDs.

After the existing workload report and snapshot extraction, run:

```sh
python3 tools/performance/finalization_summary.py /path/to/recorded-workload
```

`finalization-summary.json` requires in-workload coverage for every member and
rejects missing/reset counters. It reports interval deltas and per-stage means.
Nested and overlapping stages cannot be added as independent durations. A sink
callback is per finalized revision, which can contain many operations; these
means are not transaction latency or consensus finality measurements. Use these
costs together with completed-load and queue/backlog observations when deciding
whether a bounded persistence pipeline is justified.

## Live visualization

A live view and a benchmark report answer different questions. The native RPC
already exposes member status and finalized-header subscriptions. Those can show
observed revision progress. `peerCount` reports the member's authenticated peer
connections; reaching an RPC endpoint does not establish
that the member can reach a voting quorum. A client must verify finality evidence
against operator-provisioned trust before presenting authenticated results.

Browser-observed latency also needs an explicit clock-skew policy. Receipt
latency, revision interval, and client-observed finalization must remain separate
series. Unknown or disconnected members must show stale/missing data rather than
continued simulated activity. Gateway and Orbis workflow latency are additional
measurements; they cannot be inferred from a consensus header stream.

There is currently no deployed live Vera dashboard or qualified WAN capacity
result. The reports here provide reproducible evidence for that work without
claiming current release throughput from historical runs.


### Consensus configuration

`operation_baseline` runs the default Simplex parameters from
`docs/consensus-membership.md` and records them as `simplex`; comparisons across
different configurations must not report an isolated code speedup. Epoch length,
history backend, arrival rate and verification gates remain independently
configurable. Pipelining does not establish a transaction capacity or latency
guarantee.

PR comparisons and the main-branch performance jobs use 192 revisions per epoch
and 256 retained consensus revisions. This gives the four participants room to
complete DKG with stable leader terms and retains a complete epoch for recovery.
Both sides of a PR comparison use the same settings; their emitted configuration
must match before a performance delta is reported. Changing these settings
requires a new baseline.

## Storage tracing

For diagnostic runs, set `VERA_TRACE_SPANS=1` and select Commonware storage spans
with `RUST_LOG=warn,commonware_glue::stateful::db=info`.
Add `commonware_utils::sync=info` only when lock attribution is needed; its
higher event volume can substantially perturb the workload.
Span-close events report busy and idle time for database apply/finalize and
labelled lock acquisition. The database index follows `OrderedDatabases` order:
ACP, bulletin, identity, native sequences, commitment.
Idle time includes awaited I/O and scheduling; it is not a direct disk-latency
measurement. Tracing is off by default and recorded in workload provenance.
Do not treat traced runs as throughput qualification.


### Publication-event summary

To record existing lifecycle timing events without storage span-close or syscall
tracing, use matching prebuilt release binaries from the current checkout and a
new private directory. The recorder captures the explicit logging settings and
binary/source identities:

```sh
evidence="${RUNNER_TEMP:-/tmp}/vera-storage-publication"
mkdir "$evidence"
VERA_TRACE_SPANS=0 VERA_E2E_KEEP=1 VERA_E2E_DIR="$evidence/clusters" \
  python3 tools/performance/record.py \
  --node target/release/verad \
  --runner target/release/examples/mixed_policy_workload \
  --history regolith --output "$evidence/measurement" \
  --rust-log warn,vera_publication_diagnostics=debug 32 4 16 300
python3 tools/performance/storage_attribution.py --publication-only \
  --run-root "$evidence" --output "$evidence/publication-summary.json"
```

The manual Performance workflow runs an uninstrumented comparator followed by
this event-only recording when selected explicitly:

```sh
gh workflow run performance.yml --repo sourcenetwork/vera.rs --ref main \
  -f storage_attribution=true -f storage_attribution_mode=publication
```

`--publication-only` selects the summary scope, not a claim about collection
overhead. It requires all five lifecycle event kinds and a completed
apply-to-synchronization-start window on each of four nodes. Syscall and span
fields are `null` (unavailable), even if extra trace data exists; no `syscalls.log`
is needed or read. Logs and configuration remain private. The manifest establishes
the collection settings; missing close events alone cannot establish that tracing
was disabled. Without this option, the parser retains its full-trace requirements,
including completed durability syscalls. The scalar timing meanings below apply
to both modes; neither reports isolated disk latency.

### Manual Linux storage attribution

The existing Performance workflow accepts a manual `storage_attribution` option.
It uses Regolith and builds the node and `mixed_policy_workload` in release
mode before running `32 4 16 300` twice: first as an uninstrumented comparator,
then with storage
spans and `strace` restricted to `fsync` and `fdatasync` in the workload executable
and its child processes. Recorder provenance commands run outside strace.
All permission, ownership,
policy-edit and hard-restart assertions remain required in both runs. Default
scheduled and manual performance baselines are unchanged.

```sh
gh workflow run performance.yml --repo sourcenetwork/vera.rs --ref main \
  -f storage_attribution=true
```

The artifact retains each run's executable/source manifest and workload JSONL,
plus `storage-attribution/summary.json` with numeric span and syscall summaries.
The trace also enables `commonware_runtime::storage::metered=info`; per-node
`blob_groups` summarize existing blob write, sync-start and sync-completion spans
using fixed operation labels, without exporting their partition names or fields.
The target records every blob write, resize and sync span, including bootstrap
and restart; these private logs can be large and add observer overhead.
Raw node stdout, syscall traces, configuration and fixture keys remain under
`RUNNER_TEMP` and are not uploaded. The offline parser accepts only paths
inside its supplied private run root and emits fixed labels, numbers and input hashes.
It joins interleaved unfinished/resumed syscalls by thread ID; incomplete calls
and failed calls remain explicit rather than becoming successful observations.

Each node's `publication_groups` also summarizes explicit microsecond fields from
`vera_publication_diagnostics`, converted to milliseconds: apply, synchronization
preparation (`sync_start_us`), completion wait after polling (`wait_us`), total
since finalize began (`since_finalize_us`), and sink lookup/history/index/total.
Only that target is counted even when duplicate `vera_diagnostics` events are
enabled. `durability_outcomes` keeps `durable` and `not_durable` observations
separate; missing groups mean unavailable measurements. These events cover the
whole run, including restart, independently of the span windows below. The total
since finalize includes work before the barrier is polled; history includes
blocking-pool scheduling and persistence. The fields overlap, cannot be added,
and do not measure physical disk latency. Malformed recognized events reject the
report instead of silently omitting their timings.

Partition summaries collect close events inside complete execution-finalization
windows, from applied-state publication to synchronization-start completion at
the same height. This excludes bootstrap's reused partition indices. Concurrent
users and retained spans still prevent exact revision attribution. Lock spans
measure acquisition, not guard holding. Enabled blob completion spans retain
parent finalize and start-sync spans beyond function return, so their close events
may fall outside the originating window. `persistent_finalize_window_samples`
counts captured persistent-partition finalize closes;
`incomplete_persistent_finalize_windows` counts windows missing any of the four
persistent partitions. `persistent_finalize_window_coverage_complete` is false
when that coverage is incomplete. Missing samples are not zero-duration work or
evidence comparable to a trace without these retained children.

Blob summaries cover the whole run, separately from the partition windows. Writes
include awaited work and scheduling. A start-sync span remains open while its
sync child exists; its close lifetime does not isolate initiation. Sync spans
cover synchronous calls or observation of returned completion handles, potentially
including time before first polling. These overlapping populations cannot be
added or have percentiles subtracted to attribute phases. They do not directly
measure internal pending-sync waits; the actor completes the previous finalization
barrier before starting another. Syscalls also cover the whole run, including
startup and restart, without revision or QMDB-partition attribution. Neither span
idle time nor syscall elapsed time isolates physical disk latency. Tracing and
ptrace perturb scheduling; neither the uninstrumented comparator nor the traced
run establishes capacity, and their difference does not qualify a production
optimization.


## Archive lookup retention

The `Performance` workflow's `archive_retention` input runs 6,000 updates at an
offered 50 operations per second against 128 fixed objects on each history
backend. It collects numeric snapshots from all four validators and writes
`archive-retention.json`. Each member must cover at least 512 finalized heights
and four snapshots. The gate compares lookup entries with primary retained
archive entries; it tolerates 64 entries of skew because the gauges are read
separately. That tolerance is one sync cadence in this fixture.

This checks the lookup index after multiple pruning windows. It does not establish
a whole-process memory bound, maximum throughput, or a WAN latency guarantee.
Diagnostic collection is enabled for this run; use runs without that collection
for capacity comparisons.

The first qualification passed on both backends in
[run 37926474338](https://github.com/sourcenetwork/vera.rs/actions/runs/37926474338),
using Vera `1fafe1157b` and Commonware `0ebcf16459`. Across all four members,
lookup item counts matched retained archive item counts in every sampled
snapshot: the observed excess was zero. RocksDB peaked at 481 block entries
and 480 height-finalization entries; Regolith peaked at 543 entries in each
archive. Members spanned 940–1,081 finalized heights, exceeding the 512-height
minimum. The earlier unpatched 90,000-operation runs accumulated over 15,000
lookup entries while primary archive entries remained below 600.

Each backend certified all 6,000 operations, verified their outcomes on four
replicas and reconciled receipts and state after restart, with no throttles,
rejections or verification failures. Measured certified receipt p95 was
284.06 ms for RocksDB and 283.43 ms for Regolith at an offered 50 operations/s.
These diagnostic runs demonstrate retention correctness under continued
finalization. Their duration, instrumentation and host scheduling differ from
the earlier sustained measurements, so they do not establish a throughput,
latency or whole-process memory improvement.

## Process I/O accounting

The operation driver samples each member's Linux `/proc/<pid>/io` counters once
per second alongside RSS, with bounded reads and a two-second read deadline.
Unavailable, partial and unsupported samples remain explicit; they are not zero.
`report.json` records each member's complete-sample count, missing/unavailable
samples and first-to-last observed interval. Counter regressions reject reporting.

Read bytes, write bytes and cancelled write bytes remain separate. Linux charges
write bytes at page-dirtying time; truncation can cancel writes charged to another
process. These non-atomic counters include all I/O attributed to the validator,
including logs and consensus journals. They do not establish physical-device
write amplification, backend-specific writes or fsync latency. Sample intervals
may omit workload boundaries; reports do not divide these deltas by all offered
operations. See the [kernel accounting contract](https://docs.kernel.org/filesystems/proc.html#proc-pid-io-display-the-io-accounting-fields).

## Sustained heap attribution

The native heap-profile workflow offers three bounded diagnostic profiles.
`startup` retains the existing 6,000-update case at 20 offered operations/s.
`sustained` runs 90,000 updates at 50 offered operations/s against 128 objects,
covering a thirty-minute workload, with the controlled glibc arena limit set to
two. `growing` uses the same count, rate and arena limit for distinct registrations,
so live object count increases instead of updating a fixed set. The profile
manifest records the fixed-update object count; zero selects registrations.
These profiles use the current node and workload sources, full release debug symbols,
frame pointers and the existing source-filtered allocation decoder. Competing
allocator or loader settings are rejected for the controlled case.

Only member 3's first process is instrumented. The wrapper preserves its PID and
inherited RPC descriptor; its restarted process is uninstrumented. Certified
receipts, all-operation replica verification and restart checks remain required.
The recording preserves source/binary hashes, profile selection, allocator
settings, numeric heap timeline and allocation-site weights. Raw traces, stack
paths, keys, node state and process logs remain private and are removed afterward.

Console markers report workload, trace interpretation, analysis and symbol-decoding
start/completion, with the workload exit code. Overall qualification still requires
the certified outcome and allocation-accounting checks below.

The sustained case tests the remaining growth observed in the two-arena resource
experiment. Its tracing and symbol settings differ from normal deployment, so it
does not establish production latency or capacity. Timeline values are interval
peaks; end-of-process allocated bytes are not necessarily leaks, and allocation
callers do not by themselves identify the retaining owner. Follow any increasing
allocation population through its actual ownership and lifetime before changing
storage, queues or caches.

### Completed Regolith fixed-state heap profile on October 11, 2026

[Run 38129388183](https://github.com/sourcenetwork/vera.rs/actions/runs/38129388183)
used clean source `9d5c2b9ea7cb971a7871028b7b0b22d488a7ecbf`, Regolith history,
normal pipelined consensus and 128 fixed objects. All 90,000 scheduled updates
completed over 1,800.113 seconds. Four replicas verified every operation, and a
hard restart checked all 90,000 with no receipt or state mismatches. No writes
were unsent, unknown, rejected, reverted or incomplete; thirteen receipt-read
throttles were recorded. One validator's first process was instrumented with
heaptrack, full release symbols, frame pointers and two glibc arenas. These
instrumented timings are diagnostic data, not production throughput or latency.

The downloaded artifact's SHA-256 is
`4dddf7759a56716c568ee5ec7e7859690c6ac107a6f2d17f0ea5e05b262e29d5`.
Its workload outcomes, source, profile settings, four-replica/restart checks and
allocation accounting were verified. The decoder accounted for 388,076,558
retained bytes at process end, with 73,728 bytes unresolved. The full process
trace contains 207,360 snapshots over 2,160.690 seconds, including setup and
post-workload verification. Peak tracked allocation was 390,899,514 bytes.

| Process-time window | Interval-peak tracked heap range |
| --- | ---: |
| Minutes 9–10 | 282,347,862–286,919,456 bytes |
| Minutes 19–20 | 311,180,988–316,144,898 bytes |
| Minutes 29–30 | 333,512,473–336,373,176 bytes |

The fixed-object trace still grows during this interval, so it does not establish
a memory plateau. Largest retained callers include Commonware runtime context
(81,935,601 bytes), buffer-pool inner allocation (78,784,512), history writes
(67,655,660), history snapshot reads (61,998,680) and unreliable mailbox
construction (60,012,720). Caller attribution does not identify unique owners or
prove a leak. Tracked heap is not RSS, and the final snapshot includes allocations
after timed load. The raw executables are not included in this artifact for
independent binary rehashing. Longer memory qualification and storage-stall
improvement remain open.

### Completed sustained heap profile on October 10, 2026

[Heap profile run 38027499805](https://github.com/sourcenetwork/vera.rs/actions/runs/38027499805)
used clean source `1775eb3c`, whose tree is identical to merged `main` commit
`8493a3d7`. The instrumented workload completed all 90,000 operations in
1,800.170 seconds. All four replicas verified all outcomes, and the hard-restart
check inspected all 90,000 operations with zero receipt or state mismatches.
There were no unsent, unknown, rejected, reverted, incomplete or
verification-failed operations. Two receipt-read throttles were recorded.
These instrumented timings do not establish production throughput or latency.

At the end of member 3's first process, the decoder accounted for 303,662,771
allocated bytes (289.60 MiB). Symbol decoding reduced unattributed bytes from
255,808,398 to 91,424; the attribution classes sum to the allocated-byte total.
The largest allocation callers were:

| Allocation caller | Allocated bytes at process end |
| --- | ---: |
| Commonware unreliable mailbox construction | 141,862,264 |
| Commonware buffer-pool inner allocation | 76,888,064 |
| Finalized history queries | 33,429,824 |
| Commonware buffer-pool allocation | 16,606,130 |
| Finalized history writes | 13,707,742 |
| Commonware size-class handles | 4,323,328 |
| Recent execution index | 2,951,168 |

The 208,024 numeric timeline snapshots cover 2,166.54 seconds of that process,
including setup and post-workload verification. Interval-peak heap values
reached 320.22 MiB between minutes 25 and 30, then fell to 253.48 MiB within
that window. The final snapshot was 289.60 MiB. These are heap values, not RSS;
the observed drop does not establish a sustained memory bound or its cause.
The report groups allocations by caller and does not contain per-owner lifetime
histories, so it cannot assign late growth to a specific queue, cache or storage
component. Raw traces and runtime data remain excluded from the public artifact.


## Sustained process-aware measurements on October 10, 2026

[Run 38048663025](https://github.com/sourcenetwork/vera.rs/actions/runs/38048663025)
used frozen source `84d8460f993a220a9e19110bf2d08b5876492586`. Each backend
completed 90,000 fixed-state updates over thirty minutes at 50 offered
operations/s against 128 objects. All four replicas verified all outcomes;
restart checks inspected all 90,000 operations with zero receipt or state
mismatches. There were no unsent, unknown, rejected, reverted, incomplete or
verification-failed operations, and no missing RSS samples.

These were normal release builds on one host per backend, using default glibc
2.39 allocator settings and default backend settings. Numeric resource snapshots
were enabled at thirty-second intervals; Heaptrack was not enabled. Each backend
ran once on a separate hosted runner. This is an offered-load checkpoint, not a
capacity measurement, a statistical backend comparison or a WAN result. It
predates the asynchronous DKG persistence change.

| History backend | Confirmed operations/s | Certified receipt p95 | Permission read p95 |
| --- | ---: | ---: | ---: |
| RocksDB | 49.996 | 284.721 ms | 10.853 ms |
| Regolith | 49.997 | 263.961 ms | 3.951 ms |

The diagnostic artifacts contain 300 RocksDB and 272 Regolith process-identified
snapshots. Members 0–2 have one observed lifetime; member 3 has a second lifetime
after the intentional restart. The first process IDs match the workload's RSS
samples. Allocator counters satisfy `arena_reserved = arena_in_use + arena_free`.
Between workload minutes 20 and 30, RSS grew by 17.56–77.07 MiB per member with
RocksDB and 50.48–71.30 MiB with Regolith. This window does not show a memory
plateau or establish a leak.

The recording and workload clocks have different origins. The following allocator
and database deltas pair counters within the same diagnostic record and use only
each member's original process; they are not a decomposition of workload RSS.
Over recording minutes 20–29.5:

| Counter change per member | RocksDB | Regolith |
| --- | ---: | ---: |
| Allocator arena bytes in use | −27.14 to −25.41 MiB | +25.68 to +31.24 MiB |
| Reported memtable bytes | −41.00 MiB | −39.72 MiB |
| History block-cache bytes | +0.007 to +3.996 MiB | +0.032 to +1.194 MiB |

Each member also recorded one adjacent-sample memtable reduction larger than
20 MiB. RocksDB's reported memtables fell by 63 MiB between recording minutes
27.01 and 27.51, while allocator arena bytes in use fell by 58.67–61.30 MiB.
Regolith's reported memtables fell by about 62.73 MiB between minutes 25.5 and
26.0, while arena bytes in use rose by 0.72–2.61 MiB. Current-version Regolith
table metadata peaked at 386,407 bytes (0.37 MiB); it excludes older referenced
versions. The measured query-cache and proof-byte changes were much smaller
than the live-allocator increase.

Regolith's reported memtable size counts used bytes in the current active and
frozen tables. It excludes unused reserved arena tails and retired chunks parked
in the recycling pool. The pinned engine exposes these separately as
`regolith.memtable-reserved-bytes` and `regolith.arena-pool-bytes`; this dataset
does not record them. The default pool has a 128 MiB byte budget per database
(64 MiB write buffer × two write buffers). Returned chunks over the pool's byte
or size-class bounds are freed. See the pinned [arena implementation](https://github.com/sourcenetwork/regolith/blob/e7cf2732d0178defb02d9306cd8d1dae6406e4d8/src/engine/arena.rs)
and [options](https://github.com/sourcenetwork/regolith/blob/e7cf2732d0178defb02d9306cd8d1dae6406e4d8/src/options.rs).

Recycling is therefore a plausible source of live allocations across table
retirement. Actual pool occupancy and retaining ownership remain unmeasured;
these observations do not prove that recycling accounts for the whole increase.
The pool's source bound is not a bound on validator memory. Do not infer a leak,
a whole-process memory bound or a backend default change from this checkpoint.

### Local live status view

See [the live status guide](live-status.md) for the read-only localhost collector,
operator-provisioned finality verification, per-member failure states and optional
recorded benchmark comparison. Deployment remains a separate operator action;
revision progress is never substituted for client latency or sustainable capacity.
