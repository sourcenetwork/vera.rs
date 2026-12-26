# Native release qualification

This record covers native ACP v1, bulletin, identity and operator-managed
membership on pipelined Simplex, with QMDB authenticated state and synchronous
Regolith history. Orbis provides the separate application threshold protocols.
The first-release scope below separates package publication from the later
[four-host WAN qualification](wan-gates.md).

## Vera 0.3.0 post-quantum candidate

Run the Vera, DefraDB and Gents checks below with Trust API stopped. Gents
uses Vera through DefraDB, and clients can also connect directly to Vera.
Trust API is a gateway for managed Orbis deployments. Its integration
tests and deployment pins belong to that service’s release process.

Repeat the [idle and burst tests](post-quantum-measurements.md#idle-traffic-with-default-leader-terms)
on the pinned build with current timeouts. Require a verified read after
freshness expires without routine empty blocks, then a successful first
write and scheduled rotation. Report wake-up latency separately from
subsequent writes with all validators online and with one offline.
Measure retained disk over 24 hours separately from runtime I/O.

The release record must identify the exact Commonware release,
the Vera, DefraDB, and Gents revisions, and the signed ACP and encrypted
bulletin results. Acceptance requires a fresh two-device home, a certified
stopped promotion using only the replacement's local keys, and verified
post-cut history on both devices after restart. Record finality latency,
network traffic, and certificate verification costs for the qualified build.
Keep the existing opt-in sealed bulletin as the encrypted payload showcase.
Its current publication, replica and readback checks remain in qualification.
See [the operator procedure](post-quantum.md#stopped-promotion-and-restart)
and [candidate measurements](post-quantum-measurements.md).

Use Commonware 2026.12.0 from crates.io in the Vera, DefraDB and Gents
lockfiles. See the [Commonware migration checklist](post-quantum.md#upstream-migration).
Start a quorum on fresh directories using the release candidate. Finalize
writes, stop every validator, then restart the same build on those directories.
Check finality, historical proofs and bulletin reads. Do not replay an earlier
candidate's history across a change in authorization rules. Test rolling key
changes separately, with all validators running the release build.

Dispatch the post-quantum measurements workflow on the selected release ref.
Record all three jobs: component measurements, the four-validator run and
the comparison with Vera 0.2.0. Verify that each artifact's candidate revision
and `Cargo.lock` digest match the release checkout. The cluster artifact also
records the digest of the daemon used for the measurements.

### December 26 release checks

[The tagged measurements](https://github.com/sourcenetwork/vera.rs/actions/runs/51898320999)
record Vera `512f1b0e4f4d91b12ac5bc04341ce478b5a37278` and Cargo.lock SHA-256
`50b4a9fb0aeb6d92100e0d05852807aff0bc85b655de1f93d50211714d0d598c`
in all three artifacts. The four-validator benchmark built its own Linux
daemon (`c41cc397a1d85dd115364b353f933b02f9b732fb3bd476546ced357ecb8601b0`).
The [packaged daemon check](https://github.com/sourcenetwork/vera.rs/actions/runs/51894807830)
reproduced the published executable
(`b55429a925363edc1d4a6dd01a20100387a1780ecc6ca9e177828e274023ac90`)
and exercised native ring operations and restart. The [registry consumer](https://github.com/sourcenetwork/vera.rs/actions/runs/51897806812)
verified policy creation, registration, owner access, outsider denial and
header sync against that executable using the deployment genesis record
and BLS finality.

Four loopback validators processed 600 registrations per run at 40/s.
These are medians of two runs per version on the common registration path.

| Metric | 0.2.0 | 0.3.0 |
|---|---:|---:|
| Certified receipt p95 | 216.34 ms | 165.02 ms |
| Registration and verified read p95 | 217.94 ms | 165.67 ms |
| Permission read p95 | 2.83 ms | 2.58 ms |
| Restart to observed probe | 764.42 ms | 1,209.48 ms |

The separate ML-DSA-65 run used hybrid requests from 32 signers. At 40/s
it recorded p50 of 85 ms and p95 of 142 ms. The 1,024-command burst
sent 232.0/s and committed 207.9/s with zero refusals or unfinished
commands. This short burst does not establish sustained capacity.
With four voters, encoded finalization certificates measured 9,973 bytes
for ML-DSA-65 and 132 bytes for BLS. Median single-thread verification
took 110.7 µs and 931.1 µs respectively across 31 trials.

[Gents #4664](https://github.com/gents-ai/gents/pull/4664) merged as
`52b030d789` with the same Git tree as [the tested revision `621b71177d`](https://github.com/gents-ai/gents/actions/runs/51891140279/job/160432794789).
All 1,082 selected tests passed. The build used DefraDB `5aa145b8c6` and the tagged Vera source with Commonware
2026.12.0. The stopped recovery test promoted a backup without installing
the historical validator files. Both devices agreed on the certified cut.
The pending worker sequence advanced once. After restart, the former
holder observed a new hybrid-signed grant and its revocation, and both
devices read the certified encrypted bulletin.

On macOS arm64, three bursts of 32 sequential writes followed 33-second
idle periods at the default leader term and 500 ms leader timeout. The
table measures the time to observe receipts on all live validators.
Each p95 uses the 93 writes after the three wake-up writes.

| Live validators | First write after each pause | Subsequent median | Subsequent p95 |
|---|---|---:|---:|
| 4 of 4 | 440, 412, 481 ms | 318 ms | 360 ms |
| 3 of 4 | 366, 460, 438 ms | 277 ms | 324 ms |

The restarted validator caught up without a further client write. Both
runs completed voter rotation. These local observations use the tagged
source with the CI readiness scale of four and do not predict WAN latency.

### December 15 runtime checks

The integration branch `iverc/pq-runtime-20261214` uses Vera `149083f16a`,
DefraDB `06aa17200831`, Gents `c2ec240c79e4` and Commonware `f8bbe9195547`.
Vera `73015e27bf` adds the [burst measurement](post-quantum-measurements.md#does-the-first-write-delay-recur)
without changing the runtime. Local checks covered single-device restart,
backup ACP reads past expiry, admission, recovery of a voided registration
exactly once and the first certified revision after takeover. A four-node
run also covered one offline validator, catch-up and rotation. Repeat the
full deployment checks below on the exact release artifacts.

Run these focused checks from their respective workspaces.

```sh
# Vera
cargo test --locked -p vera-node --features post-quantum --test embedded_backup a_backup_obtains_a_fresh_holder_witness_after_idle -- --exact
cargo test --locked -p vera-node --features post-quantum --test embedded_term demand_driven_takeover_certifies_the_new_term_before_any_client_write -- --exact
# DefraDB
cargo test --locked -p vera-embedded --features node --test hosted_node -- backup idle_local
# Gents
export RUST_MIN_STACK=16777216
cargo test --locked -p gents-store --features vera --lib embedded_vera::tests::switching
```

### Development qualification on the pinned source

The two-device Gents acceptance test
`a_stale_stopped_backup_recovers_after_an_uncertified_attempt` passed in
157.76 seconds with the following graph:

| Component | Revision |
| --- | --- |
| Vera | `20b3b58b89` |
| DefraDB | `c356c7d6e3` |
| Gents | `080a2b3abc865404366c664fbbe824eb090fa301` |
| Commonware | `d3966e7189e9043e3a012eeed133c6c0f32538d4` |

This locked development run used local Vera and DefraDB source overrides.
It exercised stopped promotion using the replacement's keys, restart of the
former holder, agreement on the new history, settlement of a pending signed
request once, new ACP grants and revocations, and sealed bulletin readback.
The later DefraDB merge in [#4005](https://github.com/sourcenetwork/defradb.rs/pull/4005)
is outside this result. Align the DefraDB compatibility changes with the
Vera revision in the same update. The newer Vera term authorization includes
account recovery. DefraDB must consume the certified change through Vera's
shared accessor and carry the committee-history verification and hosted
recovery APIs used by Gents. Qualify the final dependency graph using the
procedure below.

The same acceptance test passed again in 161.39 seconds with DefraDB
`07d82a12872795e868fddde490790b00c3e3ec8a` (tree
`1633bbd36f32285e3c7a25257b41f1097c4dd841`). This is the #4005 head
`57127d50a` plus the account-recovery alignment and a Regolith first-open
fix for data directories that already contain host metadata. Vera, Gents
and Commonware revisions stayed as listed above. The SHA-256 of the
resolved Gents lockfile was
`a707d1b24e7e7896b91aa56e18d84d76f21f3f94df1d07996e813153de56f768`.

After merging current DefraDB main into #4005, the locked two-device
test passed in 156.54 seconds on DefraDB
`d5aa718f228106e3ed1580cad1d4f3618c74c86d` (tree
`322ae1ba4f88304087ca8a1034d4c3a21ba60787`). This run used the
same Vera, Commonware and Gents revisions and resolved Gents lockfile.

The four-validator Vera harness also passed with the external Gents rotation
probe enabled. Vera `20b3b58b89` completed the full harness in 71.22 seconds
and Gents `61e168f8c6dbd653f9dad4e132448dfec078c417` passed its external
home activation, rotation and reopen test in 13.75 seconds on Gents' checked-in
lockfile. The signer restart regression passed in 7.80 seconds on the same
daemon. The development daemon SHA-256 was
`f50c0763d0635b1c4a7952f63e0237155077613eb73af9cf9ea15036f237dd22`.

Both checks then passed from the same Gents test binary at
`1a66315fe8555ccc6cf51c7f30ebd66f07a078ba` with DefraDB `d5aa718f2`,
Vera `20b3b58b89`, and Commonware `d3966e7189`. The resolved Gents lockfile
SHA-256 matched the value above. The stopped two-device case took 195.54
seconds and the four-validator harness took 85.82 seconds, including its
17.14-second external Gents subprocess. The two cases ran concurrently on
one host.

### Combined development check, 16 December 2026

Four shared-home tests passed in 205.80 seconds on one machine with two
test threads. The time covers the test suite, excluding compilation.

| Source | Revision used for the check |
| --- | --- |
| Vera | `30702cbfe855849db93c261185bbba6914e507fa` |
| DefraDB | `33330f5b330dbfed5c1efe084351af3ad5c08f79` with Vera set to the revision above |
| Gents | `6c36f8bde33b3b48141338f6b55b7fec37b40654` with Vera and the local DefraDB checkout aligned |
| Commonware | `d7c10151c65983d46c7fb1214f21819fcdf20b30` |

The locked Gents build used the `fast-dev` profile and a local Git source
for DefraDB. The graph check below found the same 24 Commonware packages
in all three workspaces. The Gents lockfile SHA-256 was
`f630eeab76c0f6f766db72f31b75d5203276b1dc41df30a8809b00f7ad914286`.
Repeat the run with the final checked-in pins before release.

The tests covered pairing, a change of address across restarts, account
approval of a takeover and recovery with both devices stopped. The replacement
used its own keys. Both devices agreed on the certified history, the pending
policy creation consumed one sequence, and the former holder verified the
grant and revocation. The encrypted bulletin check passed after recovery.

The [bounded models](../proofs/README.md) produced all 13 expected results.
The handoff, epoch transition and cut confirmation models explored 114, 57
and 18 distinct states respectively with their guards enabled. The other
configurations produced the expected counterexamples and reachability traces.

### Final integration run

Use the locked dependencies in three clean checkouts, with no local Cargo
patches, with Commonware 2026.12.0 in each lockfile. Record `git rev-parse HEAD` and
the `Cargo.lock` SHA-256 in each checkout. Save the resolved `cargo metadata
--locked --format-version 1` output as `vera.json`, `defra.json`, and
`gents.json`. Use `--features embedded-vera` for DefraDB and `--features vera`
for Gents. Verify that all resolved Commonware packages use the published release,
that each graph has one version per Commonware crate, and that the graphs
agree on versions for every Commonware crate they share.

```sh
jq -es '
  def expected: "registry+https://github.com/rust-lang/crates.io-index";
  map([.packages[] | select(.name | startswith("commonware-"))]) as $graphs
  | ($graphs | length == 3)
    and ($graphs | all(all(.source == expected and .version == "2026.12.0")))
    and ($graphs | all(map(select(.name == "commonware-codec")) | length == 1))
    and ($graphs | all(group_by(.name) | all(length == 1)))
    and ($graphs | flatten | group_by(.name) | all(map(.version) | unique | length == 1))
' vera.json defra.json gents.json
```

Run the [bounded handoff and epoch transition models](../proofs/README.md).
Retain the safety results, the expected counterexamples with guards disabled,
and the successor-finalization witnesses alongside the runtime evidence.

Run each command from the named repository. Save its output with the revision
and lockfile digest for that checkout.

**Vera**

```sh
cargo test --frozen -p vera-node --test embedded_term \
  an_announced_handover_loses_no_block_and_the_successor_crosses_the_epoch -- --exact
cargo test --frozen -p vera-node --features fault-injection --test embedded_crash_term -- --test-threads=1
VERAD_BINARY="$RELEASE_VERAD" \
  cargo test --frozen -p vera-e2e --features post-quantum \
  --test native_hybrid_commands enrolled_signer_requires_both_signatures_after_restart -- --exact
RUST_LOG=warn,vera_storage=info VERAD_BINARY="$RELEASE_VERAD" \
  cargo test --frozen -p vera-e2e --features sealed-bulletin,post-quantum \
  --test native_hybrid_commands hybrid_transport_recovers_mldsa65_finality_and_sealed_bulletin -- --exact
```

The announced handover case verifies that the successor starts on the certified
cut, crosses another epoch, and the former holder cannot restart as a validator.
The signer restart case checks both signatures, withdrawal and key generation
changes against the packaged daemon.
Use the selected daemon binary for the four-validator case. The test stages
each validator's activation pin and keys, then stops the committee and
restarts all four members together. This prevents the old quorum from
crossing activation while members wait their turn to load the pin.
After activation, one validator starts with an archive pin one epoch behind
the live committee. It must verify the missing successor and recover a
snapshot while its peers continue finalizing. The test also checks delivery
of the same sealed envelope to the submitting node and a replica. Rolling
activation requires separate [archive provisioning](post-quantum.md#finality-schedule).

To include the external Gents consumer in the four-validator run, build its
Vera-enabled unit-test binary with `cargo test --frozen -p gents-store
--features vera --lib --no-run` at the selected Gents revision. Export `RUST_MIN_STACK=16777216` and set
`GENTS_VERA_ROTATION_TEST_BINARY` to the absolute path Cargo prints before
running the four-validator case above. The Vera harness creates the rotation
fixture and runs the Gents test through activation, committee rotation and
reopen. Require the Gents subprocess to pass as well as the Vera test.

**DefraDB**

```sh
cargo test --frozen -p defra-node --features embedded-vera --test embedded_vera switch_recovery:: -- --test-threads=1
cargo test --frozen -p vera-embedded --features node --test hosted_node \
  a_cold_host_verifies_committee_history_before_its_first_device_change -- --ignored --exact
```

Check that `a_stopped_takeover_restarts_with_the_devices_own_voter` passes,
not just the refusal of a backup without switching. The cold host verifies
65 short epochs of committee history before its first device change.

**Gents**

Use the same test stack size as the Gents Makefile. The shared-home tests
run in `gents-shared-home`. The external rotation probe above still runs
in `gents-store`.

```sh
export RUST_MIN_STACK=16777216
cargo test --frozen -p gents-shared-home --features vera --lib -- --exact --test-threads=2 \
  pairing::tests::a_paired_device_follows_the_active_device_and_verifies_its_writes \
  reach::tests::moved::a_backup_follows_its_active_device_to_a_new_address_across_restarts \
  offline_recovery::tests::a_stale_stopped_backup_recovers_after_an_uncertified_attempt \
  device_desk::account_recovery::tests::a_backup_accepts_only_the_accounts_approval_of_its_current_recovery_proposal
```

Require four passing tests. A renamed test can silently drop out of an
exact-name filter even when Cargo exits successfully.

The account recovery case rejects stale and forged approvals and checks that
the former holder resumes as a backup after learning of the successor. It
must verify the successor's new policy and read back the encrypted bulletin.

Record both devices' certified term, holder, cut height and cut block. Record
that the replacement had no historical validator key files after pairing,
after stopped promotion and after restart. Include the exact-once signed
request result, the former holder's verified ACP decisions before and after
revocation, and the bulletin fence independently verified by both devices.
Save the wrong-fence and revoked-reader results
alongside the successful readback.

## First release: crates and daemon artifacts

The initial release targets native ACP v1, bulletin, identity, operator-managed
membership, verified client APIs and the Regolith-backed daemon. ACP v2 remains
future work. The four-host WAN test is a follow-up, not a first-release
acceptance gate. DKG remains part of consensus bootstrap and resharing.

The Orbis service stack has merged. Release qualification still requires testing
the selected Vera and Orbis revisions together.
Its signing, encryption and membership-churn qualification remains separate.
Vera's bulletin, ring records and shared report formats remain supported code;
packaging them must not require merging the entire Orbis service stack. Consumer
qualification records must identify actual source revisions rather than assume
that a passing branch has reached a repository's default branch.

Versions 0.1.0 to 0.1.2 are tagged, and the nine crates packaged at the time are
published on crates.io at 0.1.2, with prerelease daemon assets for v0.1.1 and v0.1.2. The
gates below were the first-release requirements, and every later release
repeats them for its own candidate:

| Gate | Required result |
| --- | --- |
| Official Commonware source | Qualify the selected official Commonware registry release, including its archive, synchronization and DKG boundary behavior, against the selected Vera candidate. |
| Publishable crates | Version every packaged dependency, complete package metadata and verify the registry dependency graph without workspace patches. The seven-crate client closure has explicit publication boundaries, versioned internal dependencies and package metadata. `orbis-reporting` 0.0.3 and `sourcenetwork-acp` and `sourcenetwork-zanzi` 0.0.1 are published and selected from the registry, so the client dependency graph needs no Git sources. |
| Release automation | Validate versions and packages and produce tagged daemon assets with checksums and provenance from the same commit. The release workflow builds and compares two clean daemon artifacts and creates a draft GitHub release for an existing matching version tag. Keep crate uploads manual; CI needs no crates.io publishing credentials. |
| Candidate validation | Run focused native authorization, membership, receipt and recovery checks affected by the dependency change. Verify the packaged client from a clean registry consumer, independent trust configuration, and the chosen daemon artifact. Reuse earlier source-bound evidence for unchanged code. |
| Publication handoff | Record exact source, versions, dependencies, target and limitations. Provide package checksums and dependency-ordered commands for the maintainer to publish manually, followed by registry installation and download checks. Crate uploads belong to the maintainer, not the automated workflow. |

The [Commonware release](post-quantum.md#commonware-pin) supplies the
primitives used by Vera's validator runtime. See the [trust boundaries](post-quantum-trust-boundaries.md)
and [measurements](post-quantum-measurements.md). The daemon release gate
also rejects Git sources outside the client dependency graph.

The updated dependency set and
daemon must be qualified at the selected candidate revision. The upload gates
below remain requirements for the maintainer's later crates.io publication.
See [SDK access](manual-release.md#sdk-access).

The workspace version names the release candidate; `0.1.0` was the first.
The approved packaging scope is `vera-client`, `vera-light-client` and their
five required Vera libraries, plus daemon binaries. An installable `verad`
crate, test harnesses and development tools are outside the published set.
Crates.io cannot reproduce Git-only or path-only dependencies from this checkout;
adding version strings alone does not establish that the registry packages have
the APIs or behavior qualified here. See Cargo's
[published-dependency rules](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#multiple-locations).

Commonware `2026.10.0` includes the upstream
[epoch-boundary recovery fix](https://github.com/commonwarexyz/monorepo/pull/5328),
which superseded the proposed retry. Vera must still qualify its integration with
the selected release candidate. Upstream documents that a validator syncing past
the epoch midpoint sits out that epoch's resharing, reducing the available quorum.
WAN work remains tracked in [#234](https://github.com/sourcenetwork/vera.rs/issues/234),
with its existing thresholds unchanged. Neither follow-up is marked completed.

The [snapshot-catchup job](https://github.com/sourcenetwork/vera.rs/actions/runs/41436021931/job/125246396865)
for PR #242 passed all three tests, including recovery from pruned peers and
rejoining consensus. The fixture waits for a fresh epoch share, stops another
validator, and requires the recovered replica for quorum through a subsequent
epoch. Its retained `linux-snapshot-catchup-evidence` artifact records zero
failures. The tested merge commit `251ebe87d45bbdf314684beac9614c99bfaf1d5f`
and merged commit `c86f42516d9024e4514fe3d3ad59bb7a15aae588` have the same
tree, `d7ff4317f8d6255d4fb8caad586d02b2f0717305`. This covers Vera's recovery
integration; it does not reproduce the exact upstream epoch-boundary timing.

The [manual publication guide](manual-release.md) gives the dependency order,
package verification commands and daemon tag/draft-release procedure. Crate
uploads remain maintainer actions; no crates.io credentials are configured in CI.

The release preflight is available as:

```sh
python3 .github/scripts/release-packages.py plan --output target/crate-release-plan.json
python3 .github/scripts/release-packages.py check
```

`plan` records dependency order and unresolved blockers for review. `check` fails
unless the complete client closure has matching package versions,
explicit publication settings, complete metadata and registry-sourced runtime
dependencies. Neither command uploads crates. CI retains the plan; a green
metadata-report job does not mean `ready` is true.

The selected Commonware `2026.10.0`, `orbis-reporting` 0.0.3,
`sourcenetwork-acp` 0.0.1 and `sourcenetwork-zanzi` 0.0.1 packages are
available in the registry, but the changed dependency set still needs end-to-end
qualification. See the manual release guide for the
[reporting](manual-release.md#shared-reporting-crate) and
[ACP engine](manual-release.md#acp-engine-crates) package provenance and licenses.

## Measured operating envelope

The [resource envelope](storage-resource-envelope.md) defines repeatable local
profiles and their regression thresholds. Four validators and the client share
one four-logical-CPU Ubuntu host. Both profiles offer 50 writes/s and verify one
permission read per write, all four replicas and restart recovery.

| Profile | Completed work | Receipt p95 / p99 | Permission read p95 | Peak RSS/member |
| --- | --- | ---: | ---: | ---: |
| Fixed live data | 360,000 updates over 128 objects, two hours | 294 / 331 ms | 12.95 ms | 416–462 MiB |
| Growing live data | 90,000 registrations, thirty minutes | 276 / 293 ms | 7.70 ms | 803–816 MiB |

These source-specific results establish a sustainable measured load point, not
maximum throughput. The [provenance record](measurement-provenance-20261014.md)
retains the exact revisions, hosts, allocator settings and artifact checksums.
The thresholds remain completion at least 49/s, receipt p95 at most 400 ms and
p99 at most 600 ms, permission-read p95 at most 25 ms, restart to a certified
probe at most 30 s, sampled RSS at most 1 GiB and retained files at most 512 MiB
per member for these profiles. Every offered operation must complete and verify.

## Resource-growth review

Growing registrations add module records, authenticated index keys and worker
identities; finalized history consumes disk. Fixed-object updates still warm
storage caches and accumulate history. Neither trend alone establishes a leak.
The fixed run added 0.26–3.66 MiB RSS/member during its last ten minutes, while
longer windows still grew. There is no indefinite plateau or arbitrary-dataset
memory guarantee.

| Resource | Retention rule |
| --- | --- |
| Pending submissions | At most 4,096 requests and 64 MiB of request payload |
| Execution index | At most 1,024 revisions, with a 64 MiB payload target |
| Finalization evidence | At most 1,024 records and a 64 MiB payload budget |
| Epoch verifier material | At most 128 records and an 8 MiB payload budget |
| Proposal receipts | Owned by their sealed execution; clones share the receipts and discarded executions release them |
| Regolith cache/memtables | Configured engine targets, with pinned-reader and oversized-batch exceptions |
| Live module state and history | Scale with retained application data; provision for the intended dataset |

The proposal-receipt ownership rule removes the application-wide receipt map.
That map retained losing proposals by height even after their execution batches
were discarded. Receipts now travel with the sealed state that produced them;
finalization checks their commitment against the selected block. Storage roots,
receipt encodings and synchronous publication are unchanged. Regression coverage
exercises repeated discarded native proposals before finality advances, shared
sealed-state ownership, competing branches and commitment mismatches.

Cache payload targets exclude map overhead and references held by readers.
Protocol queues depend on committee configuration; active speculative work and
staged signing schemes follow consensus progress. The
[operator guide](operating.md#resident-memory-and-measured-workloads) records these
exceptions. Sampled RSS, tracked heap, allocator reservation and storage gauges
overlap and must not be summed into a process-memory ceiling. Monitor memory,
filesystem capacity, finality progress and readiness; preserve headroom for
startup, recovery and backup.

## Correctness and recovery

[Linux CI](../.github/workflows/ci.yml) exercises receipt ownership and binding,
policy/worker authorization, real member replacement and restart, commit-crash,
disk-full, snapshot catch-up, interrupted snapshot import and sync-failure
reporting. [History damage checks](../.github/workflows/history-corruption.yml)
cover corrupted records and compaction write/sync failures.
[Admission pressure](../.github/workflows/native-pressure.yml) verifies bounded
queues, overload rejection and quorum recovery with one and four workers.

Historical qualifications retain their exact sources in
[storage coverage](storage-resource-envelope.md#storage-and-recovery-coverage).
The original policy-read/readiness failures with missing diagnostics remain
unexplained; subsequent passing checks do not establish their cause. No current
acknowledged-operation loss was reproduced in those recorded follow-ups.

## Consumer compatibility

### Earlier checkpoints

The [consumer qualification record](native-qualification-20261014.md#native-consumer-checks)
retains the exact compatible versions. Its frozen Vera runtime is
`e48e1d8f9f701da94554a176d913131e2e6a5277`:

| Consumer fixture | Revision | SDK revision |
| --- | --- | --- |
| Defra provider/document | `87a10b380446303e20587a6c48e05ec31f9695f0` | `1dab0c4562da551b1a7f00fcea643b914769891c` |
| Trust gateway/rings | `3003e203e5dc5c8e79d09fb012c616b278bc896c` | `9d5c2b9ea7cb971a7871028b7b0b22d488a7ecbf` |
| Orbis native lifecycle | `a0557e7018e98e2d680eb48c8a8844764ec84b93` | `9d5c2b9ea7cb971a7871028b7b0b22d488a7ecbf` |

These cover document access/replication/revocation, executable and container Go
contracts, both threshold curves, persistent restart and member replacement.
Orbis runtime and image bindings are recorded separately there. Some consumer
changes still await merging; these are tested revisions, not a claim that every
repository's main branch was tested together. Proposal receipt ownership and the
TLS patch do not change the native request encoding, policy/proof schema or
independent trust provisioning.

The Trust row is a past record only. Vera no longer builds a verifier library
for the Go gateway or runs its tests, and releases do not qualify it.

## Security and release inputs

The build qualified in PR #224 pins Rust 1.98.0 and locked dependencies. Commonware is 2026.9.0 at
`4f5db3d0dc30900015fb13347e9ec20ae085b79a`; Regolith is pinned to
`f6958cf0cea97f658dbdbc3572063a8122645101`. Their recovery and cache fixes retain
the qualification recorded in the storage and recovery reports. Those measurements
and artifact hashes remain tied to their recorded source versions. Current
Commonware integration and its source pin are described in
[snapshot recovery](snapshot-recovery.md#commonware-integration).

The official RustSec database was reviewed through
`caee11f41fab07d676c0a4655a2a5dd1f94da97c`. Rustls is updated to **0.23.46**,
which fixes RUSTSEC-2026-0346, 0347, 0348 and 0349. The newly listed `kuva` and
`ruzstd` packages are absent from the lockfile. Existing maintenance notices for
`derivative`, `paste`, `pin-utils` and `unsafe-libyaml` remain disclosed; parser
limits do not establish the memory safety of an unmaintained parser.

The secp256k1 and P-256 actor keys use RustCrypto 0.14, and the daemon resolves
`crypto-bigint 0.7.10`, which fixes RUSTSEC-2026-0387. The
compatible zstd dependencies are updated to `zstd 0.13.4` and `zstd-safe 7.4.0`
to address RUSTSEC-2026-0391, 0398 and 0403. The check also continues to report
unmaintained `derivative`, `paste` and `unsafe-libyaml` dependencies.

Key provisioning/recovery requires independently supplied genesis trust,
identity-bound shares and owner-only private files. Startup rejects unsafe file
types and permissions. Preserve the latest durable signing journals when
restoring; if signing state is lost, replace the member with a fresh identity.
Never run cloned validator identities. See
[key and backup instructions](operating.md#security-notes-for-operators).

The [release workflow](../.github/workflows/reproducible-linux-release.yml)
records immutable source, toolchain, features and checksums and compares two
independent clean builds. Two builds of merged commit
`696538b9e3be3be058ff159d93878264807a925d` in the pinned build environment
produced matching daemon SHA-256
`0c7e11e28fdeec79a59714e8624c6382915df82ca0e73ceaf85bec6c122a31e7` and
archive SHA-256
`04b6ed84f2d3ceed889c2e55d5be67e05b0aa2dd2aa6436ec87a53d7f9854a9d`.
The [build run](https://github.com/sourcenetwork/vera.rs/actions/runs/41493668230)
records these artifacts. The reproduced daemon passed focused tests covering
node authorization across worker changes and restart, and native policy
ownership and revocation, in the [artifact test run](https://github.com/sourcenetwork/vera.rs/actions/runs/41497337225).
This evidence applies to that commit and environment; a later release candidate
requires its own builds and runtime checks. The normal Linux CI also packages the
daemon it exercised. The daemon archive includes Vera's MIT license and
`THIRD-PARTY-NOTICES.txt`, an inventory of the selected Linux normal and build
dependency graph with original license and notice texts. Build-time packages are
included conservatively. The Aurora notice records its package's dirty source
revision. The inventory is tied to `Cargo.lock`; review and update it whenever
the lockfile changes. The allowlist and the inventory do not replace review of
the applicable terms, including the Business Source License of the Orbis
reporting package and of `sourcenetwork-acp` and `sourcenetwork-zanzi`. The vendored `jsonrpsee-server 0.26.1` includes its upstream MIT
notice from [source revision `bcc84901`](https://github.com/paritytech/jsonrpsee/blob/bcc84901f3c882f4233f293e5acf018643cbd412/LICENSE).
Artifact provenance,
key handling and process-crash tests are distinct
from a physical-device power-loss guarantee.

## Post-release WAN qualification

The WAN recipe requires four isolated validator hosts, measured peer RTTs,
independently provisioned trust, at least fifteen minutes at 20 offered writes/s,
verified receipts/permissions from every host and the documented latency gates.
Local CI and network-delay fixtures do not qualify that deployment. No such
hosts or WAN result are currently available.
