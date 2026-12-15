# Vera

Vera is a Rust service for access control, identity, coordination, and verifiable
history. An operator-managed group uses Commonware Simplex to agree on ordered
revisions. Clients verify certified results against independently provisioned
trust.

[Documentation](docs/README.md) · [llms.txt](https://sourcenetwork.github.io/vera.rs/llms.txt) · [Architecture](docs/architecture.md) · [Benchmark report](docs/post-quantum-measurements.md) · [Interactive demos](tools/request-race/README.md)

Follow a [signed request through a DefraDB restart](docs/post-quantum-measurements.md#defradb-worker-restart)
or watch [four validators agree on a policy](docs/post-quantum-measurements.md#four-validators-and-one-policy).
Both replays use recorded timings and byte counts.

| Service | Responsibility |
|---|---|
| Vera | Rust ACP execution, certified state and history, bulletin, consensus membership |
| DefraDB | Application documents and queries; consumes Vera authorization |
| Orbis | Separate Rust application threshold signing and encryption services |

The native stack uses Commonware DKG for consensus shares, local Rust ACP crates
for permission evaluation, and Commonware QMDB for authenticated state. History
uses Regolith with synchronous durable writes. Application threshold
protocols and secrets remain separate from consensus.

## Choosing a release

The stable release is **0.2.1**. Keep existing 0.2.x homes on Commonware 2026.10.0. The 0.3.0 preview uses
different storage and proof formats. See the [migration checks](docs/post-quantum.md#upgrading-a-persistent-02x-home)
before testing on a copy. Keep the original directory intact.

The preview supports [on-demand proposals](docs/post-quantum.md#on-demand-proposals).
A quiet home can verify a fresh read without adding a block. Consensus messages
and journal writes can continue. See the [idle measurements](docs/post-quantum-measurements.md#demand-driven-finality-after-activation).

## Measurements

The [extended benchmark](docs/post-quantum-measurements.md#one-hundred-wake-ups)
measures the first write after 100 separate idle periods with one validator
offline. The [performance guide](docs/performance.md) covers sustained
workloads, resource usage and reproduction commands.

## Guides

- [Architecture and flows](docs/architecture.md)
- [Operator-managed membership](docs/consensus-membership.md)
- [Policies](docs/native-policies.md) and [verified permission reads](docs/permission-proofs.md)
- [Submission retries and operation identities](docs/operation-identities.md)
- [Consensus and application threshold capabilities](docs/threshold-capabilities.md)
- [Operating a member](docs/operating.md), [storage](docs/history-storage.md), and [snapshot recovery](docs/snapshot-recovery.md)
- [Performance reports and benchmark jobs](docs/performance.md)
- [Native workload measurement](docs/native-workload.md)
- [Release qualification and operating limits](docs/release-qualification.md)
- [Native consumer qualification and tested versions](docs/native-qualification-20261014.md)

## Development

The repository pins Rust 1.100.0. Linux builds use Clang, libclang,
CMake, pkg-config, OpenSSL development headers and the Protobuf compiler.
From a fresh checkout, fetch the locked dependencies and build the daemon.

```sh
cargo +1.100.0 fetch --locked
cargo +1.100.0 build --frozen -p verad
```

See [AGENTS.md](AGENTS.md) for implementation structure and development conventions.

## Qualification status

The [0.3.0 qualification record](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/docs/release-qualification.md#vera-030-post-quantum-candidate)
lists the checks required on one pinned build across Vera, DefraDB and
Gents. The [storage and workload results](docs/storage-resource-envelope.md)
cover specific datasets and revisions. They do not establish a universal
memory ceiling. [Four-host WAN qualification](docs/wan-gates.md) remains
separate from local benchmarks.
