# vera-light-client

Proof-validated ACP reads for applications that gate on Vera state, such as
DefraDB's query gate and Orbis's signing gate. It follows finalized headers,
bounds revision freshness, tracks the active term and caches verified records.
Consumers previously took this crate from the Backbone repository as
`acp-light-client`; the API is unchanged apart from the crate name.

## Installation

The example below targets the 0.3.0 registry release. Until publication,
use the same source revision as the deployment for all Vera dependencies.

```toml
[dependencies]
vera-light-client = "0.3.0"
```

A consumer that keeps its `acp_light_client` imports can rename the package:

```toml
[dependencies]
acp_light_client = { package = "vera-light-client", version = "0.3.0" }
```

## Behaviour

The client verifies native Vera records and permission evidence against a consensus
key provisioned by the operator. Constructors take the key as a value, as
`vera-client` does, or the `GenesisTrust` read from the deployment's genesis
record (`GenesisTrust::read`); `ProofClient::from_hex` and
`AcpLightClient::from_hex` take a key written in hexadecimal, as configuration
files carry it. It uses `vera_getCurrentRecordProof` for policy
and persisted access-decision records, `vera_getCurrentPolicyPrefixProof` for
ownership and relationship reads, and `vera_getCurrentPermissionProof` for
permission evaluation. Each response pairs the evidence with its certified revision.
Ownership and relationships require a live policy, matching relation generations and
current target-object incarnation at that same revision. Keys use
`relationship/v5/{policy}/{target:016x}/{subject:016x}/` followed by the canonical
`v3` suffix containing the incarnation. Specialized proofs require an `objects`
array of same-root object-state witnesses for non-owner rows; authenticated absence
means initial incarnation zero, while a missing witness is an error. Owner rows use
incarnation zero and need no object witness. Retained cleanup records cannot restore
a grant after relation recreation or object unarchiving. Older namespaces and proof
shapes are rejected; this fresh-state cutover has no backfill. HTTP responses and
header messages are bounded before deserialization.

The verifier accepts up to 256 operations per revision while retaining the
shared encoded-byte limits.

Each request requires at least the latest verified height. A newer certified response
can advance the client's tracked revision ahead of its header subscription. Delayed
headers cannot move that state backward; repeated certificates cannot renew its
monotonic freshness lifetime. A delayed response at a superseded root is rejected.
Cached records are usable only at the same module root and within the configured
height and revision-age bounds. Ownership, relationships and permission results are
evaluated from fetched evidence; physical record cache entries do not establish
policy, generation or incarnation liveness.

`read_relationship` and `cache::keys::relationship_key` require an explicit shared
`RelationPair`. Derive its identities from the current authenticated policy catalogue;
do not use `(0, 0)` for arbitrary relations. The owner helper selects the permanent
owner pair and incarnation zero. Non-owner suffixes require the authenticated current
object incarnation. A retained inactive exact key is an error, while certified absence is
returned as `None`; neither authorizes access.

`read_object_owner` returns an object's live owner, or `None` when it has none.
`read_object_registration` reads the same complete owner evidence and classifies it
with Vera's `verify_object_registration` at one certified revision: `Live(owner)`,
`Archived` or `Absent`. An archived object has no owner and authorizes nothing, but
unlike an absent one it cannot be registered again unless its previous owner
unarchives it. An object without an owner record, or whose policy is absent, is
`Absent`. `ProofClient::read_current_object_registration` performs the same read at a
caller-chosen minimum height and also returns the revision.

`read_policy`, `read_relationship` and `read_access_decision` return authenticated
record data, not an authorization decision. `verify_access` evaluates the full
request with the shared ACP evaluator. `verify_access_decision` checks a persisted
successful decision against its exact submission and expiry; it does not establish
permission after subsequent revocation or authorize a payload by itself.

The default freshness policy permits revisions less than 30 seconds old and at most
15 seconds in the future. Transport operations have a ten-second deadline
(`transport::TRANSPORT_DEADLINE`). A caller
may configure stricter age and clock-skew bounds. Arbitrary historical native record
reads are not provided.

Use `wss://` for remote header subscriptions. Native `HttpWsTransport` validates
the server certificate with the platform verifier and prefers X25519MLKEM768
when the server supports it. This allows classical TLS peers too. For a private
CA, `with_header_roots` replaces the trust roots for header subscriptions only.
Browser clients use the browser's TLS implementation.

Header synchronization uses `vera_subscribeHeaders` and accepts `vera_header`
notifications only for the acknowledged subscription ID. The acknowledgement
must arrive within ten seconds. Notifications still require independent finality
verification before they can advance cached state.

### Refreshing a quiet deployment

With the `post-quantum` feature, a native client can call `HeaderChain::refresh_head` with an independently
verified epoch and validator transports. A home with a followed schedule
can call `refresh_local_home` through its local node, including a backup.
The client checks the certified block and a fresh challenge response.
If it cannot verify the required quorum or holder, keep the decision expired.
Replaying a header does not renew its lifetime.

## Following an ML-DSA finality transition

Build the client with the `post-quantum` feature for deployments that
activate ML-DSA-65 finality. Provision the genesis record and the activation pin
(`mldsa65-activation.json`: activation epoch, committee scheme and checkpoint
commitment) from operator configuration. `VeraClient::mldsa65_finality` builds
the schedule from those two alone, without a store, for `with_transition`. A node that runs ML-DSA-65 finality supplies the
proofs for those pins through `vera_getMldsa65CommitteeEvidence` from the
committee evidence it retains. A node without ML-DSA finality answers null, and
restoring from it fails with `Mldsa65EvidenceError::MissingArchivedEpoch`. Use a
client and daemon built for the same Commonware state-proof format.

Use `VeraClient::restore_mldsa65_from_archive` to verify and persist the
activation and any required successor committees in an `Mldsa65EvidenceStore`.
Keep the evidence directory with the consumer's state. Pass the restored
schedule, archive client and evidence store to `Mldsa65LiveFinality`, then pass
the shared verifier to `AcpLightClient::with_live_finality`.

A header that requires a later committee triggers a request for the immediate
successor. The verifier authenticates the successor with the preceding
committee, persists the evidence, and extends the schedule shared by headers,
ACP reads and receipt verification. A lagging client catches up in order as
headers arrive. A missing or invalid proof leaves the newer revision
unverified. Serve access decisions only while the last verified state meets
the configured freshness policy.

Use `AcpLightClient::with_transition` for a fixed, preverified schedule when
the caller controls its updates.

`FollowedSchedule` follows rotations the same way without files: it starts
from a schedule whose activation the caller verified (for instance with
`vera_permission::mldsa65::verify_mldsa65_activation` over the node's
`vera_getMldsa65CommitteeEvidence` for the activation epoch and the configured
pin), asks the node it reads from for each missing successor, admits a
committee only when the committee before it certified it, and keeps the result
in memory. Pass it to `AcpLightClient::with_followed_schedule`. A client built
again starts from the schedule it is given. It is the way to follow rotations
in WebAssembly, where `Mldsa65LiveFinality` does not build.

When a home changes holders, a successor may be signed in a term the
client missed. For the immediately following term, the schedule requests
`vera_getHybridTermCertificate`. It checks the prior holder's signature at
the cut, the device list and approvals there, and the new holder's signature
on the committee boundary. It installs the handoff and committee together.
A missing certificate, a gap of several terms, or a classical handoff still
requires independently verified term history.

## In a browser

The crate builds for `wasm32-unknown-unknown`, with and without
`post-quantum`. Verification is the same code as natively; only the transport,
the background task and the clocks differ.

What works there:

- `AcpLightClient`, `HeaderChain`, `ProofClient` and `AcpCache`: header
  following, freshness, terms, record, prefix, ownership, relationship and
  permission reads, and receipt verification.
- `AcpLightClient::new`, `ProofClient::new` and `HeaderChain::connect` use
  `BrowserTransport` (the `DefaultTransport` there): the host's `fetch` for
  calls and its `WebSocket` for `vera_subscribeHeaders`. Any `AcpTransport`
  can replace it.
- Finality under a BLS consensus key, under a fixed ML-DSA-65 schedule
  (`with_transition`, BLS history included) and under a `FollowedSchedule`,
  for validator committees (`ml-dsa-65`) and home committees
  (`home-ml-dsa-65`, where any listed device finalizes and is named, so a
  revision of a held term signed by another device is refused).
- The native limits: each response is refused past its byte limit whether
  declared or streamed, the JSON-RPC version, request ID and result/error
  envelope are checked by the same function, a call and a subscription's
  connection and acknowledgement each have ten seconds
  (`TRANSPORT_DEADLINE`), and a header message is limited to 64 KiB.
- The header task runs on the JavaScript event loop and stops when the
  `HeaderChain` is dropped. It runs in a page, a worker and Node.js 22 or later.
- Time comes from a `Clock`: `SystemClock` reads `Date.now`,
  `performance.now` and `setTimeout` there and the operating system and Tokio
  natively. `AcpLightClient::with_clock` and `HeaderChain::start_with_clock`
  take another one; freshness, waits and the delay before resubscribing use
  it, while a transport's deadlines use the platform's timers.

What differs or does not work:

- A browser cannot hold a WebSocket back. When more than 64 header
  notifications wait unread, the subscription ends with an error and header
  synchronization subscribes again a second later. Like a subscriber that
  falls more than 64 headers behind the node, it goes on from the node's
  newest header; skipped heights are not replayed and need no replay, since
  each header is verified on its own.
- A page calls the node's RPC from another origin only when the node lists
  that origin in `[rpc] allowed_origins` (`EmbeddedConfig::rpc_allowed_origins`
  for an embedded node); see the configuration knobs in `docs/operating.md`.
  Without it the node sends no CORS headers and refuses preflight requests, so
  a page needs the same origin, for instance through a reverse proxy that
  serves the page and forwards the RPC path. With a list, a WebSocket upgrade
  from an unlisted origin is refused too.
- A page has no files: build the trust with `GenesisTrust::from_json` from
  the genesis record's bytes the page ships with, or pass the consensus key;
  `GenesisTrust::read` reads a path and has no file system to read there.
- `with_live_finality` and `Mldsa65LiveFinality` are native only: they keep
  committee evidence in files and fetch through `vera-client`. Use
  `FollowedSchedule`.
- `vera-client` does not build for WebAssembly (its HTTP client, Tokio
  networking and file-backed stores), so signing and submitting requests from
  a browser is not provided here.
- The `rpc::get_*` functions take a `reqwest::Client` and are native only;
  `ProofClient` offers the same reads on both.
- Nothing persists across page loads: the cache, the followed schedule and the
  tracked revision start again with the client.

Native and WebAssembly futures differ in one respect: WebAssembly futures hold
JavaScript values and are not `Send`. `AcpTransport` returns `PlatformFuture`
and `HeaderStream` is a `PlatformStream`, which are `Send` natively and local
to their thread in WebAssembly; `platform::boxed` and `platform::boxed_stream`
build them.

`tests/memory_transport.rs` runs the client against an in-memory node on both
targets. In WebAssembly it runs under Node.js:

```sh
cargo install wasm-bindgen-cli --version 0.2.127
CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
  cargo test -p vera-light-client --features post-quantum \
  --target wasm32-unknown-unknown --test memory_transport
```

On macOS, set `AR_wasm32_unknown_unknown` to the toolchain's `llvm-ar`.

## License

Licensed under the MIT license. See the included license file.

This crate depends on [`orbis-reporting`](https://crates.io/crates/orbis-reporting),
which is licensed under the Business Source License 1.1. Its terms restrict
managed-service use and change to Apache 2.0 on March 13, 2030; review them
before use.
