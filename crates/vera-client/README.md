# vera-client

Rust client for a Vera node over JSON-RPC. It provides native transaction,
administration and certified query APIs. Configure consensus trust independently
of the endpoint when verifying certified responses.

## Installation

The example below targets the 0.3.0 registry release. Until publication,
use the same source revision as the deployment for all Vera dependencies.

```toml
[dependencies]
vera-client = "0.3.0"
```

## Trust from the genesis record

Read the deployment's finality trust from its genesis record, obtained through
a channel independent of the nodes:

```rust,ignore
let trust = vera_client::GenesisTrust::read("genesis.json".as_ref())?;
```

`GenesisTrust` carries the chain identifier, the consensus key decoded from the
record's `epoch_info` and the epoch length; it verifies finality itself and
converts into the `ConsensusPublicKey` the `read_*` methods take. A key written
in hexadecimal in a configuration file decodes with `decode_consensus_key`. A
deployment with ML-DSA-65 finality adds its activation pin
(`Mldsa65ActivationPin`, the `mldsa65-activation.json` file):
`VeraClient::mldsa65_finality(&trust, &pin, through_epoch)` fetches the
committees from a node, verifies them against the pin and the genesis key and
returns the `Mldsa65TransitionTrust` to verify with.

## Certified results

The sign-and-submit helpers return the node's unproven receipt.
`native_create_policy_certified` returns once the receipt is certified under the
caller's trust within the caller's budget, with the created policy's id as the
certified `PolicyCreated` event reports it; `native_create_policy` returns the
same id checked against the unproven receipt. Every other helper's receipt is
certified with `VeraClient::certify(&receipt, &trust, budget)`, and any
submission with `wait_for_certified_receipt`. These wait out pending finality,
absent receipts, throttling and connection failures, and name the submission in
every error. `wait_for_finalized_height` waits for a node's first finalized
height (`NodeStatus::finalized_height` is `None` until it publishes one), and
`wait_for_finalized_revision` for a certified revision at or above a height.

`crates/vera-light-client/examples/sdk_consumer.rs` uses these against a
running deployment.

See the [API documentation](https://docs.rs/vera-client) and
[Vera repository](https://github.com/sourcenetwork/vera.rs) for details.

## License

Licensed under the MIT license. See the included license file.

This crate depends on [`orbis-reporting`](https://crates.io/crates/orbis-reporting),
which is licensed under the Business Source License 1.1. Its terms restrict
managed-service use and change to Apache 2.0 on March 13, 2030; review them
before use.
