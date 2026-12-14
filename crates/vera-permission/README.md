# vera-permission

Types and evaluation logic for replaying Vera access-control decisions against
supplied state evidence. Consumers must independently configure the trust
anchors used to authenticate that evidence.

## Installation

The example below targets the 0.3.0 registry release. Until publication,
use the same source revision as the deployment for all Vera dependencies.

```toml
[dependencies]
vera-permission = "0.3.0"
```

See the [API documentation](https://docs.rs/vera-permission) and
[Vera repository](https://github.com/sourcenetwork/vera.rs) for details.

## ML-DSA committee verification

Enable the `post-quantum` feature to verify committee evidence from native code
or a WebAssembly client. Start with independently trusted deployment settings,
including the genesis ID, historical finality key, epoch length, and activation
checkpoint commitment. Verify the activation with `mldsa65::verify_mldsa65_activation`,
then authenticate each successive committee with `mldsa65::verify_mldsa65_successor`.

The verifier accepts proof bytes supplied by the caller. For
`wasm32-unknown-unknown`, the browser application also enables the compatible
`getrandom` release's `wasm_js` feature through its own Cargo manifest.

## License

Licensed under the MIT license. See the included license file.

This crate depends on [`orbis-reporting`](https://crates.io/crates/orbis-reporting),
which is licensed under the Business Source License 1.1. Its terms restrict
managed-service use and change to Apache 2.0 on March 13, 2030; review them
before use.
