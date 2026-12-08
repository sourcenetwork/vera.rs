# vera-domain

Shared Vera domain types for blocks, transactions, consensus, membership and
state commitments. These types are used by the client, verifier and node
components.

`GenesisTrust` reads a deployment's finality trust (chain, consensus key, epoch
length) from its genesis record without Commonware types in the caller, on
every target the crate builds for, `wasm32-unknown-unknown` included.

## Installation

```toml
[dependencies]
vera-domain = "0.2.0"
```

See the [API documentation](https://docs.rs/vera-domain) and
[Vera repository](https://github.com/sourcenetwork/vera.rs) for details.

## License

Licensed under the MIT license. See the included license file.
