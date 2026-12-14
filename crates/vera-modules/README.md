# vera-modules

Types and module logic for Vera access control, bulletin records, validator
membership and threshold-service rings. This crate provides module building
blocks; it does not run a Vera node.

## Installation

The example below targets the 0.3.0 registry release. Until publication,
use the same source revision as the deployment for all Vera dependencies.

```toml
[dependencies]
vera-modules = "0.3.0"
```

See the [API documentation](https://docs.rs/vera-modules) and
[Vera repository](https://github.com/sourcenetwork/vera.rs) for details.

## License

Licensed under the MIT license. See the included license file.

This crate depends on [`orbis-reporting`](https://crates.io/crates/orbis-reporting),
which is licensed under the Business Source License 1.1. Its terms restrict
managed-service use and change to Apache 2.0 on March 13, 2030; review them
before use.
