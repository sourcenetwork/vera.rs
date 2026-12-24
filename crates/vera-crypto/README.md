# vera-crypto

Cryptographic types and utilities used by Vera, including BLS, secp256k1,
Ed25519 and P-256 identity handling, passkey (WebAuthn) assertion verification,
token verification and threshold-signature support.
Applications are responsible for key management and configuring trusted
identities.

## Installation

The example below targets the 0.3.0 registry release. Until publication,
use the same source revision as the deployment for all Vera dependencies.

```toml
[dependencies]
vera-crypto = "0.3.0"
```

See the [API documentation](https://docs.rs/vera-crypto) and
[Vera repository](https://github.com/sourcenetwork/vera.rs) for details.

## License

Licensed under the MIT license. See the included license file.
