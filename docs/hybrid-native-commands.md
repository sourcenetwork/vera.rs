# Hybrid native commands

A deployment can require BLS and ML-DSA-65 signatures for selected native
signers. Before starting the deployment, add an entry to
`hybrid_command_keys` in genesis with the following fields.

| Field | Encoding |
| --- | --- |
| `bls_public_key` | Hexadecimal compressed BLS12-381 G1 public key, 48 bytes |
| `mldsa65_public_key` | Hexadecimal raw FIPS 204 ML-DSA-65 public key, 1,952 bytes |

Keep the signing seeds separate. Check each public-key fingerprint with its
owner before distributing genesis. Every validator and replica must start
from the same genesis. Each BLS key may appear once, and a deployment can
enroll up to 1,024 signers.

The Rust SDK's `post-quantum` feature exposes
`BlsSigner::sign_hybrid_native_tx_with_sequence`. Supply the exact deployment
genesis ID, the enrolled ML-DSA-65 key, a cryptographic RNG and the reserved
native sequence. Send the encoded command through `vera_sendNativeTx` and
verify its receipt through the existing native receipt API.

The existing DID, sequence and receipt ID remain the same. RPC and peer
admission authenticate both signatures before reserving a sequence. Block
execution enforces the same policy. A BLS-only command from an enrolled
signer is rejected, and a hybrid command from an unenrolled signer is
rejected. Unenrolled BLS signers may continue using native BLS requests.

Genesis enrollment is immutable. Existing deployments require a separate
key activation and rotation mechanism to adopt this policy. This policy
applies to the enrolled native signer. Validator votes, finality certificates
and any separate delegation or operator credentials retain their existing
signature rules.
