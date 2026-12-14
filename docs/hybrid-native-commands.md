# Hybrid native commands

> **Vera 0.3.0 preview** · This guide covers [the implementation in #406](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/README.md).
> The 0.2.1 release does not include these features.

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
genesis ID and current key generation in `HybridSigningContext`, the enrolled
ML-DSA-65 key, a cryptographic RNG and the reserved native sequence. Use `VeraClient::read_hybrid_command_key` to
verify the current binding and generation against a trusted consensus key. Send the encoded command through `vera_sendNativeTx` and
verify its receipt through the existing native receipt API.

A hybrid command is request type `0x47`: the type byte, the key generation
(eight bytes, big-endian), the 3,309-byte ML-DSA-65 signature and the
native request's wire encoding. Both signatures cover the same message:

```text
"vera/native-command-hybrid/v2\0" || 0x47 || genesis ID (32 bytes)
  || generation (u64, big-endian) || native signing data
```

The native signing data is `0x45 || RLP(chain ID, sequence, BLS key,
target, calldata)`, the bytes a BLS-only request signs. The BLS signature
inside a hybrid command therefore covers the genesis too: stripped of its
ML-DSA half, it is not a valid BLS-only request in this deployment or in
any other, even one that shares the chain ID. `HybridNativeTx::signing_message`
returns the message; `HybridNativeTx::sign` takes a closure that signs it
with the BLS key, so a remote BLS signer can produce the half. Type `0x46`,
whose BLS half signed the native signing data alone, is refused with
`NativeTxDecodeError::UnsupportedType`.

The existing DID, sequence and receipt ID remain the same. RPC and peer
admission authenticate both signatures before reserving a sequence. Block
execution enforces the same policy. A BLS-only command from an enrolled
signer is rejected, and a hybrid command from an unenrolled signer is
rejected. Unenrolled BLS signers may continue using native BLS requests.

Operators can enroll another signer through
`AdministrativeCommand::EnrollHybridCommandKey`. The approval covers a
`CommandKeyChange` signed by the proposed key. Its proof binds the genesis,
BLS signer, expected generation and replacement key. Enrollment starts at
generation one. The command changes the policy for the block after its
finalization.

For an embedded DefraDB deployment, stage the worker key through
`VeraDocumentACP::stage_hybrid_worker`. The private seed stays in the
device's configured keyring. `HostedNode::hybrid_enrollment_request` combines
the possession proof with the deployment's genesis, current administrative
sequence and an expiry in Unix seconds. Have the configured operators sign
the request digest and send the approved request to the active node using
`HostedNode::administer`. If another administrative request takes the
sequence first, prepare a fresh request for approval.

For a Gents home backed by external Vera, stop the home and export its
enrollment proof.

```sh
gents utils bulletin --home /path/to/home stage-signing-key --output worker-enrollment.bin
```

The file contains the encoded `CommandKeyChange`, including the public keys
and proof of possession. Send it to the deployment operators. The worker
keeps its private seed in the home's keyring. Operators verify their
current policy and sequence with `VeraClient::read_administration_with_trust`,
using the same authenticated finality schedule they use for receipts. The
operator request carries the enrolled deployment's genesis identifier and
the exact proof bytes in `AdministrativeCommand::EnrollHybridCommandKey`.
Check the resulting certified binding with
`VeraClient::read_hybrid_command_key_with_trust` before reopening the home.

Restart the worker after enrollment finalizes. On startup, it verifies the
active revision's key binding before recovering its pending command. A
private key that differs from the certified public key causes startup to
fail. Until the worker restarts, Vera rejects BLS-only writes from that
worker once enrollment takes effect.

To rotate, prepare a new possession proof under the replacement key with
the current generation. Submit `encode_hybrid_command_key_rotation` from
the existing native signer, co-signed by its current ML-DSA-65 key. The new
generation applies in the next block. Admission rechecks pending requests
against the certified binding, and both keys cannot authorize rotations in
the same block. Keep the old key until the rotation receipt verifies. An
operator approval cannot overwrite an enrolled key.

Worker enrollment governs native commands. The deployment's consensus
schedule governs validator votes and finality certificates. Delegation
and operator approvals use the policies configured for those credentials.

A client using the durable worker journal can call
`NativeWorker::prepare_hybrid` with the certified binding returned by
`read_hybrid_command_key`. The journal stores the signed envelope, genesis,
generation and public key before the client submits. Keep the private key in
the client keyring. Reopening validates the recorded envelope and exposes the
same bytes through `pending`.

After enrollment or rotation, the worker can wrap an unresolved request with
the verified current key. The target, calldata, sequence and receipt ID must
stay the same. If the earlier request already finalized, its certified receipt
still resolves the pending entry. After the first hybrid preparation, the
worker enforces that signing mode across restarts.
