# Sealed bulletin pilot

> **Vera 0.3.0 preview** · This guide covers [the implementation in #406](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/README.md).
> The 0.2.1 release does not include these features.

The Rust client's `sealed-bulletin` feature adds client-side protection for
private bulletin bodies in a single-account deployment. The namespace owner
enables sealed publishing and grants access to individual enrolled devices.
Plain posts keep their existing API. An enabled namespace reserves the
`VSB` payload prefix followed by a version digit for sealed publication. Validators and replicas see the public
recipient metadata and ciphertext. Start a new deployment with
`"sealed_bulletin": true` in genesis and use compatible binaries for every
validator. The genesis option defaults to disabled. Hosts creating a
single-validator deployment set `SoloGenesis::sealed_bulletin` at creation.
The saved genesis carries that setting through restart and backup adoption.

1. Register the bulletin namespace and submit
   `bulletin::sealed::encode_enable_namespace` to the bulletin address.
2. Generate a 32-byte encryption seed using OS randomness and retain it in the
   device's key store. Derive its public key with `DeviceEncryptionKey::from_seed`.
   The device then proves that it accepts the key: it calls
   `VeraClient::prepare_sealed_reader` (or `ReaderPossession::sign` with an
   admission it verified) with its own Ed25519 device key, the key the device
   set lists. The result carries the public key and the device's signature
   over the genesis, the namespace, the device's current admission and the
   key's SHA-256 digest (see [reader proofs](#reader-proofs)). The device
   hands it to the namespace owner, who submits `encode_set_reader` with the
   device's key and the proof. Execution refuses a key without a proof that
   verifies (`BulletinError::ReaderPossession`, refusal kind `InvalidProof`),
   so the owner cannot bind a device to a key the device never accepted.
   Repeating the active key for the same admission keeps its epoch. A
   different key, a new admission or granting again after withdrawal creates
   a new epoch; a device removed and admitted again signs anew. To withdraw
   the grant, call the same operation without a public key and without a
   proof.
3. Call `prepare_sealed_bulletin_post` with the authenticated deployment
   context, the publisher's canonical DID, the selected device keys and a
   minimum finalized revision from an authenticated source. Before sealing,
   the SDK verifies the namespace policy, reader key, device admission and
   reader permission at one certified state root. Retry if the proofs select
   different roots. The caller supplies the freshness floor and deployment
   trust. A revocation can finalize after the selected revision. Submit the
   envelope with `encode_publish`, and prepare a new envelope if execution
   refuses an outdated key binding. The envelope, including every key wrap,
   counts toward the 64 KiB limit.
4. Fetch with `read_sealed_bulletin_post`, decode the returned payload as a
   `SealedPost`, and open it with the matching device key and verified
   publication context. The read checks a certified marker written by the
   sealed publication operation. Opening refuses a post whose unwrapped
   content key does not match the header's key commitment
   (`SealedPostError::KeyCommitment`).

A verified DefraDB consumer can prepare and open posts through its
`VeraDocumentACP`. Preparation requires the current namespace policy,
reader permission, device admission and encryption key to verify at one
active state root. Opening requires the content-addressed post and its
sealed-publication marker at one active state root. If the root changes
during a read, retry the operation with current proofs. Preserve the
exact ciphertext when retrying a publication that may already have been
submitted.

The envelope uses ChaCha20-Poly1305 for the body and HPKE base mode with
X-Wing, HKDF-SHA256 and ChaCha20-Poly1305 for recipient key wraps.
ChaCha20-Poly1305 does not commit to its key, so the header carries a
commitment to the content key (see [envelope format](#envelope-format)):
every recipient that opens a post opens it under the same key and reads
the same body, and a recipient handed another key refuses the post. The native
operation authenticates the publisher and envelope. Recipient membership, ACP
permission, key epoch and key fingerprint are checked at execution. The
publisher already knows the plaintext and remains trusted to use the certified
recipient keys and keep the body private.

## Envelope format

An envelope is `VSB2` followed by the Borsh encoding of the header, the key
wraps and the ciphertext. The header holds, in order: the deployment ID
(u64), the genesis ID (32 bytes), the canonical namespace, the publisher's
canonical DID, the random envelope ID (32 bytes), the body nonce (12
bytes), the key commitment (32 bytes) and the recipients sorted by device
key (device, admission, key epoch, key digest). The key commitment is

```text
SHA-256("vera/bulletin/sealed/v2/key-commitment\0" || content key)
```

and it is never zero. The header, with its `VSB2` prefix, is the body's
associated data and part of every wrap's associated data, so the
commitment cannot be changed without failing both. `seal` draws the content
key, nonce and envelope ID from the operating system and sets the
commitment, replacing what the caller left in those fields; a caller that
builds `Header` itself fills them with zeros. Version 2 added the
commitment to the version 1 header. An envelope of any other version digit
is refused with `EnvelopeError::UnsupportedVersion`, by the client and at
execution, and is refused as an ordinary post in an enabled namespace.

## Reader proofs

`setSealedReader(namespace, device, publicKey, possession)` carries the
device's 64-byte Ed25519 signature, verified strictly, over

```text
"vera/bulletin/sealed/v2/reader-possession\0"
  || Borsh(genesis ID, canonical namespace, device key, admission,
           SHA-256(publicKey))
```

Borsh writes the namespace with a four-byte little-endian length and the
admission as a little-endian u64. `ReaderPossessionScope` builds the message. The admission is the device's
current one in the device set when the call executes; the genesis is the
deployment's. A proof for another deployment, namespace, admission or key,
or made by any key other than the device's, is refused.

## Limits

A grant applies to future envelopes. Withdrawing it leaves previously
distributed keys and plaintext accessible to any reader that retained them.
Compromise of a device's static encryption key can expose recorded wraps made
for that key. Treat the suite and wire format as pilot interfaces until release
qualification completes.
