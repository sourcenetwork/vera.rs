# Sealed bulletin pilot

The Rust client's `sealed-bulletin` feature adds client-side protection for
private bulletin bodies in a single-account deployment. The namespace owner
enables sealed publishing and grants access to individual enrolled devices.
Plain posts keep their existing API. An enabled namespace reserves the
`VSB1` payload prefix for sealed publication. Validators and replicas see the public
recipient metadata and ciphertext. Start a new deployment with
`"sealed_bulletin": true` in genesis and use compatible binaries for every
validator. The genesis option defaults to disabled. Hosts creating a
single-validator deployment set `SoloGenesis::sealed_bulletin` at creation.
The saved genesis carries that setting through restart and backup adoption.

1. Register the bulletin namespace and submit
   `bulletin::sealed::encode_enable_namespace` to the bulletin address.
2. Generate a 32-byte encryption seed using OS randomness and retain it in the
   device's key store. Derive its public key with `DeviceEncryptionKey::from_seed`.
   The namespace owner submits `encode_set_reader` with the public key and the
   device's registered transport key. Repeating the active key for the same
   admission keeps its epoch. A different key, a new admission or granting
   again after withdrawal creates a new epoch. To withdraw the grant, call
   the same operation without a public key.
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
   sealed publication operation.

A verified DefraDB consumer can prepare and open posts through its
`VeraDocumentACP`. Preparation requires the current namespace policy,
reader permission, device admission and encryption key to verify at one
active state root. Opening requires the content-addressed post and its
sealed-publication marker at one active state root. If the root changes
during a read, retry the operation with current proofs. Preserve the
exact ciphertext when retrying a publication that may already have been
submitted.

The envelope uses ChaCha20-Poly1305 for the body and HPKE base mode with
X-Wing, HKDF-SHA256 and ChaCha20-Poly1305 for recipient key wraps. The native
operation authenticates the publisher and envelope. Recipient membership, ACP
permission, key epoch and key fingerprint are checked at execution. The
publisher already knows the plaintext and remains trusted to use the certified
recipient keys and keep the body private.

A grant applies to future envelopes. Withdrawing it leaves previously
distributed keys and plaintext accessible to any reader that retained them.
Compromise of a device's static encryption key can expose recorded wraps made
for that key. Treat the suite and wire format as pilot interfaces until release
qualification completes.
