//! The checks every native request passes before it reaches a module.

use alloy_primitives::Address;
use vera_crypto::bls;
use vera_domain::{NativeRequest, NativeTx};

use crate::dispatch::{
    ACP_ADDRESS, ANCHOR_ADDRESS, BULLETIN_ADDRESS, VALIDATOR_REGISTRY_ADDRESS, VERA_ADDRESS,
};
use crate::{ExecutionConfig, ExecutionError};

const NATIVE_TARGETS: [Address; 5] = [
    ACP_ADDRESS,
    BULLETIN_ADDRESS,
    VERA_ADDRESS,
    VALIDATOR_REGISTRY_ADDRESS,
    ANCHOR_ADDRESS,
];

/// Whether a native request may be addressed to `target`.
pub(crate) fn is_native_target(target: &Address) -> bool {
    NATIVE_TARGETS.contains(target)
}

pub(crate) struct AuthenticatedNativeTx {
    pub(crate) native_tx: NativeTx,
    pub(crate) signer_did: String,
}

/// Decode a native request and check its deployment and target module.
pub(crate) fn decode_native_tx(
    chain_id: u64,
    tx_bytes: &[u8],
) -> Result<NativeRequest, ExecutionError> {
    let request = NativeRequest::decode_wire(tx_bytes)
        .map_err(|e| ExecutionError::TxDecode(format!("native tx: {e}")))?;
    let native_tx = request.native();
    if native_tx.chain_id != chain_id {
        return Err(ExecutionError::ChainIdMismatch {
            expected: chain_id,
            got: native_tx.chain_id,
        });
    }
    if !is_native_target(&native_tx.target) {
        return Err(ExecutionError::UnknownNativeTarget(native_tx.target));
    }
    Ok(request)
}

/// Decode a native request, then verify its signature and derive its signer.
pub(crate) fn authenticate_native_tx(
    config: &ExecutionConfig,
    tx_bytes: &[u8],
) -> Result<AuthenticatedNativeTx, ExecutionError> {
    let request = decode_native_tx(config.chain_id, tx_bytes)?;
    let native = request.native();
    let registered = config
        .hybrid_command_keys
        .as_ref()
        .and_then(|entries| entries.get(&native.bls_pubkey.0));
    let signer_did = match (&request, registered) {
        (NativeRequest::Bls(native), None) => bls::verify_and_identify(
            native.bls_pubkey.as_slice(),
            &native.signing_data(),
            native.signature.as_slice(),
        )
        .map_err(|error| ExecutionError::BlsVerification(format!("signature: {error}")))?,
        (NativeRequest::Hybrid(hybrid), Some(key)) => hybrid
            .verify(&config.genesis_id, key)
            .map_err(|error| ExecutionError::InvalidTx(format!("hybrid signature: {error}")))?,
        (NativeRequest::Bls(_), Some(_)) => {
            return Err(ExecutionError::InvalidTx(
                "enrolled signer must use a hybrid command signature".into(),
            ));
        }
        (NativeRequest::Hybrid(_), None) => {
            return Err(ExecutionError::InvalidTx(
                "hybrid command signer is not enrolled".into(),
            ));
        }
    };
    Ok(AuthenticatedNativeTx {
        native_tx: request.into_native(),
        signer_did,
    })
}
