//! The checks every native request passes before it reaches a module.

use alloy_primitives::Address;
use vera_crypto::bls;
use vera_domain::{NativeRequest, NativeTx};
use vera_modules::vera::{VeraModule, command_keys::CommandKeyRecord};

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
    pub(crate) command_key: Option<(u64, alloy_primitives::B256)>,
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

pub(crate) fn command_key(
    module: &VeraModule,
    signer: &[u8; 48],
) -> Result<Option<CommandKeyRecord>, ExecutionError> {
    module
        .command_key(signer)
        .map_err(|error| ExecutionError::TxExecution(error.to_string()))
}

pub(crate) fn check_command_binding(
    module: &VeraModule,
    signer: &[u8; 48],
    authenticated: Option<(u64, alloy_primitives::B256)>,
) -> Result<(), ExecutionError> {
    if command_key(module, signer)?.as_ref().map(binding) != authenticated {
        return Err(ExecutionError::InvalidTx(
            "native command key generation changed".into(),
        ));
    }
    Ok(())
}

/// Authenticate against the command keys in the proposal's parent state.
pub(crate) fn authenticate_native_tx(
    config: &ExecutionConfig,
    tx_bytes: &[u8],
    lookup: impl FnOnce(&[u8; 48]) -> Result<Option<CommandKeyRecord>, ExecutionError>,
) -> Result<AuthenticatedNativeTx, ExecutionError> {
    let request = decode_native_tx(config.chain_id, tx_bytes)?;
    let registered = lookup(&request.native().bls_pubkey.0)?;
    let signer_did = match (&request, &registered) {
        (NativeRequest::Bls(native), None) => bls::verify_and_identify(
            native.bls_pubkey.as_slice(),
            &native.signing_data(),
            native.signature.as_slice(),
        )
        .map_err(|error| ExecutionError::BlsVerification(format!("signature: {error}")))?,
        (NativeRequest::Hybrid(hybrid), Some(record))
            if hybrid.generation() != record.generation =>
        {
            return Err(ExecutionError::InvalidTx(
                "native command key generation changed".into(),
            ));
        }
        (NativeRequest::Hybrid(hybrid), Some(record)) => hybrid
            .verify(&config.genesis_id, &record.public_key)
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
        command_key: registered.as_ref().map(binding),
    })
}

/// Identify the exact certified binding, including across a change of local history.
pub(crate) fn binding(record: &CommandKeyRecord) -> (u64, alloy_primitives::B256) {
    (
        record.generation,
        alloy_primitives::keccak256(record.public_key),
    )
}

#[cfg(test)]
#[path = "native_authentication_tests.rs"]
mod tests;
