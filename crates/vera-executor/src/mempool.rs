//! Mempool admission of native requests, with branched sequence state.
//!
//! Sequential validations from the same signer see each other's sequence
//! increments.

use std::collections::HashMap;

use alloy_primitives::B256;
use vera_domain::{NativeRequest, NativeTx};
use vera_modules::module_state::SharedModuleState;
use vera_modules::native_account::NativeNonceStore;
use vera_modules::vera::anchors::AnchorError;

use crate::dispatch::{ANCHOR_ADDRESS, anchor::named_deployment};
use crate::executor::native_authentication::{authenticate_native_tx, binding, command_key};
use crate::{ExecutionConfig, ExecutionError};

/// Result of validating a request for mempool admission.
#[derive(Clone, Debug)]
pub struct TxValidationResult {
    /// The signer's `did:key:`.
    pub sender: String,
    /// Request nonce.
    pub nonce: u64,
}

/// A native request authenticated against a snapshot of its key binding.
///
/// Admission checks the binding again before reserving a nonce without
/// repeating signature verification.
#[derive(Clone, Debug)]
pub struct PreValidatedNativeTx {
    /// `did:key:` identifier derived from the BLS public key.
    pub signer_did: String,
    /// Transaction nonce from the wire format.
    pub nonce: u64,
    /// The deployment an anchor request names; `None` for any other request.
    pub anchored: Option<AnchorTarget>,
    command_signer: [u8; 48],
    command_key: Option<(u64, B256)>,
}

/// What a request to the anchor module is submitted for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorTarget {
    /// A call that names this deployment.
    Deployment(B256),
    /// A call that names none: execution refuses it.
    Unknown,
}

fn anchor_target(native_tx: &NativeTx) -> Option<AnchorTarget> {
    (native_tx.target == ANCHOR_ADDRESS).then(|| {
        named_deployment(&native_tx.calldata)
            .map_or(AnchorTarget::Unknown, AnchorTarget::Deployment)
    })
}

/// Stateful request validator — mempool admission gate.
///
/// Maintains branched state across calls so sequential validations
/// from the same signer see each other's nonce increments and pending
/// anchor submissions.
/// Call [`MempoolValidator::reset`] after each block finalization.
#[derive(Clone, Debug)]
pub struct MempoolValidator {
    config: ExecutionConfig,
    native_nonces: NativeNonceStore,
    committed: Option<SharedModuleState>,
    /// Anchor requests admitted since the last reset, per deployment and signer.
    pending_anchors: HashMap<(B256, String), u32>,
}

impl MempoolValidator {
    /// Create a new mempool validator for the deployment.
    pub fn new(config: ExecutionConfig) -> Self {
        Self {
            config,
            native_nonces: NativeNonceStore::default(),
            committed: None,
            pending_anchors: HashMap::new(),
        }
    }

    /// Use committed module state for hybrid command keys and anchor grants.
    #[must_use]
    pub fn with_committed_modules(mut self, modules: SharedModuleState) -> Self {
        self.committed = Some(modules);
        self
    }

    /// Refuse an anchor request whose signer has no grant for the deployment
    /// it names, or no quota left today by this node's clock once its
    /// requests already admitted since the last reset are counted. Returns
    /// the pending count to raise when the request is admitted.
    fn admit_anchor(
        &self,
        pre: &PreValidatedNativeTx,
    ) -> Result<Option<(B256, String)>, ExecutionError> {
        let (Some(target), Some(committed)) = (pre.anchored, &self.committed) else {
            return Ok(None);
        };
        let refused = |deployment, reason: &dyn std::fmt::Display| {
            Err(ExecutionError::AnchorNotAdmitted {
                signer: pre.signer_did.clone(),
                deployment,
                reason: reason.to_string(),
            })
        };
        let AnchorTarget::Deployment(deployment) = target else {
            return refused(B256::ZERO, &"the call names no deployment");
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let pending_key = (deployment, pre.signer_did.clone());
        let pending = self.pending_anchors.get(&pending_key).copied().unwrap_or(0);
        let modules = committed.read().expect("module state lock poisoned");
        match modules.vera.anchor_submitter(&deployment, &pre.signer_did) {
            Ok(Some(grant)) if grant.remaining(now) > pending => Ok(Some(pending_key)),
            Ok(Some(grant)) => refused(
                deployment,
                &AnchorError::QuotaExceeded { quota: grant.quota },
            ),
            Ok(None) => refused(deployment, &AnchorError::NotGranted),
            Err(error) => refused(deployment, &error),
        }
    }

    /// Reset branched state after block finalization.
    ///
    /// Native nonces are loaded from the finalized module state so the
    /// validator correctly rejects replayed nonces and accepts the next
    /// valid nonce for each BLS identity. Pending anchor submissions are
    /// cleared with them. Recheck retained transactions in admission order
    /// before accepting new requests, which counts them again.
    pub fn reset(&mut self, native_nonces: NativeNonceStore) {
        self.native_nonces = native_nonces;
        self.pending_anchors.clear();
    }

    /// Revalidate a pending request when its original authentication result is unavailable.
    pub fn recheck_pending_tx(&mut self, tx_bytes: &[u8]) -> Result<(), ExecutionError> {
        self.validate_tx(tx_bytes).map(drop)
    }

    /// Native request authentication against the immutable deployment configuration.
    ///
    /// Performs decode, chain ID check, target check, signature
    /// verification, and DID derivation — all without needing mutable
    /// state. Call this **outside** the ledger mutex, then pass the
    /// result to [`admit_native`] inside the mutex for the nonce check.
    ///
    /// [`admit_native`]: Self::admit_native
    pub fn pre_validate_native(
        config: &ExecutionConfig,
        tx_bytes: &[u8],
        modules: Option<&SharedModuleState>,
    ) -> Result<PreValidatedNativeTx, ExecutionError> {
        native_request(tx_bytes)?;
        let authenticated = authenticate_native_tx(config, tx_bytes, |signer| {
            modules.map_or(Ok(None), |modules| {
                command_key(
                    &modules.read().expect("module state lock poisoned").vera,
                    signer,
                )
            })
        })?;
        Ok(PreValidatedNativeTx {
            anchored: anchor_target(&authenticated.native_tx),
            signer_did: authenticated.signer_did,
            nonce: authenticated.native_tx.nonce,
            command_signer: authenticated.native_tx.bls_pubkey.0,
            command_key: authenticated.command_key,
        })
    }

    /// Admit a pre-validated native request into branched state.
    ///
    /// Check the current key binding, nonce, and any anchor grant. Call this
    /// inside the admission mutex.
    ///
    pub fn admit_native(
        &mut self,
        pre: &PreValidatedNativeTx,
    ) -> Result<TxValidationResult, ExecutionError> {
        if let Some(committed) = &self.committed {
            let current = command_key(
                &committed.read().expect("module state lock poisoned").vera,
                &pre.command_signer,
            )?
            .as_ref()
            .map(binding);
            if current != pre.command_key {
                return Err(ExecutionError::InvalidTx(
                    "native command key generation changed".into(),
                ));
            }
        }
        let anchor = self.admit_anchor(pre)?;
        self.native_nonces
            .check_and_increment(&pre.signer_did, pre.nonce)?;
        if let Some(key) = anchor {
            *self.pending_anchors.entry(key).or_default() += 1;
        }

        Ok(TxValidationResult {
            sender: pre.signer_did.clone(),
            nonce: pre.nonce,
        })
    }

    /// Validate a request for mempool admission.
    ///
    /// On success, increments the signer's nonce in the branched state.
    /// Prefer [`pre_validate_native`] + [`admit_native`] to avoid holding
    /// locks during BLS verification.
    ///
    /// [`pre_validate_native`]: Self::pre_validate_native
    /// [`admit_native`]: Self::admit_native
    pub fn validate_tx(&mut self, tx_bytes: &[u8]) -> Result<TxValidationResult, ExecutionError> {
        let pre = Self::pre_validate_native(&self.config, tx_bytes, self.committed.as_ref())?;
        self.admit_native(&pre)
    }
}

/// A request is admitted only in the native envelope.
fn native_request(tx_bytes: &[u8]) -> Result<(), ExecutionError> {
    match tx_bytes.first() {
        None => Err(ExecutionError::TxDecode("empty transaction".to_string())),
        Some(byte) if NativeRequest::is_request_type(*byte) => Ok(()),
        Some(_) => Err(ExecutionError::TxDecode("not a native request".to_string())),
    }
}

#[cfg(test)]
mod tests;
