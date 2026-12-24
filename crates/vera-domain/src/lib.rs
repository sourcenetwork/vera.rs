//! Core domain types used across vera nodes.
#![doc(issue_tracker_base_url = "https://github.com/sourcenetwork/vera.rs/issues/")]
#![cfg_attr(docsrs, feature(doc_cfg, doc_auto_cfg))]
#![cfg_attr(not(test), warn(unused_crate_dependencies))]

mod simplex;
pub use simplex::SimplexParameters;

mod membership;
pub use membership::max_epoch_participants;

mod limits;
pub use limits::*;

mod aliases;
pub use aliases::{ConsensusContext, ConsensusDigest, PublicKey};

mod db_targets;
pub use db_targets::DbTarget;

mod unsupported_version;
pub use unsupported_version::UnsupportedVersion;

mod ancestry;
pub use ancestry::{Ancestry, AncestryError, AncestryProof, MAX_ANCESTRY_PROOF_BYTES};

#[cfg(any(target_arch = "wasm32", test))]
mod portable_dkg;
#[cfg(target_arch = "wasm32")]
pub use portable_dkg::EpochInfo as DkgEpochInfo;

mod block;
pub mod epoch;
pub use block::{
    BLOCK_FORMAT_VERSION, Block, BlockCfg, DKG_PAYLOAD_CFG, DkgDirectory, DkgPayload,
    DkgPayloadCfg, DkgSigner, DkgVariant, MAX_DKG_PARTICIPANTS,
};

mod term;
pub use term::term_extends;

mod term_certificate;
pub use term_certificate::{
    MAX_TERM_CERTIFICATE_BYTES, TermApproval, TermCertificate, TermChange, TermCut, TermError,
    TermPasskeyAssertion,
};

#[cfg(feature = "post-quantum")]
mod hybrid_route;
#[cfg(feature = "post-quantum")]
pub use hybrid_route::{HybridRpcRequest, HybridRpcRoute, HybridRpcRouteError, HybridTermQuery};

#[cfg(feature = "post-quantum")]
mod hybrid_term;
#[cfg(feature = "post-quantum")]
pub use hybrid_term::{HybridDeviceApproval, HybridTermCertificate, HybridTermDevice};

/// Most hybrid device approvals a term certificate carries: one for each
/// device a deployment lists.
pub const MAX_HYBRID_APPROVALS: usize = MAX_TERM_DEVICE_APPROVALS;

/// Longest JSON encoding of a hybrid term certificate, in bytes: it holds
/// [`MAX_HYBRID_APPROVALS`] hex-encoded ML-DSA-65 approvals.
pub const MAX_HYBRID_TERM_CERTIFICATE_BYTES: usize = 128 << 10;

mod term_device;
pub use term_device::{DeviceApproval, MAX_TERM_DEVICE_APPROVALS, term_device_quorum};

mod idents;
pub use idents::{BlockId, Idents, TxId};

#[cfg(feature = "post-quantum")]
mod hybrid_native;
mod native_request;
mod native_tx;
#[cfg(feature = "post-quantum")]
pub use hybrid_native::{
    HYBRID_NATIVE_TX_TYPE, HybridNativeError, HybridNativeTx, HybridSigningContext,
};
pub use native_request::{NativeRequest, NativeRequestError};
pub use native_tx::{NATIVE_TX_TYPE, NativeTx, NativeTxDecodeError, NativeTxPayload};

mod native_simulation;
pub use native_simulation::{NativeCallRequest, NativeCallSimulation, SimulatedLog};
mod view_call;
pub use view_call::ViewCallResult;

mod genesis_trust;
pub use genesis_trust::{
    DEFAULT_BLOCKS_PER_EPOCH, GenesisTrust, GenesisTrustError, MAX_GENESIS_RECORD_BYTES,
    consensus_key_from_epoch_info, decode_consensus_key, encode_consensus_key,
};

mod light_block;
pub use light_block::{
    ConsensusPublicKey, EpochMaterial, FinalityTrust, FinalizedArtifacts, HomeSigner, HomeStanding,
    HomeTerms, LIGHT_BLOCK_MAX_ARTIFACT_BYTES, LIGHT_BLOCK_MAX_DESCENDANTS,
    LIGHT_BLOCK_MAX_PARTICIPANTS, LIGHT_BLOCK_NAMESPACE, LIGHT_BLOCK_RESPONSE_BYTES, LightBlock,
    LightBlockError, LightConsensusScheme, decode_light_block_unverified,
    verify_finalized_artifacts, verify_finalized_block, verify_finalized_block_unless,
    verify_light_block,
};
#[cfg(feature = "post-quantum")]
pub use light_block::{
    HOME_SIGNATURE_BYTES, MAX_HOME_VOTERS, Mldsa65Checkpoint, Mldsa65CheckpointError,
    Mldsa65EpochTrust, Mldsa65TransitionTrust, verify_before_mldsa65_activation,
};
pub use vera_crypto::committee_scheme::{CommitteeScheme, UnknownCommitteeScheme};
#[cfg(feature = "post-quantum")]
mod mldsa65_pin;
#[cfg(feature = "post-quantum")]
pub use mldsa65_pin::{
    MAX_ACTIVATION_PIN_BYTES, Mldsa65ActivationPin, Mldsa65EvidenceArchive, Mldsa65PinError,
};

#[cfg(any(test, feature = "testing"))]
pub mod testing;

mod module_id;
pub use module_id::ModuleId;

mod gossip;
pub use gossip::GossipHeader;

mod tx;
pub use tx::{Tx, TxCfg};

mod receipt;
pub use receipt::ExecutionReceipt;
mod refusal;
pub use refusal::{
    MAX_REFUSAL_MESSAGE_BYTES, Refusal, RefusalKind, RefusalMessageTooLong, RefusingModule,
};
mod receipt_commitment;
pub use receipt_commitment::receipt_commitment;
mod receipt_response;
pub use receipt_response::{RECEIPT_RESPONSE_BYTES, ReceiptResponse, ReceiptResponseError};

#[cfg(feature = "post-quantum")]
pub mod head_witness;
