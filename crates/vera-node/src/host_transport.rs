use std::sync::Arc;

use rand::TryRng as _;
use vera_crypto::mldsa65::{self, SigningKey};
use vera_modules::vera::{devices::DeviceTransportEnrollment, mldsa65::ValidatorKeyEnrollment};
use zeroize::Zeroizing;

/// ML-DSA-65 transport seed owned by the host and shared with the node in memory.
#[derive(Clone)]
pub struct TransportSeed(Arc<Zeroizing<[u8; 32]>>);

impl std::fmt::Debug for TransportSeed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TransportSeed")
            .finish_non_exhaustive()
    }
}

impl PartialEq for TransportSeed {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || self.public_key() == other.public_key()
    }
}

impl Eq for TransportSeed {}

impl TransportSeed {
    /// Use a dedicated seed read from the host's keystore.
    #[must_use]
    pub fn new(seed: Zeroizing<[u8; 32]>) -> Self {
        Self(Arc::new(seed))
    }

    /// Generate a separate key for the calling device or validator.
    pub fn generate() -> Result<Self, rand::rngs::SysError> {
        let mut seed = Zeroizing::new([0; 32]);
        rand::rngs::SysRng.try_fill_bytes(seed.as_mut())?;
        Ok(Self::new(seed))
    }

    /// Return the zeroized-on-drop seed for the host to put in its protected key store.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.bytes())
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The public key for a genesis validator transport entry or a device enrollment.
    #[must_use]
    pub fn public_key(&self) -> [u8; mldsa65::PUBLIC_KEY_BYTES] {
        SigningKey::from_seed(self.bytes()).public_key()
    }

    /// Sign a route challenge with this seed and the device’s transport identity.
    #[cfg(feature = "post-quantum")]
    pub fn sign_rpc_request(
        &self,
        term: vera_domain::TermChange,
        challenge: alloy_primitives::B256,
        admission: u64,
        identity: &crate::DeviceKey,
    ) -> Result<vera_domain::HybridRpcRequest, vera_domain::HybridRpcRouteError> {
        let seed = identity.encode();
        let seed = seed.as_slice().try_into().expect("a 32-byte Ed25519 seed");
        vera_domain::HybridRpcRequest::sign(
            term,
            challenge,
            admission,
            seed,
            &SigningKey::from_seed(self.bytes()),
            &mut commonware_utils::sys_rng(),
        )
    }

    /// Use both device keys to request a later certified holder.
    pub fn sign_term_query(
        &self,
        genesis: alloy_primitives::B256,
        after_term: u64,
        challenge: alloy_primitives::B256,
        admission: u64,
        identity: &crate::DeviceKey,
    ) -> Result<vera_domain::HybridTermQuery, vera_domain::HybridRpcRouteError> {
        let seed = identity.encode();
        let seed = seed.as_slice().try_into().expect("a 32-byte Ed25519 seed");
        vera_domain::HybridTermQuery::sign(
            genesis,
            after_term,
            challenge,
            admission,
            seed,
            &SigningKey::from_seed(self.bytes()),
            &mut commonware_utils::sys_rng(),
        )
    }

    /// Prove possession of the validator transport key from its protected seed.
    pub fn validator_enrollment(
        &self,
        genesis: &[u8; 32],
        sequence: u64,
        address: [u8; 20],
        identity: [u8; 32],
        admission: u64,
    ) -> Result<ValidatorKeyEnrollment, mldsa65::SignatureError> {
        ValidatorKeyEnrollment::sign_transport(
            genesis,
            sequence,
            address,
            identity,
            admission,
            &SigningKey::from_seed(self.bytes()),
            &mut commonware_utils::sys_rng(),
        )
    }

    /// Sign the joining device's proof of possession for an exact operator request.
    pub fn device_enrollment(
        &self,
        genesis: &[u8; 32],
        sequence: u64,
        device: [u8; 32],
        admission: u64,
    ) -> Result<DeviceTransportEnrollment, mldsa65::SignatureError> {
        DeviceTransportEnrollment::sign(
            genesis,
            sequence,
            device,
            admission,
            &SigningKey::from_seed(self.bytes()),
            &mut commonware_utils::sys_rng(),
        )
    }
}

/// The device admission and proof floor already verified by an embedding host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceTransportAnchor {
    /// The deployment whose authority admitted the device.
    pub genesis_id: [u8; 32],
    /// The Ed25519 name of the joining device.
    pub device: [u8; 32],
    /// The finalized admission a proof must still describe.
    pub admission: u64,
    /// Lowest proof height accepted when opening the backup.
    pub minimum_height: u64,
}

/// Hybrid transport keys and proof retrieval configured by an embedding host.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct HostTransport {
    /// The validator's seed, held separately from the device seed.
    pub validator: Option<TransportSeed>,
    /// This device's seed, used while following and when opening term probes.
    pub device: Option<TransportSeed>,
    /// A host-selected Vera RPC endpoint serving finalized device credential proofs.
    /// On backup startup, Vera verifies each response against its own deployment trust.
    pub proof_rpc: Option<String>,
    /// Require the authenticated pairing admission on every backup start.
    pub device_anchor: Option<DeviceTransportAnchor>,
    /// Reserve transport capacity for backups admitted after genesis.
    pub allow_backups: bool,
}

impl std::fmt::Debug for HostTransport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HostTransport")
            .field("validator_configured", &self.validator.is_some())
            .field("device_configured", &self.device.is_some())
            .field("proof_rpc_configured", &self.proof_rpc.is_some())
            .finish()
    }
}
