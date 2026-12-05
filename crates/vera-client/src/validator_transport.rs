//! Certified ML-DSA validator identities for the hybrid handshake.

use std::num::NonZeroU64;

use alloy_primitives::B256;
use commonware_codec::{Copying, DecodeExt as _};
use vera_crypto::mldsa65::PUBLIC_KEY_BYTES;
use vera_domain::{BlockId, FinalityTrust, ModuleId, PublicKey};
use vera_modules::vera::mldsa65::{
    PublishedCheckpoint, TRANSPORT_CHECKPOINT_KEY, successor_transport_checkpoint_key,
};
use vera_permission::{RECORD_PROOF_BYTES, RECORD_RESPONSE_BYTES, RecordResponse};

use crate::ClientError;

/// Deployment configuration used to verify the initial hybrid transport directory.
#[derive(Clone, Copy, Debug)]
pub struct TransportAnchor {
    /// Exact genesis identifier.
    pub genesis: BlockId,
    /// Blocks per epoch from the authenticated deployment configuration.
    pub epoch_length: NonZeroU64,
    /// First epoch required to use hybrid transport.
    pub activation_epoch: u64,
    /// Independently provisioned transport-domain publication digest.
    pub commitment: B256,
}

/// The authenticated public keys for one transport epoch.
#[derive(Debug)]
pub struct TransportDirectory {
    record: PublishedCheckpoint,
    epoch_length: NonZeroU64,
    identities: Vec<(PublicKey, [u8; PUBLIC_KEY_BYTES])>,
}

impl TransportDirectory {
    /// Install the first hybrid transport directory from bounded native record evidence.
    ///
    /// The finality policy and anchor must come from the same deployment.
    pub fn verify_activation(
        evidence: &[u8],
        anchor: &TransportAnchor,
        trust: &impl FinalityTrust,
    ) -> Result<Self, ClientError> {
        let bytes = verified_record(
            evidence,
            TRANSPORT_CHECKPOINT_KEY,
            anchor.epoch_length,
            anchor.activation_epoch,
            trust,
        )?;
        let record = decode_directory(&bytes)?;
        if record.genesis_id != anchor.genesis.0.0
            || record.epoch != anchor.activation_epoch
            || publication_digest(&record)? != anchor.commitment
        {
            return Err(ClientError::InvalidResponse(
                "transport activation differs from the configured commitment",
            ));
        }
        Self::new(record, anchor.epoch_length)
    }

    /// Verify the directory for the next epoch. A continuity record is valid only for
    /// this authenticated predecessor's unchanged bindings.
    pub fn verify_successor(
        &self,
        evidence: &[u8],
        trust: &impl FinalityTrust,
    ) -> Result<Self, ClientError> {
        let epoch = self
            .epoch()
            .checked_add(1)
            .ok_or(ClientError::InvalidResponse("transport epoch overflow"))?;
        let bytes = verified_record(
            evidence,
            &successor_transport_checkpoint_key(epoch),
            self.epoch_length,
            epoch,
            trust,
        )?;
        let record = if bytes.len() == 32 {
            let mut expected = self.record.clone();
            expected.epoch = epoch;
            if publication_digest(&expected)?.as_slice() != bytes.as_ref() {
                return Err(ClientError::InvalidResponse(
                    "transport continuity differs from the approved predecessor",
                ));
            }
            expected
        } else {
            decode_directory(&bytes)?
        };
        if record.epoch != epoch || record.genesis_id != self.record.genesis_id {
            return Err(ClientError::InvalidResponse(
                "transport successor deployment or epoch differs",
            ));
        }
        Self::new(record, self.epoch_length)
    }

    /// Epoch whose peers these credentials authenticate.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.record.epoch
    }

    /// Registered handshake keys in ascending stable peer identity order.
    #[must_use]
    pub fn identities(&self) -> &[(PublicKey, [u8; PUBLIC_KEY_BYTES])] {
        &self.identities
    }

    fn new(record: PublishedCheckpoint, epoch_length: NonZeroU64) -> Result<Self, ClientError> {
        let identities = record
            .validators
            .iter()
            .map(|member| {
                let identity = PublicKey::decode(Copying(&member.identity)).map_err(|_| {
                    ClientError::InvalidResponse("invalid validator transport identity")
                })?;
                Ok((identity, member.public_key))
            })
            .collect::<Result<_, ClientError>>()?;
        Ok(Self {
            record,
            epoch_length,
            identities,
        })
    }
}

fn verified_record(
    evidence: &[u8],
    key: &[u8],
    epoch_length: NonZeroU64,
    epoch: u64,
    trust: &impl FinalityTrust,
) -> Result<alloy_primitives::Bytes, ClientError> {
    if evidence.len() > RECORD_RESPONSE_BYTES {
        return Err(vera_permission::PermissionError::Limit.into());
    }
    let proof: RecordResponse = serde_json::from_slice(evidence)?;
    if (proof.revision.height / epoch_length.get()).checked_add(1) != Some(epoch) {
        return Err(ClientError::InvalidResponse(
            "transport proof must carry a revision from the predecessor epoch",
        ));
    }
    proof.verify(ModuleId::Vera, key, 0, trust, RECORD_PROOF_BYTES)?;
    proof.record.value.ok_or(ClientError::InvalidResponse(
        "missing validator transport record",
    ))
}

fn decode_directory(bytes: &[u8]) -> Result<PublishedCheckpoint, ClientError> {
    PublishedCheckpoint::decode(bytes)
        .map_err(|_| ClientError::InvalidResponse("invalid validator transport record"))
}

fn publication_digest(record: &PublishedCheckpoint) -> Result<B256, ClientError> {
    record
        .transport_publication_digest()
        .map(B256::from)
        .map_err(|_| ClientError::InvalidResponse("invalid validator transport binding"))
}
