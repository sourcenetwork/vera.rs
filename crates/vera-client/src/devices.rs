//! The deployment's device list: the certified read and the unauthenticated query.

use alloy_sol_types::SolCall as _;
use vera_domain::FinalityTrust as _;
use vera_modules::vera::abi::IVera;
use vera_permission::{ModuleId, RECORD_PROOF_BYTES, TermDevices};

pub use vera_modules::vera::devices::{
    DEVICE_PREFIX, DEVICE_RECORDS_PREFIX, DeviceEntry, DeviceRecords, DeviceSet,
    MAX_DEVICE_RECORDS, MAX_DEVICES, device_key,
};

#[cfg(feature = "post-quantum")]
pub use vera_modules::vera::devices::{DeviceTransportKey, device_transport_key};

use crate::{ClientError, VERA_ADDRESS, VeraClient};

/// Portable evidence of a device transport binding at a finalized revision.
#[cfg(feature = "post-quantum")]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct DeviceTransportEvidence(vera_permission::RecordResponse);

#[cfg(feature = "post-quantum")]
impl From<vera_permission::RecordResponse> for DeviceTransportEvidence {
    fn from(response: vera_permission::RecordResponse) -> Self {
        Self(response)
    }
}

#[cfg(feature = "post-quantum")]
impl DeviceTransportEvidence {
    /// Revision at which the binding was proved.
    #[must_use]
    pub const fn height(&self) -> u64 {
        self.0.revision.height
    }

    /// Finalized revision carrying this device transport proof.
    #[must_use]
    pub const fn revision(&self) -> &vera_domain::LightBlock {
        &self.0.revision
    }

    /// Authenticate the evidence before using it to open a device session.
    pub fn verify(
        &self,
        genesis: &[u8; 32],
        device: &[u8; 32],
        minimum: u64,
        trusted: &impl vera_domain::FinalityTrust,
    ) -> Result<Option<DeviceTransportKey>, ClientError> {
        self.0.verify(
            ModuleId::Vera,
            &device_transport_key(device),
            minimum,
            trusted,
            RECORD_PROOF_BYTES,
        )?;
        self.binding(genesis)
    }

    fn binding(&self, genesis: &[u8; 32]) -> Result<Option<DeviceTransportKey>, ClientError> {
        self.0
            .record
            .value
            .as_ref()
            .map(|value| {
                let key = DeviceTransportKey::decode(value.as_ref()).map_err(|_| {
                    ClientError::InvalidResponse("invalid device transport binding")
                })?;
                if &key.genesis_id != genesis {
                    return Err(ClientError::InvalidResponse(
                        "device transport proof names another deployment",
                    ));
                }
                Ok(key)
            })
            .transpose()
    }
}

#[cfg(feature = "post-quantum")]
impl VeraClient {
    /// Read portable device transport evidence using the deployment's finality policy.
    pub async fn read_device_transport_evidence(
        &self,
        genesis: &[u8; 32],
        device: &[u8; 32],
        minimum: u64,
        trusted: &(impl vera_domain::FinalityTrust + Sync),
    ) -> Result<(DeviceTransportEvidence, Option<DeviceTransportKey>), ClientError> {
        let response = self
            .read_current_record_with_trust(
                ModuleId::Vera,
                &device_transport_key(device),
                minimum,
                trusted,
                RECORD_PROOF_BYTES,
            )
            .await?;
        let evidence = DeviceTransportEvidence(response);
        let key = evidence.binding(genesis)?;
        Ok((evidence, key))
    }
}

/// The device list at a finalized revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceList {
    /// Revision authenticating this list.
    pub revision: u64,
    /// Execution timestamp of that revision.
    pub timestamp: u64,
    /// Term of that revision's block.
    pub term: u64,
    /// Every device record, removed ones included.
    pub devices: DeviceSet,
    /// Whether every listed device held a transport key at that revision
    /// ([`DeviceRecords::hybrid_only`]): devices then approve only hybrid
    /// term certificates.
    pub hybrid_only: bool,
}

impl DeviceList {
    /// The devices that count for a term certificate judged against this
    /// list, read in [`Self::term`].
    #[must_use]
    pub const fn term_devices(&self) -> TermDevices<'_> {
        TermDevices::Listed {
            devices: &self.devices,
            term: self.term,
            hybrid_only: self.hybrid_only,
        }
    }

    pub(crate) fn from_evidence(
        evidence: &vera_permission::current::PrefixEvidence,
        block: &vera_domain::Block,
    ) -> Result<Self, ClientError> {
        let records = DeviceRecords::decode_records(
            evidence
                .entries
                .iter()
                .map(|entry| (entry.key.as_slice(), entry.value.as_ref())),
        )
        .map_err(|_| ClientError::InvalidResponse("invalid device record"))?;
        Ok(Self {
            revision: block.height,
            timestamp: block.timestamp,
            term: block.term,
            hybrid_only: records.hybrid_only(),
            devices: records.devices,
        })
    }
}

impl VeraClient {
    /// Read every device record from certified state at `minimum` or later,
    /// with the term of the block of the revision read and whether every
    /// listed device held a transport key there.
    ///
    /// The proof shows the records are complete at that revision. A device
    /// record or transport key that does not decode is an error.
    pub async fn read_devices(
        &self,
        minimum: u64,
        trusted: &vera_domain::ConsensusPublicKey,
    ) -> Result<DeviceList, ClientError> {
        self.read_devices_with_trust(minimum, &self.established(trusted))
            .await
    }

    /// Read the complete device list under a provisioned finality policy.
    pub async fn read_devices_with_trust(
        &self,
        minimum: u64,
        trusted: &(impl vera_domain::FinalityTrust + Sync),
    ) -> Result<DeviceList, ClientError> {
        self.read_devices_revision_with_trust(minimum, trusted)
            .await
            .map(|(devices, _)| devices)
    }

    /// Read the complete device list and identify the certified block that commits to it.
    pub async fn read_devices_revision_with_trust(
        &self,
        minimum: u64,
        trusted: &(impl vera_domain::FinalityTrust + Sync),
    ) -> Result<(DeviceList, vera_domain::BlockId), ClientError> {
        let (response, evidence) = self
            .verified_prefix(
                ModuleId::Vera,
                DEVICE_RECORDS_PREFIX,
                minimum,
                trusted,
                RECORD_PROOF_BYTES,
            )
            .await?;
        let block = self
            .holder_checked(trusted)
            .finalized_block(&response.revision)?;
        let listed = DeviceList::from_evidence(&evidence, &block)?;
        #[cfg(feature = "post-quantum")]
        {
            self.held_term.observe_devices(&listed);
            self.observe_endpoint_devices(&listed);
        }
        Ok((listed, block.id()))
    }

    /// Fetch every device record, removed ones included.
    /// Unauthenticated; the verified read is [`VeraClient::read_devices`].
    pub async fn devices(&self) -> Result<DeviceSet, ClientError> {
        let result = self
            .view_call(VERA_ADDRESS, IVera::getDevicesCall {}.abi_encode().into())
            .await?;
        let bytes = IVera::getDevicesCall::abi_decode_returns(&result)
            .map_err(|error| ClientError::AbiDecode(error.to_string()))?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

#[cfg(test)]
pub(crate) mod fixture;
#[cfg(test)]
mod tests;
