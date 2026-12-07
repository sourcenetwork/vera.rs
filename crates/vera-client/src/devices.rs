//! The deployment's device list: the certified read and the unauthenticated query.

use alloy_sol_types::SolCall as _;
use vera_domain::FinalityTrust as _;
use vera_modules::vera::abi::IVera;
use vera_permission::{ModuleId, RECORD_PROOF_BYTES, TermDevices};

pub use vera_modules::vera::devices::{
    DEVICE_PREFIX, DeviceEntry, DeviceSet, MAX_DEVICE_RECORDS, MAX_DEVICES, device_key,
};

#[cfg(feature = "post-quantum")]
pub use vera_modules::vera::devices::{DeviceTransportKey, device_transport_key};

use crate::{ClientError, VERA_ADDRESS, VeraClient};

#[cfg(feature = "post-quantum")]
impl VeraClient {
    /// Read an active device transport binding or its certified absence.
    /// The caller provides the deployment's finality trust and a minimum revision.
    pub async fn read_device_transport_with_trust(
        &self,
        device: &[u8; 32],
        minimum: u64,
        trusted: &(impl vera_domain::FinalityTrust + Sync),
    ) -> Result<(u64, Option<DeviceTransportKey>), ClientError> {
        let response = self
            .read_current_record_with_trust(
                ModuleId::Vera,
                &device_transport_key(device),
                minimum,
                trusted,
                RECORD_PROOF_BYTES,
            )
            .await?;
        let key = response
            .record
            .value
            .as_ref()
            .map(|value| DeviceTransportKey::decode(value.as_ref()))
            .transpose()
            .map_err(|_| ClientError::InvalidResponse("invalid device transport binding"))?;
        Ok((response.revision.height, key))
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
}

impl DeviceList {
    /// The devices that count for a term certificate judged against this
    /// list, read in [`Self::term`].
    #[must_use]
    pub const fn term_devices(&self) -> TermDevices<'_> {
        TermDevices::Listed {
            devices: &self.devices,
            term: self.term,
        }
    }
}

impl VeraClient {
    /// Read every device record from certified state at `minimum` or later,
    /// with the term of the block of the revision read.
    ///
    /// The proof shows the list is complete at that revision. A record that
    /// is not a device record is an error.
    pub async fn read_devices(
        &self,
        minimum: u64,
        trusted: &vera_domain::ConsensusPublicKey,
    ) -> Result<DeviceList, ClientError> {
        let (response, evidence) = self
            .verified_prefix(
                ModuleId::Vera,
                DEVICE_PREFIX,
                minimum,
                trusted,
                RECORD_PROOF_BYTES,
            )
            .await?;
        let devices = DeviceSet::decode_records(
            evidence
                .entries
                .iter()
                .map(|entry| (entry.key.as_slice(), entry.value.as_ref())),
        )
        .map_err(|_| ClientError::InvalidResponse("invalid device record"))?;
        let block = self
            .established(trusted)
            .finalized_block(&response.revision)?;
        Ok(DeviceList {
            revision: block.height,
            timestamp: block.timestamp,
            term: block.term,
            devices,
        })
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
