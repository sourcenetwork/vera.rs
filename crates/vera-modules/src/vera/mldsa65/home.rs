//! A home's committee: the voter keys of its listed devices, one record per epoch.
//!
//! A home is a single-validator deployment that finalizes with one signature
//! by any device key its epoch's committee lists. Genesis writes the committee
//! of epoch 0 from the genesis devices' voter keys. At the last block of each
//! epoch `E` the deployment writes the committee of `E + 1` from the devices
//! listed with a voter key at that block: the full record when it changed, its
//! 32-byte digest when it did not. The committee of `E` certifies that block,
//! so a verifier extends trust one epoch at a time. A device admitted or
//! removed during `E` counts, or stops counting, from `E + 1`.

use super::{
    CommitteeScheme, KeyPurpose, PublishedCheckpoint, Result, ValidatorKey, VeraError, VeraModule,
};
use crate::kv_store::ModuleKvStore as _;

/// The newest home committee as a full record, whatever its publication form.
const CURRENT_KEY: &[u8] = b"home-committee/current/v1";

impl VeraModule {
    /// Whether this deployment is a home: its committee is a list of device keys.
    pub fn is_home(&self) -> Result<bool> {
        let Some(bytes) = self.store.get_ref(KeyPurpose::Finality.directory().initial) else {
            return Ok(false);
        };
        let checkpoint = PublishedCheckpoint::decode(bytes)
            .map_err(|error| VeraError::Corrupt(error.to_string()))?;
        Ok(checkpoint.scheme == CommitteeScheme::HomeMlDsa65)
    }

    /// Write the committee of epoch 0 from the genesis devices' voter keys.
    pub fn seed_home_committee(&mut self, genesis_id: [u8; 32]) -> Result<PublishedCheckpoint> {
        let directory = KeyPurpose::Finality.directory();
        if self.store.has(directory.initial) {
            return Err(VeraError::State("the committee is already seeded".into()));
        }
        let checkpoint = self.home_committee(genesis_id, 0)?.ok_or_else(|| {
            VeraError::State("a home needs a genesis device with a voter key".into())
        })?;
        let encoded =
            borsh::to_vec(&checkpoint).map_err(|error| VeraError::Corrupt(error.to_string()))?;
        self.store.put(directory.initial, encoded.clone());
        self.store.put(CURRENT_KEY, encoded);
        self.store.put(directory.head, 0u64.to_be_bytes().to_vec());
        Ok(checkpoint)
    }

    /// Write the committee of `completed + 1` at the last block of `completed`.
    pub(in crate::vera) fn publish_home_committee(
        &mut self,
        completed: u64,
        genesis_id: [u8; 32],
    ) -> Result<()> {
        let directory = KeyPurpose::Finality.directory();
        if self.checkpoint_head(directory)? != Some(completed) {
            return Err(VeraError::Corrupt(
                "the home committee does not end at the completed epoch".into(),
            ));
        }
        let epoch = completed
            .checked_add(1)
            .ok_or_else(|| VeraError::State("home committee epoch overflow".into()))?;
        let current = self
            .store
            .get_ref(CURRENT_KEY)
            .map(PublishedCheckpoint::decode)
            .transpose()?
            .ok_or_else(|| VeraError::Corrupt("missing current home committee".into()))?;
        let next = self
            .home_committee(genesis_id, epoch)?
            .unwrap_or_else(|| PublishedCheckpoint {
                epoch,
                ..current.clone()
            });
        let record = if next.validators == current.validators {
            next.publication_digest()?.to_vec()
        } else {
            borsh::to_vec(&next).map_err(|error| VeraError::Corrupt(error.to_string()))?
        };
        self.store.put(&directory.successor_key(epoch), record);
        self.store.put(
            CURRENT_KEY,
            borsh::to_vec(&next).map_err(|error| VeraError::Corrupt(error.to_string()))?,
        );
        self.store.put(directory.head, epoch.to_be_bytes().to_vec());
        Ok(())
    }

    fn home_committee(
        &self,
        genesis_id: [u8; 32],
        epoch: u64,
    ) -> Result<Option<PublishedCheckpoint>> {
        let voters = self
            .device_voters()
            .map_err(|error| VeraError::Corrupt(error.to_string()))?;
        if voters.is_empty() {
            return Ok(None);
        }
        let checkpoint = PublishedCheckpoint {
            genesis_id,
            epoch,
            scheme: CommitteeScheme::HomeMlDsa65,
            validators: voters
                .into_iter()
                .map(|(identity, public_key)| ValidatorKey {
                    identity,
                    public_key,
                })
                .collect(),
        };
        checkpoint.validate()?;
        Ok(Some(checkpoint))
    }
}

#[cfg(test)]
#[path = "home_tests.rs"]
mod tests;
