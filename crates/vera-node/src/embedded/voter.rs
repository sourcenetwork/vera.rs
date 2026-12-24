//! A home device's own voter key, as its host pairs and switches it.
//!
//! Every device of a home votes under an ML-DSA-65 key it generated itself,
//! once the committee of an epoch lists it. The node creates the key in its
//! directory; the host only carries the public enrollment to the account key
//! for approval.

use vera_domain::PublicKey;
use vera_modules::vera::devices::{DeviceVoterEnrollment, DeviceVoterKey};

use super::{EmbedError, EmbeddedNode};
use crate::{Mldsa65ActivationPin, SoloError, TermRefusal, home_genesis::HomeGenesis};

impl EmbeddedNode {
    /// The deployment's genesis record, which a new device starts from as a
    /// backup ([`super::EmbeddedConfig::backup`]).
    pub fn record(&self) -> Result<Vec<u8>, EmbedError> {
        let path = self.node.data_dir.join("solo-genesis.json");
        std::fs::read(&path).map_err(|source| SoloError::Io { path, source }.into())
    }

    /// The finality pin a client of this home holds, which the genesis
    /// record and [`Self::genesis_id`] determine: epoch 0, the home rule and
    /// the committee's commitment. Every device of the home returns the same.
    pub fn finality_pin(&self) -> Result<Mldsa65ActivationPin, EmbedError> {
        HomeGenesis::of(&self.node.genesis, vera_domain::BlockId(self.genesis_id))
            .map_err(|error| SoloError::Genesis(format!("{error:#}")))?
            .map(|home| home.pin())
            .ok_or_else(|| SoloError::Genesis("the deployment is not a home".into()).into())
    }

    /// The creator and term changes this running node accepted. Embedded
    /// callers use these to verify committee changes served by the node.
    pub fn accepted_home_terms(&self) -> Result<vera_domain::HomeTerms, EmbedError> {
        self.running()?;
        let creator = crate::solo::creator(&self.node.genesis)?;
        let holders = crate::term::TermHolders::accepted(
            creator,
            &self.node.data_dir,
            self.accepted_term_change(),
        )
        .map_err(|error| EmbedError::Stopped(format!("{error:#}")))?;
        Ok(holders.terms().clone())
    }

    /// The finalized voter key for the current admission, including a key
    /// awaiting activation. Use `successor_voter` to decide eligibility at a cut.
    pub fn device_voter(&self, device: &[u8; 32]) -> Result<Option<DeviceVoterKey>, EmbedError> {
        self.running()?;
        self.node
            .roster
            .voter(device)
            .ok_or(EmbedError::DeviceListUnread)
    }

    /// The next operator sequence and whether the device has an enrolled
    /// voter, read from the same finalized snapshot. A conditional removal
    /// must use this sequence so a concurrent enrollment invalidates it.
    pub fn device_voter_status(&self, device: &[u8; 32]) -> Result<(u64, bool), EmbedError> {
        self.running()?;
        self.node
            .roster
            .voter_status(device)
            .ok_or(EmbedError::DeviceListUnread)
    }

    /// This device's voter key enrollment, for the account key to approve
    /// with `AdministrativeCommand::EnrollDeviceVoterKey(enrollment.encode())`
    /// at `operator_sequence`.
    ///
    /// The node creates the device's voter key in its directory if it has
    /// none, and signs a proof of possession bound to the deployment, the
    /// sequence and the device's current admission, which the device list in
    /// its state must hold: the account key approves `AddDevice` first. The
    /// key counts from the epoch after the one that executes the enrollment.
    pub async fn voter_enrollment(
        &self,
        operator_sequence: u64,
    ) -> Result<DeviceVoterEnrollment, EmbedError> {
        self.running()?;
        let device = self.identity().clone();
        let bytes: [u8; 32] = device.as_ref().try_into().expect("Ed25519 key");
        let admission = self
            .devices()?
            .get(&bytes)
            .filter(|entry| entry.removed.is_none())
            .map(|entry| entry.admission)
            .ok_or_else(|| TermRefusal::unknown_device(&crate::term::device_id(&device)))?;
        let key = crate::device_voter_key(&self.node.data_dir)?;
        DeviceVoterEnrollment::sign(
            &self.genesis_id.0,
            operator_sequence,
            bytes,
            admission,
            &key,
            &mut commonware_utils::sys_rng(),
        )
        .map_err(|error| TermRefusal::Policy(error.to_string()).into())
    }

    /// Whether the committee after `cut` lists `device` as a voter.
    ///
    /// Returns `None` if this node has yet to verify the committee.
    /// This query grants no term and leaves the node's role unchanged.
    pub fn successor_voter(
        &self,
        device: &PublicKey,
        cut: u64,
    ) -> Result<Option<bool>, EmbedError> {
        self.running()?;
        Ok(self
            .node
            .committees
            .lists(self.successor_epoch(cut), device))
    }

    pub(super) fn check_listed(&self, device: &PublicKey, cut: u64) -> Result<(), TermRefusal> {
        let epoch = self.successor_epoch(cut);
        match self.node.committees.lists(epoch, device) {
            Some(true) => Ok(()),
            _ => Err(TermRefusal::NotListed { epoch }),
        }
    }

    fn successor_epoch(&self, cut: u64) -> u64 {
        cut.saturating_add(1) / self.node.genesis.blocks_per_epoch.max(1)
    }
}
