//! A keyless switch: another device becomes the validator under keys it made itself.
//!
//! The device that takes over nominates itself ([`EmbeddedNode::nominate`]):
//! it generates an ML-DSA-65 voter key, stores the seed in its own directory
//! and proves possession of the voter key, its validator transport key, its
//! device key and its certified device transport key. The operator policy
//! approves the nomination with `StageSoloSuccessor`, and the running
//! deployment publishes the device's keys as the committee of the nominated
//! epoch, certified by the outgoing validator at the epoch's boundary. The
//! outgoing validator votes for nothing from that epoch. A term certificate
//! whose cut is that boundary moves the active role, and the device
//! validates from there ([`EmbeddedNode::succeed`]); no key leaves the device
//! that made it.

use vera_domain::{PublicKey, TermCertificate};
use vera_modules::vera::solo_successor::{SoloSuccessor, SoloSuccessorScope};

use super::{EmbedError, EmbeddedNode};
use crate::{
    TermRefusal,
    term::{Accept, Authorization},
};

/// What the host fixes in a nomination; the node fills in the rest from its state.
#[derive(Clone, Debug)]
pub struct Nomination {
    /// First epoch the device votes in, at least
    /// [`vera_modules::vera::solo_successor::SOLO_SUCCESSOR_LEAD`] after the
    /// epoch the deployment executes the approval in.
    pub successor_epoch: u64,
    /// Sequence of the administrative request that will carry the nomination.
    pub operator_sequence: u64,
    /// The key the current validator votes under: [`EmbeddedNode::identity`]
    /// of the active device.
    pub outgoing: PublicKey,
}

impl EmbeddedNode {
    /// Nominate this backup to validate from `nomination.successor_epoch`
    /// under its own keys, and return the nomination to approve.
    ///
    /// The node generates an ML-DSA-65 voter key and stores its seed in
    /// `mldsa65-voters/` of its directory, readable by the owner alone. It
    /// signs with its device key, the voter key, the validator transport key
    /// and the device transport key ([`crate::HostTransport`]), whose
    /// credential state must certify under the device's current admission.
    /// The host has the operator policy approve
    /// `AdministrativeCommand::StageSoloSuccessor(nomination.encode())` at
    /// `operator_sequence` and submits it. Each call makes a new voter key;
    /// the seeds of nominations never approved are unused.
    pub fn nominate(&self, nomination: &Nomination) -> Result<SoloSuccessor, EmbedError> {
        self.running()?;
        if !self.node.backup {
            return Err(TermRefusal::Active.into());
        }
        let config = &self.node.config;
        let switching = config
            .switching
            .as_ref()
            .ok_or(TermRefusal::NotConfigured)?;
        let (Some(device_transport), Some(validator_transport)) =
            (&config.transport.device, &config.transport.validator)
        else {
            return Err(EmbedError::Config(
                "a nomination needs the device and validator transport seeds",
            ));
        };
        let device = switching.device_key.public_key();
        let device_bytes: [u8; 32] = device.as_ref().try_into().expect("Ed25519 key");
        let outgoing: [u8; 32] = nomination
            .outgoing
            .as_ref()
            .try_into()
            .expect("Ed25519 key");
        let admission = self
            .devices()?
            .get(&device_bytes)
            .map(|entry| entry.admission)
            .ok_or_else(|| TermRefusal::unknown_device(&crate::term::device_id(&device)))?;
        let voter = crate::voter_key::stage_local(&self.node.data_dir)?;
        let identity = ed25519_dalek::SigningKey::from_bytes(
            switching
                .device_key
                .encode()
                .as_slice()
                .try_into()
                .expect("32-byte device seed"),
        );
        let signing = |seed: &crate::TransportSeed| {
            vera_crypto::mldsa65::SigningKey::from_seed(&seed.encode())
        };
        let nominated = SoloSuccessor::sign(
            SoloSuccessorScope {
                genesis_id: self.genesis_id.0,
                operator_sequence: nomination.operator_sequence,
                nominated_device: device_bytes,
                admission,
                holder_term: self.term(),
                successor_epoch: nomination.successor_epoch,
                outgoing_identity: outgoing,
            },
            &identity,
            &voter,
            &signing(validator_transport),
            &signing(device_transport),
            &mut commonware_utils::sys_rng(),
        )
        .map_err(|error| TermRefusal::Policy(error.to_string()))?;
        Ok(nominated)
    }

    /// Become the validator under this device's own keys, in the term
    /// `certificate` starts at an epoch boundary.
    ///
    /// The certificate names this device, its cut is the last block of an
    /// epoch, and the deployment published this device's nomination as the
    /// committee of the next epoch: the node starts again in place as
    /// [`super::DeviceRole::Successor`], refusing with
    /// [`TermRefusal::NotInCommittee`] when the committee does not name its
    /// device key with a voter key whose seed it holds. A cut elsewhere is
    /// [`TermRefusal::NotAtBoundary`]. The node takes no key material: it
    /// holds no other device's validator key and no consensus share.
    ///
    /// Errors and dropped calls are handled as by [`Self::take_over`].
    pub async fn succeed(&mut self, certificate: TermCertificate) -> Result<(), EmbedError> {
        self.running()?;
        let epoch_length = self.node.genesis.blocks_per_epoch;
        let height = certificate.change.cut.height;
        if epoch_length == 0
            || height
                .checked_add(1)
                .is_none_or(|next| next % epoch_length != 0)
        {
            return Err(TermRefusal::NotAtBoundary { height }.into());
        }
        let config = self.node.config.succeeding()?;
        self.node
            .term
            .accept(Authorization::Classical(certificate), Accept::TakeOver)
            .await?;
        self.restart(config).await
    }
}
