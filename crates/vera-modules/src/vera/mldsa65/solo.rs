//! Publication of a staged solo successor at its epoch boundary.
//!
//! A nomination for epoch `E` replaces the rosters of `E` and `E + 1`, frozen
//! at the last blocks of `E - 3` and `E - 2`. At the last block of `E - 1` the
//! registry swaps the outgoing member for the nominated device, so every later
//! roster follows the registry again, and the finality and transport
//! directories of `E` name the device's own keys. The predecessor committee
//! certifies that block, which is how a verifier learns the new committee.

use sha2::{Digest as _, Sha256};

use super::{
    ADMISSIONS_DOMAIN, ApprovedAuthority, CommitteeScheme, KeyPurpose, PublishedCheckpoint, Result,
    ValidatorKey, VeraError, VeraModule, hash_admission, invalid,
};
use crate::{
    kv_store::ModuleKvStore as _,
    validator_registry::error::ValidatorRegistryError,
    vera::solo_successor::{SoloSuccessorBinding, staged_solo_successor_key},
};

impl VeraModule {
    /// Close the membership epoch `completed` at its last block: replace the
    /// only validator when a staged nomination starts in the next epoch, freeze
    /// the roster of `completed + 3` and carry or publish the next committees.
    pub fn close_membership_epoch(&mut self, completed: u64, genesis_id: [u8; 32]) -> Result<()> {
        let overflow = || VeraError::State("membership epoch overflow".into());
        let next = completed.checked_add(1).ok_or_else(overflow)?;
        let frozen = completed.checked_add(3).ok_or_else(overflow)?;
        let pending = self.pending_solo_successor()?;
        let starting = pending
            .as_ref()
            .filter(|nomination| nomination.binding.scope.successor_epoch == next);
        let admitted = starting
            .map(|nomination| {
                let binding = &nomination.binding;
                self.replace_sole_validator(
                    &binding.scope.outgoing_identity,
                    &binding.destination_identity,
                )
                .map_err(registry_fault)
            })
            .transpose()?;
        let roster = match &pending {
            Some(nomination)
                if frozen == nomination.binding.scope.successor_epoch
                    || frozen.checked_sub(1) == Some(nomination.binding.scope.successor_epoch) =>
            {
                vec![nomination.binding.destination_identity]
            }
            _ => self.active_consensus_keys().map_err(registry_fault)?,
        };
        self.record_consensus_roster(frozen, &roster)?;
        if let (Some(nomination), Some((address, admission))) = (starting, admitted) {
            let mut digest = Sha256::new();
            digest.update(ADMISSIONS_DOMAIN);
            hash_admission(
                &mut digest,
                &nomination.binding.destination_identity,
                &address,
                admission,
            );
            let authority = ApprovedAuthority {
                directory_epoch: next,
                admissions_digest: digest.finalize().into(),
            };
            self.publish_solo_successor(genesis_id, &nomination.binding, &authority)?;
            self.store.delete(&staged_solo_successor_key(next));
        }
        if self.is_home()? {
            self.publish_home_committee(completed, genesis_id)
        } else {
            self.carry_mldsa65_committee(completed)
        }
    }

    /// Refuse a nomination unless the registry's only active member is the
    /// outgoing voter and the nominated device is no member yet.
    pub(in crate::vera) fn check_sole_validator(
        &self,
        outgoing: &[u8; 32],
        incoming: &[u8; 32],
    ) -> Result<()> {
        self.sole_validator(outgoing, incoming)
            .map(|_| ())
            .map_err(|error| match error {
                ValidatorRegistryError::Corrupt(reason) => VeraError::Corrupt(reason),
                error => invalid(error),
            })
    }

    /// Reserve the nomination's voter and transport keys for its device, so
    /// no other identity or purpose enrolls them while it waits.
    pub(in crate::vera) fn claim_solo_successor_keys(
        &mut self,
        binding: &SoloSuccessorBinding,
    ) -> Result<()> {
        for key in [&binding.voter_key, &binding.transport_key] {
            if self.has_command_public_key(key)? {
                return Err(invalid(
                    "a solo successor key must differ from every command key",
                ));
            }
        }
        for (purpose, key) in [
            (KeyPurpose::Finality, &binding.voter_key),
            (KeyPurpose::Transport, &binding.transport_key),
        ] {
            let mut assignment = [0; 33];
            assignment[0] = purpose.tag();
            assignment[1..].copy_from_slice(&binding.destination_identity);
            if !self.claim_mldsa65_key(key, &assignment)? {
                return Err(invalid("a solo successor key was enrolled before"));
            }
        }
        Ok(())
    }

    fn publish_solo_successor(
        &mut self,
        genesis_id: [u8; 32],
        binding: &SoloSuccessorBinding,
        authority: &ApprovedAuthority,
    ) -> Result<()> {
        let epoch = binding.scope.successor_epoch;
        let previous = epoch - 1;
        for (purpose, key) in [
            (KeyPurpose::Finality, binding.voter_key),
            (KeyPurpose::Transport, binding.transport_key),
        ] {
            let directory = purpose.directory();
            match (self.checkpoint_head(directory)?, purpose) {
                (Some(head), _) if head == previous => {}
                // A deployment without a transport directory keeps the
                // classical suite for its validator.
                (None, KeyPurpose::Transport) => continue,
                _ => {
                    return Err(VeraError::Corrupt(
                        "a solo successor's predecessor committee is not current".into(),
                    ));
                }
            }
            let checkpoint = PublishedCheckpoint {
                genesis_id,
                epoch,
                scheme: CommitteeScheme::MlDsa65,
                validators: vec![ValidatorKey {
                    identity: binding.destination_identity,
                    public_key: key,
                }],
            };
            checkpoint.validate()?;
            let encoded = borsh::to_vec(&checkpoint)
                .map_err(|error| VeraError::Corrupt(error.to_string()))?;
            self.store.put(&directory.successor_key(epoch), encoded);
            self.record_authority(epoch, authority, directory)?;
        }
        Ok(())
    }
}

fn registry_fault(error: ValidatorRegistryError) -> VeraError {
    VeraError::Corrupt(format!("solo successor registry: {error}"))
}

#[cfg(test)]
#[path = "solo_tests.rs"]
mod tests;
