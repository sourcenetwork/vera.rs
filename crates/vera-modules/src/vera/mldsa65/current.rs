//! Exact-epoch lookup of the executing ML-DSA finality identity.

use super::{
    ApprovedAuthority, Directory, KeyPurpose, MAX_VALIDATORS, PublishedCheckpoint, Result,
    VeraError, VeraModule,
};

impl VeraModule {
    /// Resolve the sole ML-DSA finality identity for the executing epoch.
    ///
    /// Uses the exact record in finalized execution state. Legacy continuity
    /// may use the executing epoch's frozen roster, which is retained during
    /// that epoch. This accessor does not reconstruct pruned historical rosters.
    pub fn current_solo_mldsa65_identity(
        &self,
        genesis_id: [u8; 32],
        epoch: u64,
    ) -> Result<Option<[u8; 32]>> {
        // A home's committee lists its devices and has no sole identity.
        if self.is_home()? {
            return Ok(None);
        }
        let directory = KeyPurpose::Finality.directory();
        let head = self.checkpoint_head(directory)?;
        let Some(bytes) = self.store.get_ref(directory.initial) else {
            if head.is_some() {
                return Err(VeraError::Corrupt(
                    "missing ML-DSA activation checkpoint".into(),
                ));
            }
            return Ok(None);
        };
        let initial = checkpoint_in_deployment(bytes, genesis_id)?;
        let head = head
            .filter(|&head| head >= initial.epoch)
            .ok_or_else(|| VeraError::Corrupt("invalid ML-DSA finality head".into()))?;
        if epoch < initial.epoch || epoch > head {
            return Ok(None);
        }
        if epoch == initial.epoch {
            return sole_identity(
                initial
                    .validators
                    .iter()
                    .map(|validator| &validator.identity),
            );
        }
        let bytes = self
            .store
            .get_ref(&directory.successor_key(epoch))
            .ok_or_else(|| VeraError::Corrupt("missing ML-DSA finality successor".into()))?;
        if bytes.len() != 32 {
            let checkpoint = checkpoint_in_deployment(bytes, genesis_id)?;
            if checkpoint.epoch != epoch {
                return Err(VeraError::Corrupt(
                    "ML-DSA finality successor has the wrong epoch".into(),
                ));
            }
            return sole_identity(
                checkpoint
                    .validators
                    .iter()
                    .map(|validator| &validator.identity),
            );
        }
        let source = self.finality_continuity_source(directory, initial.epoch, head, epoch)?;
        let mut checkpoint = if source == initial.epoch {
            initial
        } else {
            let bytes = self
                .store
                .get_ref(&directory.successor_key(source))
                .ok_or_else(|| VeraError::Corrupt("missing ML-DSA continuity source".into()))?;
            let record = checkpoint_in_deployment(bytes, genesis_id)?;
            if record.epoch != source {
                return Err(VeraError::Corrupt(
                    "ML-DSA continuity source has the wrong epoch".into(),
                ));
            }
            record
        };
        if source > epoch {
            // Legacy carry compares the selected directory's identities to the
            // exact frozen roster before writing a digest. This invariant still
            // holds if a future publication has replaced the authority pointer.
            let roster = self.consensus_roster(epoch).ok_or_else(|| {
                VeraError::Corrupt("legacy ML-DSA continuity has no frozen roster".into())
            })?;
            let (identities, trailing) = roster.as_chunks::<32>();
            if !trailing.is_empty() || bytes == [0u8; 32].as_slice() {
                return Err(VeraError::Corrupt(
                    "invalid legacy ML-DSA continuity".into(),
                ));
            }
            return sole_identity(identities.iter());
        }
        checkpoint.epoch = epoch;
        if checkpoint.digest(directory)?.as_slice() != bytes {
            return Err(VeraError::Corrupt(
                "ML-DSA continuity digest differs from its source".into(),
            ));
        }
        sole_identity(
            checkpoint
                .validators
                .iter()
                .map(|validator| &validator.identity),
        )
    }

    fn finality_continuity_source(
        &self,
        directory: Directory,
        initial: u64,
        head: u64,
        epoch: u64,
    ) -> Result<u64> {
        let authority: ApprovedAuthority = self
            .store
            .get_ref(directory.authority)
            .and_then(|bytes| borsh::from_slice(bytes).ok())
            .filter(|authority: &ApprovedAuthority| {
                (initial..=head).contains(&authority.directory_epoch)
                    && authority.directory_epoch != epoch
            })
            .ok_or_else(|| VeraError::Corrupt("invalid ML-DSA continuity authority".into()))?;
        Ok(authority.directory_epoch)
    }
}

fn checkpoint_in_deployment(bytes: &[u8], genesis_id: [u8; 32]) -> Result<PublishedCheckpoint> {
    let checkpoint = PublishedCheckpoint::decode(bytes)
        .map_err(|error| VeraError::Corrupt(error.to_string()))?;
    if checkpoint.genesis_id != genesis_id || checkpoint.epoch == 0 {
        return Err(VeraError::Corrupt(
            "invalid ML-DSA finality deployment or epoch".into(),
        ));
    }
    Ok(checkpoint)
}

fn sole_identity<'a>(
    identities: impl ExactSizeIterator<Item = &'a [u8; 32]> + Clone,
) -> Result<Option<[u8; 32]>> {
    if !(1..=MAX_VALIDATORS).contains(&identities.len())
        || !identities
            .clone()
            .zip(identities.clone().skip(1))
            .all(|(previous, next)| previous < next)
    {
        return Err(VeraError::Corrupt("invalid ML-DSA finality roster".into()));
    }
    let sole = if identities.len() == 1 {
        identities.clone().next().copied()
    } else {
        None
    };
    for identity in identities {
        vera_crypto::actor::ed25519_did(identity)
            .map_err(|error| VeraError::Corrupt(error.to_string()))?;
    }
    Ok(sole)
}

#[cfg(test)]
#[path = "current_tests.rs"]
mod tests;
