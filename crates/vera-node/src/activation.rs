//! Validator signing and certificate verification for the authenticated checkpoint.

use std::{collections::BTreeMap, io::Read as _, path::Path, sync::Arc};

use alloy_primitives::B256;
use commonware_codec::{Copying, DecodeExt as _};
use commonware_consensus::{
    simplex::scheme::{either, ml_dsa as simplex_ml_dsa},
    types::Epoch,
};
use commonware_cryptography::{
    Hasher as _, Sha256, Signer as _,
    certificate::{Provider, Scoped},
    ml_dsa,
};
use commonware_utils::ordered::BiMap;
use parking_lot::RwLock;
use vera_domain::{Mldsa65Checkpoint, Mldsa65TransitionTrust, PublicKey};
use zeroize::Zeroizing;

#[cfg(test)]
use crate::provider::DynamicProvider;

type PublicSigningKey = ml_dsa::PublicKey<ml_dsa::MlDsa65>;
pub(crate) type PrivateSigningKey = ml_dsa::PrivateKey<ml_dsa::MlDsa65>;
pub(crate) type VotingScheme = simplex_ml_dsa::Scheme<PublicKey, ml_dsa::MlDsa65>;
#[cfg(test)]
pub(crate) type ArchiveProvider = either::Provider<DynamicProvider, Activation>;

#[derive(Debug, thiserror::Error)]
pub(crate) enum ActivationError {
    #[error("invalid ML-DSA validator directory")]
    Directory,
    #[error("epoch {0} has no authenticated ML-DSA committee")]
    UnknownEpoch(Epoch),
    #[error("the ML-DSA schedule conflicts with an installed committee")]
    ScheduleConflict,
    #[error("cannot read the ML-DSA validator seed")]
    ReadSeed(#[source] std::io::Error),
    #[error("the ML-DSA validator seed must contain exactly 32 bytes")]
    SeedLength,
    #[error("the local validator is missing from the ML-DSA checkpoint")]
    UnknownValidator,
    #[error("the local ML-DSA key differs from the certified validator key")]
    WrongKey,
}

#[derive(Clone, Debug)]
pub(crate) struct Activation(Arc<Schedule>);

#[derive(Debug)]
struct Schedule {
    first: Epoch,
    namespace: Vec<u8>,
    committees: RwLock<BTreeMap<Epoch, Committee>>,
}

#[derive(Debug)]
struct Committee {
    commitment: B256,
    directory: BiMap<PublicKey, PublicSigningKey>,
    verifier: Arc<VotingScheme>,
}

pub(crate) fn voter_key_id(public_key: &[u8]) -> B256 {
    B256::from(Sha256::hash(&[public_key]).0)
}

pub(crate) fn read_voter_seed(path: &Path) -> Result<Zeroizing<[u8; 32]>, ActivationError> {
    let mut file = vera_cli::open_private(path).map_err(ActivationError::ReadSeed)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    file.read_exact(seed.as_mut()).map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            ActivationError::SeedLength
        } else {
            ActivationError::ReadSeed(error)
        }
    })?;
    let mut trailing = Zeroizing::new([0u8; 1]);
    if file
        .read(trailing.as_mut())
        .map_err(ActivationError::ReadSeed)?
        != 0
    {
        return Err(ActivationError::SeedLength);
    }
    Ok(seed)
}

impl Activation {
    pub(crate) fn from_verified_schedule(
        trust: &Mldsa65TransitionTrust,
    ) -> Result<Self, ActivationError> {
        let first = trust
            .checkpoints()
            .next()
            .ok_or(ActivationError::Directory)?;
        let activation = Self(Arc::new(Schedule {
            first: Epoch::new(first.epoch),
            namespace: first.simplex_namespace(),
            committees: RwLock::new(BTreeMap::new()),
        }));
        activation.extend_verified_schedule(trust)?;
        Ok(activation)
    }

    /// Install a verified extension without changing the committees already in use.
    pub(crate) fn extend_verified_schedule(
        &self,
        trust: &Mldsa65TransitionTrust,
    ) -> Result<(), ActivationError> {
        if Epoch::new(trust.activation_epoch()) != self.0.first {
            return Err(ActivationError::ScheduleConflict);
        }
        let mut committees = self.0.committees.write();
        let mut checkpoints = trust.checkpoints();
        for (&epoch, committee) in committees.iter() {
            let checkpoint = checkpoints
                .next()
                .ok_or(ActivationError::ScheduleConflict)?;
            if checkpoint.epoch != epoch.get() || checkpoint.commitment() != committee.commitment {
                return Err(ActivationError::ScheduleConflict);
            }
        }
        let mut next = committees
            .last_key_value()
            .map_or(Some(self.0.first.get()), |(epoch, _)| {
                epoch.get().checked_add(1)
            });
        let mut extension = Vec::new();
        for checkpoint in checkpoints {
            if next != Some(checkpoint.epoch) || checkpoint.simplex_namespace() != self.0.namespace
            {
                return Err(ActivationError::ScheduleConflict);
            }
            extension.push((
                Epoch::new(checkpoint.epoch),
                Committee::from_checkpoint(checkpoint, &self.0.namespace)?,
            ));
            next = checkpoint.epoch.checked_add(1);
        }
        committees.extend(extension);
        Ok(())
    }

    pub(crate) fn voter_key_id(&self, epoch: Epoch, identity: &PublicKey) -> Option<String> {
        let committees = self.0.committees.read();
        let key = committees.get(&epoch)?.directory.get_value(identity)?;
        Some(hex::encode(voter_key_id(key.as_ref())))
    }

    pub(crate) fn verifier_for_engine(&self, epoch: Epoch) -> Option<Arc<VotingScheme>> {
        self.0
            .committees
            .read()
            .get(&epoch)
            .map(|committee| committee.verifier.clone())
    }

    pub(crate) fn load_voter(
        &self,
        epoch: Epoch,
        identity: &PublicKey,
        path: &Path,
    ) -> Result<VotingScheme, ActivationError> {
        let seed = read_voter_seed(path)?;
        let key = PrivateSigningKey::decode(Copying(seed.as_ref()))
            .map_err(|_| ActivationError::SeedLength)?;
        self.voter(epoch, identity, key)
    }

    pub(crate) fn voter(
        &self,
        epoch: Epoch,
        identity: &PublicKey,
        key: PrivateSigningKey,
    ) -> Result<VotingScheme, ActivationError> {
        let committees = self.0.committees.read();
        let committee = committees
            .get(&epoch)
            .ok_or(ActivationError::UnknownEpoch(epoch))?;
        let expected = committee
            .directory
            .get_value(identity)
            .ok_or(ActivationError::UnknownValidator)?;
        if expected != &key.public_key() {
            return Err(ActivationError::WrongKey);
        }
        // The upstream signer selects the identity by signing key. Check the explicit
        // local binding first so a misplaced key cannot vote for another validator.
        VotingScheme::signer(&self.0.namespace, committee.directory.clone(), key)
            .ok_or(ActivationError::WrongKey)
    }

    #[cfg(test)]
    pub(crate) fn archive_provider(&self, historical: DynamicProvider) -> ArchiveProvider {
        either::Provider::new(self.clone(), historical, self.clone())
    }
}

impl either::Selector for Activation {
    fn side(&self, epoch: Epoch) -> Option<either::Side> {
        if epoch < self.0.first {
            Some(either::Side::Left)
        } else {
            self.0
                .committees
                .read()
                .contains_key(&epoch)
                .then_some(either::Side::Right)
        }
    }
}

impl Provider for Activation {
    type Scope = Epoch;
    type Scheme = VotingScheme;

    fn scoped(&self, epoch: Epoch) -> Option<Scoped<VotingScheme>> {
        self.0
            .committees
            .read()
            .get(&epoch)
            .map(|committee| Scoped::verifier(committee.verifier.clone()))
    }
}

impl Committee {
    fn from_checkpoint(
        checkpoint: &Mldsa65Checkpoint,
        namespace: &[u8],
    ) -> Result<Self, ActivationError> {
        // Each epoch's engine runs on the scheme its checkpoint names; this
        // build runs ML-DSA-65 only.
        let vera_domain::CommitteeScheme::MlDsa65 = checkpoint.scheme;
        let bindings = checkpoint
            .validators
            .iter()
            .map(|(identity, key)| {
                PublicSigningKey::decode(Copying(key)).map(|key| (identity.clone(), key))
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ActivationError::Directory)?;
        let directory: BiMap<_, _> = bindings
            .try_into()
            .map_err(|_| ActivationError::Directory)?;
        let verifier = Arc::new(VotingScheme::verifier(namespace, directory.clone()));
        Ok(Self {
            commitment: checkpoint.commitment(),
            directory,
            verifier,
        })
    }
}
