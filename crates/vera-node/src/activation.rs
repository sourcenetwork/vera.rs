//! Validator signing and certificate verification for the authenticated checkpoint.

use std::{collections::BTreeMap, io::Read as _, path::Path, sync::Arc};

use alloy_primitives::B256;
use commonware_codec::{Copying, DecodeExt as _};
use commonware_consensus::{simplex::scheme::ml_dsa as simplex_ml_dsa, types::Epoch};
use commonware_cryptography::{
    Hasher as _, Sha256, Signer as _,
    certificate::{Provider, Scoped, Verifier},
};
use commonware_cryptography_ml_dsa as ml_dsa;
use commonware_utils::ordered::BiMap;
use parking_lot::RwLock;
use vera_domain::{Mldsa65Checkpoint, Mldsa65TransitionTrust, PublicKey};
use zeroize::Zeroizing;

use crate::home_scheme::{HomeScheme, HomeSchemeError, RemovedDevices};
use crate::multi::Schedule as EraSchedule;
#[cfg(test)]
use crate::provider::DynamicProvider;

type PublicSigningKey = ml_dsa::PublicKey<ml_dsa::MlDsa65>;
pub(crate) type PrivateSigningKey = ml_dsa::PrivateKey<ml_dsa::MlDsa65>;
pub(crate) type VotingScheme = simplex_ml_dsa::Scheme<PublicKey, ml_dsa::MlDsa65>;
/// The scheme of one post-quantum epoch: a committee's, or a home's.
pub(crate) mod epoch_multi {
    use super::{HomeScheme, VotingScheme};
    pub(crate) use crate::multi::{Certificate, Config, Era};
    pub(crate) type Scheme = crate::multi::Scheme<VotingScheme, HomeScheme>;
}
pub(crate) use epoch_multi::Scheme as EpochScheme;
#[cfg(test)]
pub(crate) type ArchiveProvider =
    crate::runtime_scheme::runtime_multi::Provider<DynamicProvider, Activation>;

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
    #[error("invalid home committee: {0}")]
    Home(#[from] HomeSchemeError),
}

#[derive(Clone, Debug)]
pub(crate) struct Activation(Arc<Schedule>);

#[derive(Debug)]
struct Schedule {
    first: Epoch,
    namespace: Vec<u8>,
    committees: RwLock<BTreeMap<Epoch, Committee>>,
    removed: RemovedDevices,
}

#[derive(Debug)]
struct Committee {
    commitment: B256,
    directory: BiMap<PublicKey, PublicSigningKey>,
    home: Option<Arc<[(PublicKey, PublicSigningKey)]>>,
    verifier: Arc<EpochScheme>,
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
    #[cfg(test)]
    pub(crate) fn from_verified_schedule(
        trust: &Mldsa65TransitionTrust,
    ) -> Result<Self, ActivationError> {
        Self::with_removed(trust, RemovedDevices::default())
    }

    /// As [`Self::from_verified_schedule`], refusing the devices in `removed`.
    pub(crate) fn with_removed(
        trust: &Mldsa65TransitionTrust,
        removed: RemovedDevices,
    ) -> Result<Self, ActivationError> {
        let first = trust
            .checkpoints()
            .next()
            .ok_or(ActivationError::Directory)?;
        let activation = Self(Arc::new(Schedule {
            first: Epoch::new(first.epoch),
            namespace: first.simplex_namespace(),
            committees: RwLock::new(BTreeMap::new()),
            removed,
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
                Committee::from_checkpoint(checkpoint, &self.0.namespace, &self.0.removed)?,
            ));
            next = checkpoint.epoch.checked_add(1);
        }
        committees.extend(extension);
        Ok(())
    }

    pub(crate) fn witness_key(
        &self,
        epoch: Epoch,
        identity: &PublicKey,
    ) -> Option<(B256, u32, B256)> {
        let committees = self.0.committees.read();
        let committee = committees.get(&epoch)?;
        let index = committee
            .directory
            .keys()
            .iter()
            .position(|v| v == identity)?;
        let key = committee.directory.get_value(identity)?;
        Some((
            committee.commitment,
            index.try_into().ok()?,
            voter_key_id(key.as_ref()),
        ))
    }

    pub(crate) fn voter_key_id(&self, epoch: Epoch, identity: &PublicKey) -> Option<String> {
        let committees = self.0.committees.read();
        let key = committees.get(&epoch)?.directory.get_value(identity)?;
        Some(hex::encode(voter_key_id(key.as_ref())))
    }

    pub(crate) fn verifier_for_engine(&self, epoch: Epoch) -> Option<Arc<EpochScheme>> {
        self.0
            .committees
            .read()
            .get(&epoch)
            .map(|committee| committee.verifier.clone())
    }

    /// A home epoch's scheme on a node that knows the term's holder: it
    /// accepts `holder`'s key alone, and no key when the epoch's committee
    /// does not list the holder. `None` for a committee's epoch.
    pub(crate) fn holder_verifier(
        &self,
        epoch: Epoch,
        holder: &PublicKey,
        floor: Option<bytes::Bytes>,
    ) -> Option<Arc<EpochScheme>> {
        let committees = self.0.committees.read();
        let voters = committees.get(&epoch)?.home.clone()?;
        let (namespace, removed) = (&self.0.namespace, self.0.removed.clone());
        HomeScheme::holder(namespace, voters.clone(), holder, removed.clone())
            .or_else(|_| HomeScheme::closed(namespace, voters, removed))
            .ok()
            .map(|scheme| Arc::new(EpochScheme::Right(Arc::new(scheme.with_floor(floor)))))
    }

    /// The device a home epoch's committee lists at `index`.
    pub(crate) fn home_voter(&self, epoch: Epoch, index: u8) -> Option<PublicKey> {
        let committees = self.0.committees.read();
        committees
            .get(&epoch)?
            .home
            .as_ref()?
            .get(usize::from(index))
            .map(|(identity, _)| identity.clone())
    }

    /// Whether `epoch` is a home's: one voter, any listed device key.
    pub(crate) fn is_home(&self, epoch: Epoch) -> Option<bool> {
        self.0
            .committees
            .read()
            .get(&epoch)
            .map(|committee| committee.home.is_some())
    }

    pub(crate) fn load_voter(
        &self,
        epoch: Epoch,
        identity: &PublicKey,
        path: &Path,
    ) -> Result<EpochScheme, ActivationError> {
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
    ) -> Result<EpochScheme, ActivationError> {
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
        if let Some(voters) = &committee.home {
            let scheme = HomeScheme::signer(
                &self.0.namespace,
                voters.clone(),
                identity,
                key,
                self.0.removed.clone(),
            )?;
            return Ok(EpochScheme::Right(Arc::new(scheme)));
        }
        // The upstream signer selects the identity by signing key. Check the explicit
        // local binding first so a misplaced key cannot vote for another validator.
        VotingScheme::signer(&self.0.namespace, committee.directory.clone(), key)
            .map(|scheme| EpochScheme::Left(Arc::new(scheme)))
            .ok_or(ActivationError::WrongKey)
    }

    #[cfg(test)]
    pub(crate) fn archive_provider(&self, historical: DynamicProvider) -> ArchiveProvider {
        let active = self.clone();
        crate::runtime_scheme::runtime_multi::Provider::new(
            EraSchedule::with_resolver(move |epoch| {
                use crate::runtime_scheme::runtime_multi::Era;
                if epoch < active.0.first {
                    Some(Era::Left)
                } else {
                    active.is_home(epoch).map(|_| Era::Right)
                }
            }),
            historical,
            self.clone(),
        )
    }
}

impl crate::multi::History for Activation {
    fn historical(&self, epoch: Epoch) -> Option<Arc<EpochScheme>> {
        self.0
            .committees
            .read()
            .get(&epoch)
            .map(|committee| committee.verifier.clone())
    }
}
impl Provider for Activation {
    type Scope = Epoch;
    type Verifier = EpochScheme;

    fn scoped(&self, epoch: Epoch) -> Option<Scoped<EpochScheme>> {
        crate::multi::History::historical(self, epoch).map(Scoped::verifier)
    }

    fn certificate_codec_config_unbounded(&self) -> EpochCertificateConfig {
        let active = self.clone();
        epoch_codec(move |epoch| active.is_home(epoch))
    }
}

pub(crate) type EpochCertificateConfig =
    <<EpochScheme as Verifier>::Certificate as commonware_codec::Read>::Cfg;

pub(crate) fn epoch_codec(
    is_home: impl Fn(Epoch) -> Option<bool> + Send + Sync + 'static,
) -> EpochCertificateConfig {
    epoch_multi::Config::Select(
        EraSchedule::with_resolver(move |epoch| {
            is_home(epoch).map(|home| {
                if home {
                    epoch_multi::Era::Right
                } else {
                    epoch_multi::Era::Left
                }
            })
        }),
        VotingScheme::certificate_codec_config_unbounded(),
        (),
    )
}

impl Committee {
    fn from_checkpoint(
        checkpoint: &Mldsa65Checkpoint,
        namespace: &[u8],
        removed: &RemovedDevices,
    ) -> Result<Self, ActivationError> {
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
        // Each epoch's engine runs on the scheme its checkpoint names.
        let (home, verifier) = match checkpoint.scheme {
            vera_domain::CommitteeScheme::MlDsa65 => (
                None,
                EpochScheme::Left(Arc::new(VotingScheme::verifier(
                    namespace,
                    directory.clone(),
                ))),
            ),
            vera_domain::CommitteeScheme::HomeMlDsa65 => {
                let voters: Arc<[_]> = directory
                    .keys()
                    .iter()
                    .zip(directory.values().iter())
                    .map(|(identity, key)| (identity.clone(), key.clone()))
                    .collect();
                let scheme =
                    HomeScheme::verifier(namespace, voters.clone(), None, removed.clone())?;
                (Some(voters), EpochScheme::Right(Arc::new(scheme)))
            }
        };
        Ok(Self {
            commitment: checkpoint.commitment(),
            directory,
            home,
            verifier: Arc::new(verifier),
        })
    }
}
