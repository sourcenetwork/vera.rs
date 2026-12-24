use std::{path::PathBuf, sync::Arc};

use crate::multi::Schedule;
use commonware_consensus::types::Epoch;
use commonware_cryptography::certificate::{Provider, Scoped};
use tokio::sync::watch;
use vera_domain::{Mldsa65TransitionTrust, PublicKey};

use crate::{
    activation::{Activation, ActivationError, EpochCertificateConfig, EpochScheme, epoch_codec},
    home_scheme::RemovedDevices,
    provider::{ConsensusProvider, DynamicProvider},
};

pub(crate) mod runtime_multi {
    use super::EpochScheme;
    #[cfg(test)]
    pub(crate) use crate::multi::Config;
    pub(crate) use crate::multi::{Certificate, Era, Provider};
    use vera_app::ConsensusScheme;
    pub(crate) type Scheme = crate::multi::Scheme<ConsensusScheme, EpochScheme>;
}
pub(crate) use runtime_multi::Scheme as RuntimeScheme;
pub(crate) type RuntimeCertificateConfig =
    <<RuntimeScheme as commonware_cryptography::certificate::Verifier>::Certificate as commonware_codec::Read>::Cfg;

#[derive(Clone, Debug)]
pub(crate) struct RuntimeSchedule {
    activation: Option<Epoch>,
    schedule: Arc<watch::Sender<Option<Activation>>>,
    voter: Option<(PublicKey, PathBuf)>,
    removed: RemovedDevices,
    /// The device that holds the newest term this node knows: the only
    /// device whose votes and finalizations a home's node accepts.
    holder: Arc<parking_lot::RwLock<Option<Held>>>,
    /// The encoded proposal of the finalized block consensus starts on,
    /// whose finalization any listed device may have signed.
    floor: Arc<parking_lot::RwLock<Option<bytes::Bytes>>>,
}

/// The holder of the newest term a home's node knows, and where the term
/// starts.
#[derive(Clone, Debug)]
struct Held {
    holder: PublicKey,
    /// The last epoch that may hold a block the node still needs from an
    /// earlier term: the epoch of the term's cut while the node's newest
    /// block is below the cut. `None` once the node is at the cut or above.
    earlier_through: Option<Epoch>,
}

impl RuntimeSchedule {
    pub(crate) fn new(activation: Option<Epoch>, voter: Option<(PublicKey, PathBuf)>) -> Self {
        let (schedule, _) = watch::channel(None);
        Self {
            activation,
            schedule: Arc::new(schedule),
            voter,
            removed: RemovedDevices::default(),
            holder: Arc::default(),
            floor: Arc::default(),
        }
    }

    /// Accept a home's votes from `holder` alone in the engines started from
    /// here on: the device that holds the newest term this node knows.
    ///
    /// Finalizations marshal takes from peers are held to the same rule
    /// ([`Provider::scoped`]), except in the epochs through `earlier_through`:
    /// a node whose newest block is below the term's cut still fetches blocks
    /// that earlier holders finalized there, and its sink checks their
    /// signers against each block's term.
    pub(crate) fn hold_term(&self, holder: PublicKey, earlier_through: Option<Epoch>) {
        *self.holder.write() = Some(Held {
            holder,
            earlier_through,
        });
    }

    /// Accept the finalization of `proposal`, the block consensus starts
    /// on, whichever listed device signed it.
    pub(crate) fn admit_floor(&self, proposal: bytes::Bytes) {
        *self.floor.write() = Some(proposal);
    }

    /// Devices whose removal this node executed: no home epoch accepts their keys.
    pub(crate) fn removed(&self) -> RemovedDevices {
        self.removed.clone()
    }

    pub(crate) fn install(&self, trust: &Mldsa65TransitionTrust) -> Result<(), ActivationError> {
        if self.activation != Some(Epoch::new(trust.activation_epoch())) {
            return Err(ActivationError::ScheduleConflict);
        }
        let mut result = Ok(());
        self.schedule.send_if_modified(|slot| {
            result = match slot {
                Some(installed) => installed.extend_verified_schedule(trust),
                None => Activation::with_removed(trust, self.removed.clone()).map(|activation| {
                    *slot = Some(activation);
                }),
            };
            result.is_ok()
        });
        result
    }

    pub(crate) fn archive(
        &self,
        history: DynamicProvider,
    ) -> runtime_multi::Provider<DynamicProvider, Self> {
        runtime_multi::Provider::new(self.era_schedule(), history, self.clone())
    }

    /// A bootstrap probe also verifies past epoch boundaries. Those may be
    /// signed by an earlier holder. The caller checks the selected floor's
    /// term separately before using it for recovery.
    pub(crate) fn probe_archive(
        &self,
        history: DynamicProvider,
    ) -> runtime_multi::Provider<DynamicProvider, Self> {
        let probe = Self {
            holder: Arc::default(),
            ..self.clone()
        };
        probe.archive(history)
    }

    pub(crate) fn consensus(
        &self,
        classic: ConsensusProvider,
    ) -> runtime_multi::Provider<ConsensusProvider, Self> {
        runtime_multi::Provider::new(self.era_schedule(), classic, self.clone())
    }

    /// The device that signed `certificate`, a home epoch's: listed in the
    /// epoch's committee and not removed. `None` for any other certificate.
    pub(crate) fn home_signer(
        &self,
        epoch: Epoch,
        certificate: &<RuntimeScheme as commonware_cryptography::certificate::Verifier>::Certificate,
    ) -> Option<PublicKey> {
        let runtime_multi::Certificate::Right(crate::activation::epoch_multi::Certificate::Right(
            signed,
        )) = certificate
        else {
            return None;
        };
        let device = self
            .schedule
            .borrow()
            .as_ref()?
            .home_voter(epoch, signed.device)?;
        (!self.removed.contains(&device)).then_some(device)
    }

    pub(crate) fn witness(
        &self,
        epoch: Epoch,
        challenge: vera_domain::head_witness::HeadChallenge,
    ) -> Option<(u32, alloy_primitives::Bytes)> {
        let (identity, directory) = self.voter.as_ref()?;
        if self.removed.contains(identity)
            || self
                .holder
                .read()
                .as_ref()
                .is_some_and(|held| &held.holder != identity)
        {
            return None;
        }
        let (commitment, index, key_id) = self
            .schedule
            .borrow()
            .as_ref()?
            .witness_key(epoch, identity)?;
        let seed = crate::activation::read_voter_seed(
            &directory.join(format!("{}.seed", hex::encode(key_id))),
        )
        .ok()?;
        let key = vera_crypto::mldsa65::SigningKey::from_seed(&seed);
        if crate::activation::voter_key_id(&key.public_key()) != key_id {
            return None;
        }
        let signature = key
            .sign(
                challenge.digest(commitment).as_slice(),
                &mut rand::rngs::SysRng,
            )
            .ok()?;
        Some((index, alloy_primitives::Bytes::copy_from_slice(&signature)))
    }

    pub(crate) fn is_post_quantum(&self, epoch: Epoch) -> bool {
        self.activation
            .is_some_and(|activation| epoch >= activation)
    }

    pub(crate) async fn wait_for_epoch(&self, epoch: Epoch) {
        self.schedule
            .subscribe()
            .wait_for(|plan| {
                plan.as_ref()
                    .is_some_and(|plan| plan.scoped(epoch).is_some())
            })
            .await
            .expect("runtime schedule is held by the consensus registrar");
    }
}

impl RuntimeSchedule {
    fn era_schedule(&self) -> Schedule<runtime_multi::Era> {
        let runtime = self.clone();
        Schedule::with_resolver(move |epoch| {
            if runtime.is_post_quantum(epoch) {
                runtime
                    .schedule
                    .borrow()
                    .as_ref()?
                    .is_home(epoch)
                    .map(|_| runtime_multi::Era::Right)
            } else {
                Some(runtime_multi::Era::Left)
            }
        })
    }
}

impl crate::multi::History for RuntimeSchedule {
    fn historical(&self, epoch: Epoch) -> Option<Arc<EpochScheme>> {
        let schedule = self.schedule.borrow().as_ref()?.clone();
        if let Some(held) = self.holder.read().as_ref()
            && held.earlier_through.is_none_or(|earlier| epoch > earlier)
            && let Some(gated) =
                schedule.holder_verifier(epoch, &held.holder, self.floor.read().clone())
        {
            return Some(gated);
        }
        schedule.historical(epoch)
    }
}

impl Provider for RuntimeSchedule {
    type Scope = Epoch;
    type Verifier = EpochScheme;

    fn certificate_codec_config_unbounded(&self) -> EpochCertificateConfig {
        let schedule = self.schedule.clone();
        epoch_codec(move |epoch| schedule.borrow().as_ref()?.is_home(epoch))
    }

    fn scoped(&self, epoch: Epoch) -> Option<Scoped<Self::Verifier>> {
        crate::multi::History::historical(self, epoch).map(Scoped::verifier)
    }

    fn verifier(&self, epoch: Epoch) -> Option<Arc<Self::Verifier>> {
        let schedule = self.schedule.borrow().as_ref()?.clone();
        if let Some((identity, directory)) = &self.voter
            && let Some(key_id) = schedule.voter_key_id(epoch, identity)
        {
            let file = directory.join(format!("{key_id}.seed"));
            match schedule.load_voter(epoch, identity, &file) {
                Ok(EpochScheme::Right(home)) => {
                    let floor = self.floor.read().clone();
                    return Some(Arc::new(EpochScheme::Right(Arc::new(
                        (*home).clone().with_floor(floor),
                    ))));
                }
                Ok(key) => return Some(Arc::new(key)),
                Err(error) => {
                    tracing::error!(%epoch, %error, "cannot install the certified ML-DSA signer");
                    return None;
                }
            }
        }
        if let Some(held) = self.holder.read().as_ref()
            && let Some(gated) =
                schedule.holder_verifier(epoch, &held.holder, self.floor.read().clone())
        {
            return Some(gated);
        }
        schedule.verifier_for_engine(epoch)
    }
}
