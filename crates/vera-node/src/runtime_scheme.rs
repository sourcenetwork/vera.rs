use std::{path::PathBuf, sync::Arc};

use commonware_consensus::{simplex::scheme::either, types::Epoch};
use commonware_cryptography::certificate::{Provider, Scoped};
use tokio::sync::watch;
use vera_domain::{Mldsa65TransitionTrust, PublicKey};

use crate::{
    activation::{Activation, ActivationError, EpochCertificateConfig, EpochScheme, VotingScheme},
    home_scheme::RemovedDevices,
    provider::{ConsensusProvider, DynamicProvider},
};

pub(crate) type RuntimeScheme = either::Scheme<vera_app::ConsensusScheme, EpochScheme>;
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
    ) -> either::Provider<DynamicProvider, Self> {
        either::Provider::new(self.clone(), history, self.clone())
    }

    /// A bootstrap probe also verifies past epoch boundaries. Those may be
    /// signed by an earlier holder. The caller checks the selected floor's
    /// term separately before using it for recovery.
    pub(crate) fn probe_archive(
        &self,
        history: DynamicProvider,
    ) -> either::Provider<DynamicProvider, Self> {
        let probe = Self {
            holder: Arc::default(),
            ..self.clone()
        };
        probe.archive(history)
    }

    pub(crate) fn consensus(
        &self,
        classic: ConsensusProvider,
    ) -> either::Provider<ConsensusProvider, Self> {
        either::Provider::new(self.clone(), classic, self.clone())
    }

    /// The device that signed `certificate`, a home epoch's: listed in the
    /// epoch's committee and not removed. `None` for any other certificate.
    pub(crate) fn home_signer(
        &self,
        epoch: Epoch,
        certificate: &<RuntimeScheme as commonware_cryptography::certificate::Verifier>::Certificate,
    ) -> Option<PublicKey> {
        let either::Certificate::Right(either::Certificate::Right(signed)) = certificate else {
            return None;
        };
        let device = self
            .schedule
            .borrow()
            .as_ref()?
            .home_voter(epoch, signed.device)?;
        (!self.removed.contains(&device)).then_some(device)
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

impl either::Selector for RuntimeSchedule {
    fn side(&self, epoch: Epoch) -> Option<either::Side> {
        if self.is_post_quantum(epoch) {
            self.scoped(epoch).map(|_| either::Side::Right)
        } else {
            Some(either::Side::Left)
        }
    }
}

/// Names, per post-quantum epoch, whether a committee or a home signs it.
#[derive(Debug)]
struct EpochKinds(RuntimeSchedule);

impl either::Selector for EpochKinds {
    fn side(&self, epoch: Epoch) -> Option<either::Side> {
        let home = self.0.schedule.borrow().as_ref()?.is_home(epoch)?;
        Some(if home {
            either::Side::Right
        } else {
            either::Side::Left
        })
    }
}

impl Provider for RuntimeSchedule {
    type Scope = Epoch;
    type Scheme = EpochScheme;

    fn certificate_codec_config_unbounded(&self) -> EpochCertificateConfig {
        either::Config::Select {
            selector: Arc::new(EpochKinds(self.clone())),
            left: <VotingScheme as commonware_cryptography::certificate::Verifier>::certificate_codec_config_unbounded(),
            right: (),
        }
    }

    fn scoped(&self, epoch: Epoch) -> Option<Scoped<Self::Scheme>> {
        let schedule = self.schedule.borrow().as_ref()?.clone();
        if let Some(held) = self.holder.read().as_ref()
            && held.earlier_through.is_none_or(|earlier| epoch > earlier)
            && let Some(gated) =
                schedule.holder_verifier(epoch, &held.holder, self.floor.read().clone())
        {
            return Some(Scoped::verifier(gated));
        }
        schedule.scoped(epoch)
    }

    fn scheme(&self, epoch: Epoch) -> Option<Arc<Self::Scheme>> {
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
