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
    retirement: Arc<watch::Sender<Option<Retirement>>>,
    removed: RemovedDevices,
    engine: bool,
}

#[derive(Clone, Copy, Debug)]
struct Retirement {
    epoch: Epoch,
    cut: vera_domain::TermCut,
    term: u64,
    complete: bool,
}

impl RuntimeSchedule {
    pub(crate) fn new(activation: Option<Epoch>, voter: Option<(PublicKey, PathBuf)>) -> Self {
        let (schedule, _) = watch::channel(None);
        let (retirement, _) = watch::channel(None);
        Self {
            activation,
            schedule: Arc::new(schedule),
            voter,
            retirement: Arc::new(retirement),
            removed: RemovedDevices::default(),
            engine: false,
        }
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

    pub(crate) fn consensus(
        &self,
        classic: ConsensusProvider,
    ) -> either::Provider<ConsensusProvider, Self> {
        either::Provider::new(self.clone(), classic, self.for_engine())
    }

    /// The schedule as the orchestrator reads it when it starts an epoch's engine.
    ///
    /// The orchestrator enters an epoch once registration has opened its gate and
    /// panics without a scheme. A retirement fenced at the boundary can land after
    /// the gate opened, so past the retirement the engine gets the committee's
    /// verifier: the retiring voter never signs there, and marshal, which reads
    /// the schedule through [`Self::archive`], still verifies nothing past the cut.
    fn for_engine(&self) -> Self {
        Self {
            engine: true,
            ..self.clone()
        }
    }

    /// First epoch with ML-DSA finality, when the node holds a pin.
    pub(crate) const fn activation(&self) -> Option<Epoch> {
        self.activation
    }

    pub(crate) fn is_post_quantum(&self, epoch: Epoch) -> bool {
        self.activation
            .is_some_and(|activation| epoch >= activation)
    }

    pub(crate) fn voter_identity(&self) -> Option<&PublicKey> {
        self.voter.as_ref().map(|(identity, _)| identity)
    }

    pub(crate) fn retirement_cut(&self) -> Option<(Epoch, vera_domain::TermCut)> {
        self.retirement
            .borrow()
            .map(|state| (state.epoch, state.cut))
    }

    pub(crate) fn fence_retirement(&self, epoch: Epoch, cut: vera_domain::TermCut, term: u64) {
        self.retirement.send_replace(Some(Retirement {
            epoch,
            cut,
            term,
            complete: false,
        }));
    }

    pub(crate) fn retire_at(&self, block: &vera_domain::Block) {
        self.retirement.send_if_modified(|value| match value {
            Some(state) if state.cut.height == block.height && state.cut.block == block.id().0 => {
                state.complete = true;
                true
            }
            _ => false,
        });
    }

    pub(crate) async fn retired(&self) -> crate::TermRefusal {
        let mut receiver = self.retirement.subscribe();
        let ready = receiver
            .wait_for(|state| state.is_some_and(|state| state.complete))
            .await
            .expect("retirement sender is held by the runtime");
        let state = ready.expect("the retirement gate is complete");
        crate::TermRefusal::PlannedVoterRetirement {
            term: state.term,
            cut: state.cut,
            epoch: state.epoch.get(),
        }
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
        if self
            .retirement
            .borrow()
            .is_some_and(|state| epoch >= state.epoch)
        {
            std::future::pending::<()>().await;
        }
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
        self.schedule.borrow().as_ref()?.scoped(epoch)
    }

    fn scheme(&self, epoch: Epoch) -> Option<Arc<Self::Scheme>> {
        let retired = self
            .retirement
            .borrow()
            .is_some_and(|state| epoch >= state.epoch);
        if retired && !self.engine {
            return None;
        }
        let schedule = self.schedule.borrow().as_ref()?.clone();
        if retired {
            return schedule.verifier_for_engine(epoch);
        }
        if let Some((identity, directory)) = &self.voter
            && let Some(key_id) = schedule.voter_key_id(epoch, identity)
        {
            let file = directory.join(format!("{key_id}.seed"));
            match schedule.load_voter(epoch, identity, &file) {
                Ok(key) => return Some(Arc::new(key)),
                Err(error) => {
                    tracing::error!(%epoch, %error, "cannot install the certified ML-DSA signer");
                    return None;
                }
            }
        }
        schedule.verifier_for_engine(epoch)
    }
}

#[cfg(test)]
#[path = "runtime_scheme_tests.rs"]
mod tests;
