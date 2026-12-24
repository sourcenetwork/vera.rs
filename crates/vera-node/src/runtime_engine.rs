use commonware_actor::Feedback;
use commonware_consensus::{
    CertifiableAutomaton, Relay, Reporter,
    simplex::{
        Config, Engine, Floor, Plan,
        elector::RoundRobin,
        types::{Activity, Context, Finalization, Notarization, Nullification},
    },
};
use commonware_cryptography::{
    Sha256,
    certificate::{Attester as Scheme, Verifier},
};
use commonware_p2p::{
    Blocker, Sender,
    utils::mux::{SubReceiver, SubSender},
};
use commonware_parallel::Strategy;
use commonware_runtime::Handle;
use vera_domain::{ConsensusDigest, PublicKey};

use crate::{
    activation::epoch_multi,
    runtime_scheme::{RuntimeScheme, runtime_multi},
};

type RuntimeCertificate = <RuntimeScheme as Verifier>::Certificate;
type EpochChannel<S> = (SubSender<S>, SubReceiver<PublicKey>);
type ConsensusConfig<B, A, T> =
    Config<RuntimeScheme, RoundRobin<Sha256>, B, ConsensusDigest, A, A, A, T>;

pub(crate) fn start<B, A, T, S>(
    context: vera_backend::Ctx,
    config: ConsensusConfig<B, A, T>,
    vote: EpochChannel<S>,
    certificate: EpochChannel<S>,
    resolver: EpochChannel<S>,
) -> Handle<()>
where
    B: Blocker<Name = PublicKey>,
    A: CertifiableAutomaton<
            Context = Context<ConsensusDigest, PublicKey>,
            Digest = ConsensusDigest,
        > + Relay<Digest = ConsensusDigest, Name = PublicKey, Plan = Plan<PublicKey>>
        + Reporter<Activity = Activity<RuntimeScheme, ConsensusDigest>>,
    T: Strategy,
    S: Sender<Name = PublicKey>,
{
    macro_rules! start_epoch {
        ($scheme:expr, $certificate:pat => $inner:ident, $wrap:expr) => {{
            let floor = match config.floor {
                Floor::Genesis(digest) => Floor::Genesis(digest),
                Floor::Finalized(finalization) => {
                    let $certificate = finalization.certificate else {
                        panic!("the finalized floor must use the epoch's signing scheme");
                    };
                    let certificate = $inner;
                    Floor::Finalized(Finalization {
                        proposal: finalization.proposal,
                        certificate,
                    })
                }
            };
            Engine::new(
                context,
                Config {
                    scheme: $scheme.as_ref().clone(),
                    elector: config.elector,
                    blocker: config.blocker,
                    automaton: config.automaton,
                    relay: config.relay,
                    reporter: NativeReporter {
                        reporter: config.reporter,
                        wrap: $wrap,
                    },
                    track_historical_votes: config.track_historical_votes,
                    strategy: config.strategy,
                    partition: config.partition,
                    mailbox_size: config.mailbox_size,
                    epoch: config.epoch,
                    floor,
                    views_per_section: config.views_per_section,
                    replay_buffer: config.replay_buffer,
                    write_buffer: config.write_buffer,
                    page_cache: config.page_cache,
                    leader_timeout: config.leader_timeout,
                    certification_timeout: config.certification_timeout,
                    timeout_retry: config.timeout_retry,
                    fetch_timeout: config.fetch_timeout,
                    fetch_retry_delay: config.fetch_retry_delay,
                    view_retention: config.view_retention,
                    skip: config.skip,
                    forward: config.forward,
                },
            )
            .start(vote, certificate, resolver)
        }};
    }

    match config.scheme {
        runtime_multi::Scheme::Left(scheme) => start_epoch!(
            scheme,
            runtime_multi::Certificate::Left(certificate) => certificate,
            runtime_multi::Certificate::Left
        ),
        runtime_multi::Scheme::Right(epoch) => match epoch.as_ref() {
            epoch_multi::Scheme::Left(scheme) => start_epoch!(
                scheme,
                runtime_multi::Certificate::Right(epoch_multi::Certificate::Left(certificate)) => certificate,
                |certificate| runtime_multi::Certificate::Right(epoch_multi::Certificate::Left(certificate))
            ),
            epoch_multi::Scheme::Right(scheme) => start_epoch!(
                scheme,
                runtime_multi::Certificate::Right(epoch_multi::Certificate::Right(certificate)) => certificate,
                |certificate| runtime_multi::Certificate::Right(epoch_multi::Certificate::Right(certificate))
            ),
        },
    }
}

struct NativeReporter<S: Scheme, R> {
    reporter: R,
    wrap: fn(S::Certificate) -> RuntimeCertificate,
}

impl<S: Scheme, R: Clone> Clone for NativeReporter<S, R> {
    fn clone(&self) -> Self {
        Self {
            reporter: self.reporter.clone(),
            wrap: self.wrap,
        }
    }
}

impl<S: Scheme, R: Reporter<Activity = Activity<RuntimeScheme, ConsensusDigest>>> Reporter
    for NativeReporter<S, R>
{
    type Activity = Activity<S, ConsensusDigest>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let lift_notarization = |notarization: Notarization<S, ConsensusDigest>| Notarization {
            proposal: notarization.proposal,
            certificate: (self.wrap)(notarization.certificate),
        };
        let report = match activity {
            Activity::Notarization(value) => Activity::Notarization(lift_notarization(value)),
            Activity::Certification(value) => Activity::Certification(lift_notarization(value)),
            Activity::Finalization(value) => Activity::Finalization(Finalization {
                proposal: value.proposal,
                certificate: (self.wrap)(value.certificate),
            }),
            // Marshal releases an earlier epoch on any activity of a later one, including a
            // nullification, so a stalled first view of a new epoch still moves it on.
            Activity::Nullification(value) => Activity::Nullification(Nullification {
                round: value.round,
                certificate: (self.wrap)(value.certificate),
            }),
            _ => return Feedback::Ok,
        };
        self.reporter.report(report)
    }
}
