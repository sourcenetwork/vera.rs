//! Learning the term of a block a backup refused.

use std::path::Path;

use alloy_primitives::B256;
use commonware_runtime::{Supervisor as _, tokio::Context};
use vera_app::TermGuard;
use vera_executor::SharedModuleState;

use super::{Authorization, Device, Probe, TermRecord, TermRefusal, resync_after, wire};

/// What a backup asks the account's other devices with when a block of a
/// term it does not hold does not extend its history.
pub(crate) struct Inquiry {
    pub context: Context,
    /// Closes the node's network, which runs under this device's transport
    /// key: the device holding the term admits one connection per key.
    pub close_network: tokio::sync::oneshot::Sender<tokio::sync::oneshot::Sender<()>>,
    pub probe: Probe,
    pub devices: Vec<Device>,
    /// This device's identifier.
    pub this: B256,
    pub modules: SharedModuleState,
    pub genesis_id: B256,
    pub guard: TermGuard,
    #[cfg(feature = "post-quantum")]
    pub finality: std::sync::Arc<crate::validator_transport::TransportFinality>,
}

impl Inquiry {
    /// Ask every device for the newest certificate it holds, and return
    /// the latest of term `term` or later that names another device and
    /// verifies against this node's state and the held term's cut and suite.
    async fn certificate(self, term: u64, record: &TermRecord) -> Option<Authorization> {
        let (closed, stopped) = tokio::sync::oneshot::channel();
        if self.close_network.send(closed).is_ok() {
            let _ = stopped.await;
        }
        // The question claims nothing: no block and no term, and it waits,
        // so it never holds back the device it asks.
        let question = wire::Message::Query(wire::Status {
            height: 0,
            block: B256::ZERO,
            certificate: None,
            waiting: true,
        });
        let probe = self
            .probe
            .prepare()
            .await
            .inspect_err(|error| tracing::warn!(%error, "the term inquiry has no transport"))
            .ok()?;
        let accept = |message: wire::Message| {
            let wire::Message::Status(status) = message else {
                return None;
            };
            let authorization = status.certificate?;
            let change = authorization.change();
            if change.term < term || change.holder == self.this {
                return None;
            }
            record.check_cut(change).ok()?;
            if let Some(certificate) = authorization.classical() {
                if let Some(held) = record.hybrid_term() {
                    certificate.check_after_hybrid(held).ok()?;
                }
                #[cfg(feature = "post-quantum")]
                if matches!(authorization, Authorization::Classical(_)) {
                    super::verify::require_holder_proof(&self.modules, &change.holder).ok()?;
                }
                super::verify(&self.modules, &self.genesis_id, &self.guard, certificate).ok()?;
            }
            #[cfg(feature = "post-quantum")]
            {
                authorization
                    .verify_recovered(&self.genesis_id, self.finality.as_ref())
                    .ok()?;
                if let Authorization::Hybrid(hybrid) = &authorization {
                    let devices = self.modules.read().ok()?.vera.devices().ok()?;
                    let term = self.guard.tip().map_or(0, |(_, term)| term);
                    vera_permission::judge_hybrid_term_devices(&hybrid.certificate, &devices, term)
                        .ok()?;
                }
            }
            Some(authorization)
        };
        futures::future::join_all(self.devices.iter().map(|device| {
            probe.exchange(
                self.context.child("term_inquiry"),
                device,
                &question,
                accept,
            )
        }))
        .await
        .into_iter()
        .flatten()
        .max_by_key(|authorization| authorization.change().term)
    }
}

/// The error a node ends with on `refusal`.
///
/// A backup that refused a block of a later term asks the other devices for
/// that term's certificate and stores it, so its next start rewinds the
/// directory to the cut. It does not mark the directory to take its stores
/// again: without the certificate it cannot tell which of its blocks the
/// term voids, and a rewind removes the stores once it can. Any other
/// refusal marks the directory ([`resync_after`]).
pub(crate) async fn refused(
    directory: &Path,
    inquiry: Option<Inquiry>,
    refusal: TermRefusal,
) -> anyhow::Error {
    let TermRefusal::LaterTerm {
        height,
        term,
        held,
        certificate: None,
    } = refusal
    else {
        // A certificate the term actor learned is stored already.
        return match refusal {
            // The conflicting evidence is removed already; the stores stand.
            TermRefusal::LaterTerm { .. } | TermRefusal::CommitteeConflict { .. } => refusal.into(),
            refusal => resync_after(directory, refusal),
        };
    };
    let record = TermRecord::load(directory)
        .inspect_err(|error| tracing::error!(%error, "the term record could not be read"))
        .ok();
    let certificate = match (inquiry, &record) {
        (Some(inquiry), Some(record)) => inquiry.certificate(term, record).await,
        _ => None,
    };
    let certificate = certificate.filter(|certificate| {
        record.as_ref().is_some_and(|record| {
            record
                .under(certificate.clone())
                .store(directory)
                .inspect_err(|error| {
                    tracing::error!(%error, "the certificate of a later term could not be stored");
                })
                .is_ok()
        })
    });
    if let Some(certificate) = &certificate {
        tracing::warn!(
            term = certificate.change().term,
            cut = certificate.change().cut.height,
            "another device holds a later term; the next start rewinds to its cut"
        );
    }
    TermRefusal::LaterTerm {
        height,
        term,
        held,
        certificate: certificate.map(Box::new),
    }
    .into()
}
