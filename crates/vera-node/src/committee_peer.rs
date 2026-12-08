//! Committee evidence between peers.
//!
//! A home finalizes with its devices' ML-DSA-65 keys from genesis, so a
//! backup that starts behind the deployment cannot verify a finalization of
//! an epoch whose committee it lacks. Every node answers on
//! [`crate::COMMITTEE_CHANNEL`] with the committee evidence it archived for
//! an epoch, and a backup asks its peers for the committee after the newest
//! one it verified until they have none. Evidence is verified against the
//! genesis record's committee whatever peer sent it.

use std::time::Duration;

use commonware_p2p::Recipients;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use vera_domain::PublicKey;

use crate::checkpoint_capture::CheckpointCapture;

/// Largest evidence message accepted: a committee record of the most voters
/// a home lists, with its proof.
const MAX_BYTES: usize = 1 << 20;

/// How long a backup waits for an answer before it asks again.
const ASK_AGAIN: Duration = Duration::from_secs(1);

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Message {
    /// Asks for the evidence of the committee of `epoch`.
    Ask { epoch: u64 },
    /// The evidence of the committee of `epoch`, if the sender archived it.
    Evidence {
        epoch: u64,
        evidence: Option<serde_json::Value>,
    },
}

impl Message {
    fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("committee messages serialize")
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        (bytes.len() <= MAX_BYTES)
            .then(|| serde_json::from_slice(bytes).ok())
            .flatten()
    }
}

/// Answer peers from `capture`'s archive and, when `learning`, ask them
/// for the committees after the newest one `capture` verified.
pub(crate) async fn run<S, R>(
    mut sender: S,
    mut receiver: R,
    capture: CheckpointCapture,
    learning: bool,
) where
    S: commonware_p2p::Sender<PublicKey = PublicKey>,
    R: commonware_p2p::Receiver<PublicKey = PublicKey>,
{
    let (heard, mut answers) = mpsc::unbounded_channel::<(u64, Vec<u8>)>();
    let mut asked = learning.then(|| capture.next_committee_epoch());
    let mut ask_again = tokio::time::interval(ASK_AGAIN);
    loop {
        tokio::select! {
            _ = ask_again.tick(), if asked.is_some() => {
                if let Some(epoch) = asked {
                    let _ = sender
                        .send(Recipients::All, Message::Ask { epoch }.encode(), false);
                }
            }
            Some((epoch, evidence)) = answers.recv() => {
                if asked != Some(epoch) {
                    continue;
                }
                match capture.install_committee_evidence(epoch, &evidence).await {
                    Ok(()) => {
                        tracing::debug!(epoch, "verified a home committee a peer sent");
                        let next = capture.next_committee_epoch();
                        asked = Some(next);
                        let _ = sender
                            .send(Recipients::All, Message::Ask { epoch: next }.encode(), false);
                    }
                    Err(error) => {
                        tracing::debug!(epoch, %error, "committee evidence from a peer does not verify");
                    }
                }
            }
            message = receiver.recv() => {
                let Ok((peer, bytes)) = message else {
                    return;
                };
                match Message::decode(bytes.as_ref()) {
                    Some(Message::Ask { epoch }) => {
                        let evidence = match capture.archived_evidence(epoch) {
                            Ok(evidence) => evidence.and_then(|record| serde_json::to_value(record).ok()),
                            Err(error) => {
                                tracing::debug!(epoch, %error, "cannot read archived committee evidence");
                                None
                            }
                        };
                        let _ = sender
                            .send(
                                Recipients::One(peer),
                                Message::Evidence { epoch, evidence }.encode(),
                                false,
                            );
                    }
                    Some(Message::Evidence { epoch, evidence: Some(evidence) }) if learning => {
                        let _ = heard.send((epoch, serde_json::to_vec(&evidence).unwrap_or_default()));
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_round_trip_and_oversized_or_unknown_ones_are_dropped() {
        let ask = Message::Ask { epoch: 3 };
        assert!(matches!(
            Message::decode(&ask.encode()),
            Some(Message::Ask { epoch: 3 })
        ));
        let none = Message::Evidence {
            epoch: 4,
            evidence: None,
        };
        assert!(matches!(
            Message::decode(&none.encode()),
            Some(Message::Evidence {
                epoch: 4,
                evidence: None
            })
        ));
        assert!(Message::decode(br#"{"kind":"other"}"#).is_none());
        assert!(Message::decode(&vec![b' '; MAX_BYTES + 1]).is_none());
    }
}
