//! Committee evidence between peers.
//!
//! A home finalizes with its devices' ML-DSA-65 keys from genesis, so a
//! backup that starts behind the deployment cannot verify a finalization of
//! an epoch whose committee it lacks. Every node answers on
//! [`crate::COMMITTEE_CHANNEL`] with the committee evidence it archived for
//! an epoch, and a backup asks the device it follows for the committee
//! after the newest one it verified until that device has none. It verifies
//! evidence from that device alone, against the committee before it and the
//! terms it holds, and keeps nothing a peer sent unverified.

use std::time::{Duration, Instant};

use commonware_p2p::Recipients;
use serde::{Deserialize, Serialize};
use vera_domain::PublicKey;

use crate::{
    checkpoint_capture::CheckpointCapture,
    evidence_frames::{Frames, Reassembly, first_payload, is_fragment},
};

/// Largest evidence message accepted: a committee record of the most voters
/// a home lists, with its proof.
pub(crate) const MAX_BYTES: usize = vera_permission::RECORD_RESPONSE_BYTES + 1024;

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

/// What a backup asks for and whose answer it verifies.
///
/// It verifies an answer only from the device it follows, only for the epoch
/// it asked about, and after an answer that did not verify not before it
/// asks again: no answer is queued, and a peer cannot make it verify more
/// than one message per [`ASK_AGAIN`].
struct Learner {
    source: PublicKey,
    asked: u64,
    refused_until: Option<Instant>,
}

impl Learner {
    /// Whether to verify the evidence `peer` sent for `epoch` at `now`.
    fn takes(&self, peer: &PublicKey, epoch: u64, now: Instant) -> bool {
        *peer == self.source
            && epoch == self.asked
            && self.refused_until.is_none_or(|until| now >= until)
    }

    /// The followed device's evidence did not verify at `now`.
    fn refused(&mut self, now: Instant) {
        self.refused_until = Some(now + ASK_AGAIN);
    }

    /// The committee before `next` is verified.
    const fn advance(&mut self, next: u64) {
        self.asked = next;
        self.refused_until = None;
    }
}

/// Answer peers from `capture`'s archive and, with a `source`, ask it for
/// the committees after the newest one `capture` verified.
pub(crate) async fn run<S, R>(
    mut sender: S,
    mut receiver: R,
    capture: CheckpointCapture,
    source: Option<PublicKey>,
) where
    S: commonware_p2p::Sender<Name = PublicKey>,
    R: commonware_p2p::Receiver<Name = PublicKey>,
{
    let mut learner = source.map(|source| Learner {
        source,
        asked: capture.next_committee_epoch(),
        refused_until: None,
    });
    let mut fragments = Reassembly::new(MAX_BYTES, usize::from(learner.is_some()));
    let mut ask_again = tokio::time::interval(ASK_AGAIN);
    loop {
        tokio::select! {
            _ = ask_again.tick(), if learner.is_some() => {
                fragments.expire(tokio::time::Instant::now());
                if let Some(learner) = &mut learner {
                    // Committees also arrive with the blocks that publish them.
                    learner.asked = learner.asked.max(capture.next_committee_epoch());
                    let ask = Message::Ask { epoch: learner.asked }.encode();
                    let _ = sender.send(Recipients::One(learner.source.clone()), ask, false);
                }
            }
            message = receiver.recv() => {
                let Ok((peer, bytes)) = message else {
                    return;
                };
                let followed = learner.as_ref().is_some_and(|learner| {
                    learner.takes(&peer, learner.asked, Instant::now())
                });
                if is_fragment(bytes.as_ref()) && (!followed || first_payload(bytes.as_ref()).is_some_and(|payload| !payload.starts_with(br#"{"kind":"evidence","#))) {
                    continue;
                }
                let Some(bytes) = fragments.receive(&peer, bytes, followed, tokio::time::Instant::now()) else {
                    continue;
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
                        let bytes = Message::Evidence { epoch, evidence }.encode();
                        if bytes.len() > MAX_BYTES {
                            tracing::warn!(epoch, bytes = bytes.len(), "archived committee evidence exceeds the message limit");
                            continue;
                        }
                        if let Some(frames) = Frames::prepare(bytes, MAX_BYTES) {
                            frames.send(&mut sender, &peer, false);
                        }
                    }
                    Some(Message::Evidence { epoch, evidence: Some(evidence) }) => {
                        let Some(learner) = learner
                            .as_mut()
                            .filter(|learner| learner.takes(&peer, epoch, Instant::now()))
                        else {
                            continue;
                        };
                        let evidence = serde_json::to_vec(&evidence).unwrap_or_default();
                        match capture.install_followed_committee_evidence(epoch, &evidence).await {
                            Ok(()) => {
                                tracing::debug!(epoch, "verified a home committee the followed device sent");
                                learner.advance(capture.next_committee_epoch());
                                let ask = Message::Ask { epoch: learner.asked }.encode();
                                let _ = sender.send(Recipients::One(peer), ask, false);
                            }
                            Err(error) => {
                                tracing::debug!(epoch, %error, "committee evidence does not verify");
                                learner.refused(Instant::now());
                            }
                        }
                    }
                    None => tracing::debug!(bytes = bytes.len(), "invalid committee message"),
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

    #[test]
    fn boundary_evidence_larger_than_the_old_limit_round_trips() {
        use commonware_cryptography::{Signer as _, ed25519};

        let evidence = serde_json::json!({"revision": {"block": "ab".repeat(9 << 20)}});
        let encoded = Message::Evidence {
            epoch: 2,
            evidence: Some(evidence),
        }
        .encode();
        assert!(encoded.len() > crate::MAX_MESSAGE_SIZE as usize);
        let frames = Frames::prepare(encoded.clone(), MAX_BYTES).unwrap();
        let peer = ed25519::PrivateKey::from_seed(1).public_key();
        let mut receive = Reassembly::new(MAX_BYTES, 1);
        let mut assembled = None;
        for frame in frames.coalesced() {
            assert!(
                first_payload(frame.as_ref())
                    .is_none_or(|payload| payload.starts_with(br#"{"kind":"evidence","#))
            );
            if let Some(message) = receive.receive(&peer, frame, true, tokio::time::Instant::now())
            {
                assembled = Some(message);
            }
        }
        let assembled = assembled.unwrap();
        assert_eq!(assembled.as_ref(), encoded);
        assert!(matches!(
            Message::decode(assembled.as_ref()),
            Some(Message::Evidence {
                epoch: 2,
                evidence: Some(_)
            })
        ));
    }

    #[test]
    fn only_the_followed_device_is_heard_and_a_refused_answer_waits() {
        use commonware_cryptography::{Signer as _, ed25519};

        let key = |seed| ed25519::PrivateKey::from_seed(seed).public_key();
        let (followed, listed) = (key(1), key(2));
        let mut learner = Learner {
            source: followed.clone(),
            asked: 5,
            refused_until: None,
        };
        let now = Instant::now();
        // A listed device that is not followed is not verified at all.
        assert!(!learner.takes(&listed, 5, now));
        // Nor is evidence of an epoch the backup did not ask about.
        assert!(!learner.takes(&followed, 6, now));
        assert!(learner.takes(&followed, 5, now));

        // One answer that does not verify stops verification until the
        // next ask, whatever arrives meanwhile.
        learner.refused(now);
        assert!(!learner.takes(&followed, 5, now));
        assert!(!learner.takes(&followed, 5, now + ASK_AGAIN / 2));
        assert!(learner.takes(&followed, 5, now + ASK_AGAIN));

        learner.refused(now);
        learner.advance(6);
        assert!(learner.takes(&followed, 6, now));
        assert!(!learner.takes(&followed, 5, now));
    }
}
