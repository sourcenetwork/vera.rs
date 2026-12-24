//! What devices say to each other about the term.

use alloy_primitives::B256;
use serde::{Deserialize, Serialize};
use vera_domain::{MAX_TERM_CERTIFICATE_BYTES, TermChange, TermCut};

use super::{Authorization, announcement::Announcement};

/// Bytes a status takes besides its certificate: its kind, height, block and
/// flag.
const STATUS_BYTES: usize = 256;

/// Largest message accepted: a status carrying the largest certificate that
/// verifies. A device holds and sends only certificates that verify, and an
/// answer naming [`MAX_HEIGHTS`] blocks is smaller.
const CLASSICAL_MAX_BYTES: usize = MAX_TERM_CERTIFICATE_BYTES + STATUS_BYTES;
#[cfg(feature = "post-quantum")]
// The cut carries a hex-encoded light block and record proofs. Large
// evidence travels in bounded frames on this channel.
pub(super) const MAX_BYTES: usize = crate::committee_peer::MAX_BYTES;
#[cfg(not(feature = "post-quantum"))]
pub(super) const MAX_BYTES: usize = CLASSICAL_MAX_BYTES;

#[cfg(feature = "post-quantum")]
pub(super) fn check_transport_size(
    authorization: &Authorization,
) -> Result<(), super::TermRefusal> {
    vera_permission::encoded_size(&authorization.for_peer(), MAX_BYTES - STATUS_BYTES)
        .map(|_| ())
        .map_err(|error| super::TermRefusal::Policy(error.to_string()))
}

/// Most heights one question about blocks names.
pub(crate) const MAX_HEIGHTS: usize = 256;

/// A message on the term channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Message {
    /// Asks a device where it stands, and says where the asker does.
    Query(Status),
    /// Where the sender stands.
    Status(Status),
    CutQuery {
        cut: TermCut,
    },
    #[serde(skip_deserializing)]
    CutProof {
        evidence: Box<vera_permission::TermEvidence>,
    },
    /// Ask the active device to identify its currently finalized head.
    HolderHeadQuery {
        challenge: B256,
    },
    WitnessQuery {
        challenge: B256,
    },
    /// The active device's response to a particular query.
    HolderHead {
        challenge: B256,
        term: u64,
        head: TermCut,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        witness: Option<(u32, alloy_primitives::Bytes)>,
    },
    /// Asks for the identifiers of the sender's finalized blocks at these heights.
    Ancestry {
        heights: Vec<u64>,
    },
    /// The identifiers asked for, at the heights the sender holds a block,
    /// and the oldest block the sender's history retains: it leaves out the
    /// heights below it.
    Blocks {
        floor: u64,
        blocks: Vec<(u64, B256)>,
    },
    /// Says that the sender is the active device and where it is reached.
    /// A backup that takes it answers with its status.
    Active(Announcement),
}

/// The newest block a device has and the newest term it holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Status {
    /// Height of the newest finalized block when the message was made.
    pub height: u64,
    /// Identifier of that block; zero when the device has none.
    pub block: B256,
    /// The newest certificate the device verified.
    pub certificate: Option<Authorization>,
    /// Whether the device proposes nothing for now: a proposal waits for the
    /// others' answers, the device was answered, or it has yet to ask. A
    /// device that waits stops no device that proposes; of two that wait,
    /// the one with the higher `height` goes on, and at equal heights the
    /// one with the lower transport key.
    pub waiting: bool,
}

impl Status {
    pub(super) fn change(&self) -> Option<&TermChange> {
        self.certificate.as_ref().map(Authorization::change)
    }
}

// Decode the small envelope and certificate before allocating the cut evidence.
// The normal internally tagged message and untagged authorization buffer
// their contents before selecting a variant.
#[cfg(feature = "post-quantum")]
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum StandingKind {
    Query,
    Status,
}

#[cfg(feature = "post-quantum")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceStatus<'a> {
    kind: StandingKind,
    height: u64,
    block: B256,
    #[serde(borrow)]
    certificate: &'a serde_json::value::RawValue,
    waiting: bool,
}

#[cfg(feature = "post-quantum")]
#[derive(Deserialize)]
struct EvidenceAuthorization<'a> {
    #[serde(borrow)]
    certificate: &'a serde_json::value::RawValue,
    #[serde(rename = "evidence")]
    _evidence: serde::de::IgnoredAny,
}

#[cfg(feature = "post-quantum")]
impl EvidenceStatus<'_> {
    fn decode(bytes: &[u8]) -> Option<Message> {
        use super::{AccountTermAuthorization, HybridTermAuthorization};
        use vera_domain::{
            HybridTermCertificate, MAX_HYBRID_TERM_CERTIFICATE_BYTES, TermCertificate,
        };

        let envelope: EvidenceStatus<'_> = serde_json::from_slice(bytes).ok()?;
        let authorization = envelope.certificate.get();
        let evidence: EvidenceAuthorization<'_> = serde_json::from_str(authorization).ok()?;
        let certificate = evidence.certificate.get();
        let account = if certificate.len() <= MAX_TERM_CERTIFICATE_BYTES
            && serde_json::from_str::<TermCertificate>(certificate).is_ok()
        {
            serde_json::from_str::<AccountTermAuthorization>(authorization)
                .ok()
                .map(Authorization::from)
        } else {
            None
        };
        let authorization = match account {
            Some(account) => account,
            None => {
                if certificate.len() > MAX_HYBRID_TERM_CERTIFICATE_BYTES
                    || serde_json::from_str::<HybridTermCertificate>(certificate).is_err()
                {
                    return None;
                }
                let mut hybrid: HybridTermAuthorization =
                    serde_json::from_str(authorization).ok()?;
                hybrid.rpc = None;
                hybrid.into()
            }
        };
        let status = Status {
            height: envelope.height,
            block: envelope.block,
            certificate: Some(authorization),
            waiting: envelope.waiting,
        };
        Some(match envelope.kind {
            StandingKind::Query => Message::Query(status),
            StandingKind::Status => Message::Status(status),
        })
    }
}

impl Message {
    pub(crate) fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("term messages serialize")
    }

    pub(super) fn frames(&self) -> Option<crate::evidence_frames::Frames> {
        let maximum = match self {
            Self::CutProof { .. } => MAX_BYTES,
            #[cfg(feature = "post-quantum")]
            Self::Query(status) | Self::Status(status)
                if matches!(
                    status.certificate,
                    Some(Authorization::Account(_) | Authorization::Hybrid(_))
                ) =>
            {
                MAX_BYTES
            }
            _ => CLASSICAL_MAX_BYTES,
        };
        crate::evidence_frames::Frames::prepare(self.encode(), maximum)
    }

    pub(super) fn accepts_fragment(frame: &[u8]) -> bool {
        crate::evidence_frames::first_payload(frame).is_none_or(|payload| {
            payload.starts_with(br#"{"kind":"query","#)
                || payload.starts_with(br#"{"kind":"status","#)
        })
    }

    pub(super) fn accepts_reply(&self, frame: &[u8]) -> bool {
        if matches!(self, Self::CutQuery { .. }) {
            return crate::evidence_frames::first_payload(frame)
                .is_none_or(|payload| payload.starts_with(br#"{"kind":"cut_proof","#));
        }
        Self::accepts_fragment(frame)
    }

    pub(super) fn decode_reply(&self, bytes: &[u8]) -> Option<Self> {
        if !matches!(self, Self::CutQuery { .. }) {
            return Self::decode(bytes);
        }
        if bytes.len() > MAX_BYTES {
            return None;
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Kind {
            CutProof,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Reply {
            #[serde(rename = "kind")]
            _kind: Kind,
            evidence: Box<vera_permission::TermEvidence>,
        }
        let Reply { evidence, .. } = serde_json::from_slice(bytes).ok()?;
        Some(Self::CutProof { evidence })
    }

    pub(super) fn send(
        &self,
        sender: &mut impl commonware_p2p::Sender<Name = vera_domain::PublicKey>,
        peer: &vera_domain::PublicKey,
    ) -> bool {
        self.frames()
            .is_some_and(|frames| frames.send(sender, peer, true))
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        #[cfg(feature = "post-quantum")]
        if bytes.len() > CLASSICAL_MAX_BYTES {
            return EvidenceStatus::decode(bytes);
        }
        let mut message = serde_json::from_slice(bytes).ok()?;
        if let Self::Query(status) | Self::Status(status) = &mut message {
            #[cfg(feature = "post-quantum")]
            if let Some(Authorization::Hybrid(authorization)) = &mut status.certificate {
                authorization.rpc = None;
            }
            #[cfg(not(feature = "post-quantum"))]
            let _ = status;
        }
        Some(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_round_trip_and_oversized_or_unknown_ones_are_dropped() {
        let standing = Status {
            height: 9,
            block: B256::repeat_byte(4),
            certificate: None,
            waiting: true,
        };
        for message in [
            Message::Query(standing.clone()),
            Message::Status(standing.clone()),
            Message::HolderHeadQuery {
                challenge: B256::repeat_byte(8),
            },
            Message::HolderHead {
                challenge: B256::repeat_byte(8),
                term: 2,
                witness: None,
                head: TermCut {
                    height: 9,
                    block: B256::repeat_byte(4),
                },
            },
            Message::Ancestry {
                heights: vec![1, 5],
            },
            Message::Blocks {
                floor: 1,
                blocks: vec![(5, B256::repeat_byte(2))],
            },
            Message::Active(Announcement::sign(
                &commonware_cryptography::Signer::from_seed(3),
                B256::repeat_byte(1),
                "[::1]:65535".parse().unwrap(),
                u64::MAX,
            )),
        ] {
            assert_eq!(Message::decode(&message.encode()), Some(message));
        }
        assert_eq!(Message::decode(b"{\"kind\":\"vote\"}"), None);
        assert_eq!(Message::decode(b"{\"kind\":\"status\"}"), None);
        let mut padded = Message::Query(standing).encode();
        padded.resize(MAX_BYTES + 1, b' ');
        assert_eq!(Message::decode(&padded), None);
    }

    #[cfg(feature = "post-quantum")]
    #[test]
    fn hybrid_statuses_preserve_the_term_and_cut_evidence() {
        use commonware_cryptography::Signer as _;

        let change = TermChange {
            genesis_id: B256::repeat_byte(1),
            term: 2,
            holder: B256::repeat_byte(3),
            cut: TermCut {
                height: 9,
                block: B256::repeat_byte(4),
            },
        };
        let mut authorization = super::super::authorization::hybrid_fixture(change);
        let Authorization::Hybrid(hybrid) = &mut authorization else {
            unreachable!()
        };
        hybrid.evidence.devices.proof = vec![7; CLASSICAL_MAX_BYTES].into();
        hybrid.evidence.revision.block = "ab".repeat(9 << 20);
        check_transport_size(&authorization).unwrap();
        let status = Status {
            height: 12,
            block: B256::repeat_byte(5),
            certificate: Some(authorization),
            waiting: true,
        };
        assert_eq!(status.change(), Some(&change));
        for message in [Message::Query(status.clone()), Message::Status(status)] {
            let bytes = message.encode();
            assert!(bytes.len() > crate::MAX_MESSAGE_SIZE as usize);
            let frames = message.frames().unwrap();
            let mut receive = crate::evidence_frames::Reassembly::new(MAX_BYTES, 1);
            let peer = commonware_cryptography::ed25519::PrivateKey::from_seed(1).public_key();
            let mut complete = None;
            for frame in frames.coalesced() {
                assert!(Message::accepts_fragment(frame.as_ref()));
                if let Some(assembled) =
                    receive.receive(&peer, frame, true, tokio::time::Instant::now())
                {
                    complete = Some(assembled);
                }
            }
            assert_eq!(complete.unwrap().as_ref(), bytes);
            assert_eq!(Message::decode(&bytes), Some(message));
        }
    }

    #[cfg(feature = "post-quantum")]
    #[test]
    fn account_status_with_large_cut_evidence_round_trips() {
        let change = TermChange {
            genesis_id: B256::repeat_byte(1),
            term: 2,
            holder: B256::repeat_byte(3),
            cut: TermCut {
                height: 9,
                block: B256::repeat_byte(4),
            },
        };
        let Authorization::Hybrid(hybrid) = super::super::authorization::hybrid_fixture(change)
        else {
            unreachable!()
        };
        let mut evidence = hybrid.evidence;
        evidence.devices.proof = vec![7; CLASSICAL_MAX_BYTES].into();
        let account = super::super::AccountTermAuthorization {
            certificate: vera_domain::TermCertificate {
                change,
                approvals: Vec::new(),
                devices: Vec::new(),
            },
            evidence,
        };
        let message = Message::Status(Status {
            height: 12,
            block: B256::repeat_byte(5),
            certificate: Some(account.into()),
            waiting: true,
        });
        let bytes = message.encode();
        assert!(bytes.len() > CLASSICAL_MAX_BYTES);
        assert_eq!(Message::decode(&bytes), Some(message));
    }

    #[cfg(feature = "post-quantum")]
    #[test]
    fn oversized_messages_require_a_bounded_certificate_and_cut_evidence() {
        let oversized = "00".repeat(CLASSICAL_MAX_BYTES);
        let status = Status {
            height: 1,
            block: B256::ZERO,
            certificate: None,
            waiting: false,
        };
        let mut padded = Message::Status(status).encode();
        padded.resize(CLASSICAL_MAX_BYTES + 1, b' ');
        assert!(Message::decode(&padded).is_none());
        let ancestry = serde_json::json!({ "kind": "ancestry", "heights": [oversized] });
        assert!(Message::decode(&serde_json::to_vec(&ancestry).unwrap()).is_none());
        let alleged_status = serde_json::json!({
            "kind": "query", "height": 1, "block": B256::ZERO, "waiting": true,
            "certificate": { "certificate": oversized, "evidence": {} }
        });
        assert!(Message::decode(&serde_json::to_vec(&alleged_status).unwrap()).is_none());
    }

    #[test]
    fn the_largest_messages_fit() {
        let status = Status {
            height: u64::MAX,
            block: B256::repeat_byte(0xff),
            certificate: None,
            waiting: false,
        };
        for message in [Message::Query(status.clone()), Message::Status(status)] {
            let without = message.encode().len() - "null".len();
            assert!(
                without + MAX_TERM_CERTIFICATE_BYTES <= MAX_BYTES,
                "{without}"
            );
        }
        let blocks = Message::Blocks {
            floor: u64::MAX,
            blocks: vec![(u64::MAX, B256::repeat_byte(0xff)); MAX_HEIGHTS],
        };
        assert!(blocks.encode().len() <= MAX_BYTES);
        let ancestry = Message::Ancestry {
            heights: vec![u64::MAX; MAX_HEIGHTS],
        };
        assert!(ancestry.encode().len() <= MAX_BYTES);
    }
}
