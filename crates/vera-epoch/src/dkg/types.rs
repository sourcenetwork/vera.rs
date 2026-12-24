//! Epoch artifacts, participant sets, and wire messages of the DKG protocol.

use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize, MaxEncodeSize, Read, ReadExt, Write,
};
pub use vera_domain::epoch::{EpochInfo, EpochOutcome, Participants, ParticipantsError, Payload};

use commonware_cryptography::{
    PublicKey,
    bls12381::{
        dkg::feldman_desmedt::{DealerPrivMsg, DealerPubMsg, PlayerAck},
        primitives::{group::Share, sharing::Sharing, variant::Variant},
    },
};

use commonware_utils::ordered::Set;
use std::num::NonZeroU32;

/// Returns the codec's participant cap for committees of at most `participants` members.
///
/// # Panics
///
/// Panics if `participants` is zero or exceeds `u32::MAX`.
pub(crate) fn max_participants(participants: usize) -> NonZeroU32 {
    u32::try_from(participants)
        .ok()
        .and_then(NonZeroU32::new)
        .expect("participants must be non-zero and fit in u32")
}

/// Material for an epoch-scoped threshold scheme and this node's role in it.
#[derive(Clone, derive_more::Debug, PartialEq, Eq)]
pub enum SchemeInfo<V: Variant, P: PublicKey> {
    /// Material for a verifier outside the committee.
    Verifier {
        /// Players of the epoch's threshold output.
        participants: Set<P>,
        /// Public group polynomial.
        sharing: Sharing<V>,
    },
    /// Material for a committee member without a signing share.
    Member {
        /// Players of the epoch's threshold output.
        participants: Set<P>,
        /// Public group polynomial.
        sharing: Sharing<V>,
        /// This node's identity key, one of `participants`.
        public_key: P,
    },
    /// Material for a committee member that also signs with `share`.
    Signer {
        /// Players of the epoch's threshold output.
        participants: Set<P>,
        /// Public group polynomial.
        sharing: Sharing<V>,
        /// This node's secret share.
        #[debug(skip)]
        share: Share,
    },
}

impl<V: Variant, P: PublicKey> SchemeInfo<V, P> {
    /// Describes the scheme for the node identified by `public_key`: a signer when it holds
    /// `share`, a member when it is one of `participants` without a share, and a verifier
    /// otherwise.
    pub fn new(
        public_key: &P,
        participants: Set<P>,
        sharing: Sharing<V>,
        share: Option<Share>,
    ) -> Self {
        match share {
            Some(share) => Self::Signer {
                participants,
                sharing,
                share,
            },
            None if participants.position(public_key).is_some() => Self::Member {
                participants,
                sharing,
                public_key: public_key.clone(),
            },
            None => Self::Verifier {
                participants,
                sharing,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg::network::Addresses;
    use commonware_codec::{Decode as _, Encode as _};
    use commonware_consensus::types::Epoch;
    use commonware_cryptography::{
        Signer as _,
        bls12381::{
            dkg::feldman_desmedt::deal,
            primitives::{sharing::Mode, variant::MinPk},
        },
        ed25519,
    };
    use commonware_p2p::Address;
    use commonware_utils::{N3f1, NZU32, TestRng};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn keys(count: u64) -> Set<ed25519::PublicKey> {
        Set::from_iter_dedup(
            (0..count).map(|seed| ed25519::PrivateKey::from_seed(seed).public_key()),
        )
    }

    fn addresses(keys: &Set<ed25519::PublicKey>) -> Addresses<ed25519::PublicKey> {
        keys.iter()
            .enumerate()
            .map(|(index, key)| {
                let socket = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), index as u16 + 1);
                (key.clone(), Address::Symmetric(socket))
            })
            .collect()
    }

    fn addressed_info(
        participants: u64,
    ) -> EpochInfo<MinPk, ed25519::PublicKey, Addresses<ed25519::PublicKey>> {
        let keys = keys(participants);
        let (output, _) =
            deal::<MinPk, _, N3f1>(TestRng::new(1), Mode::NonZeroCounter, keys.clone())
                .expect("trusted deal");
        EpochInfo {
            outcome: EpochOutcome::Success,
            epoch: Epoch::new(2),
            output,
            players: keys.clone(),
            next_players: keys.clone(),
            directory: addresses(&keys),
        }
    }

    #[test]
    fn addressed_epoch_info_roundtrips() {
        let info = addressed_info(4);
        let decoded =
            EpochInfo::<MinPk, ed25519::PublicKey, Addresses<ed25519::PublicKey>>::decode_cfg(
                info.encode(),
                &(NZU32!(4), crate::dkg::tests::max_supported_mode()),
            )
            .expect("decode addressed epoch info");
        assert_eq!(decoded, info);
    }

    /// A node's role follows its share and its place among the players: a player with a share
    /// signs, a player without one is a member, and any other node is a verifier.
    #[test]
    fn scheme_info_names_the_node_role() {
        let keys = keys(4);
        let (output, shares) =
            deal::<MinPk, _, N3f1>(TestRng::new(1), Mode::NonZeroCounter, keys.clone())
                .expect("trusted deal must succeed");
        let sharing = output.public().clone();
        let player = keys
            .iter()
            .nth(1)
            .expect("keys must hold four players")
            .clone();
        let share = shares
            .get_value(&player)
            .cloned()
            .expect("player must hold a share");
        let outsider = ed25519::PrivateKey::from_seed(99).public_key();

        assert_eq!(
            SchemeInfo::new(&player, keys.clone(), sharing.clone(), Some(share.clone())),
            SchemeInfo::Signer {
                participants: keys.clone(),
                sharing: sharing.clone(),
                share,
            }
        );
        assert_eq!(
            SchemeInfo::new(&player, keys.clone(), sharing.clone(), None),
            SchemeInfo::Member {
                participants: keys.clone(),
                sharing: sharing.clone(),
                public_key: player,
            }
        );
        assert_eq!(
            SchemeInfo::new(&outsider, keys.clone(), sharing.clone(), None),
            SchemeInfo::Verifier {
                participants: keys,
                sharing,
            }
        );
    }

    #[test]
    fn addressed_epoch_info_roundtrips_disjoint_participant_sets() {
        let dealers = keys(4);
        let players = Set::from_iter_dedup(
            (4..8).map(|seed| ed25519::PrivateKey::from_seed(seed).public_key()),
        );
        let next_players = Set::from_iter_dedup(
            (8..12).map(|seed| ed25519::PrivateKey::from_seed(seed).public_key()),
        );
        let peers = Set::from_iter_dedup(
            dealers
                .iter()
                .chain(players.iter())
                .chain(next_players.iter())
                .cloned(),
        );
        let (output, _) = deal::<MinPk, _, N3f1>(TestRng::new(1), Mode::NonZeroCounter, dealers)
            .expect("trusted deal");
        let info = EpochInfo {
            outcome: EpochOutcome::Success,
            epoch: Epoch::new(2),
            output,
            players,
            next_players,
            directory: addresses(&peers),
        };

        let decoded =
            EpochInfo::<MinPk, ed25519::PublicKey, Addresses<ed25519::PublicKey>>::decode_cfg(
                info.encode(),
                &(NZU32!(4), crate::dkg::tests::max_supported_mode()),
            )
            .expect("decode addressed epoch info");
        assert_eq!(decoded, info);
    }

    #[test]
    fn addressed_epoch_info_rejects_extra_directory_peer() {
        let mut info = addressed_info(1);
        info.directory = addresses(&keys(2));
        assert!(
            EpochInfo::<MinPk, ed25519::PublicKey, Addresses<ed25519::PublicKey>>::decode_cfg(
                info.encode(),
                &(NZU32!(1), crate::dkg::tests::max_supported_mode()),
            )
            .is_err()
        );
    }

    #[test]
    fn addressed_epoch_info_rejects_missing_directory_peer() {
        let mut info = addressed_info(1);
        info.directory = addresses(&keys(0));
        assert!(
            EpochInfo::<MinPk, ed25519::PublicKey, Addresses<ed25519::PublicKey>>::decode_cfg(
                info.encode(),
                &(NZU32!(1), crate::dkg::tests::max_supported_mode()),
            )
            .is_err()
        );
    }

    #[test]
    fn addressed_epoch_info_rejects_wrong_directory_peer() {
        let mut info = addressed_info(1);
        let wrong = Set::from_iter_dedup([ed25519::PrivateKey::from_seed(1).public_key()]);
        info.directory = addresses(&wrong);
        assert!(
            EpochInfo::<MinPk, ed25519::PublicKey, Addresses<ed25519::PublicKey>>::decode_cfg(
                info.encode(),
                &(NZU32!(1), crate::dkg::tests::max_supported_mode()),
            )
            .is_err()
        );
    }
}

/// Point-to-point message of a DKG or reshare ceremony.
#[derive(derive_more::Debug)]
pub enum Message<V: Variant, P: PublicKey> {
    /// A dealer's public and private messages for one player.
    #[debug("Dealer(..)")]
    Dealer(DealerPubMsg<V>, DealerPrivMsg),
    /// A player's acknowledgement to a dealer.
    #[debug("Ack(..)")]
    Ack(PlayerAck<P>),
}

impl<V: Variant, P: PublicKey> Write for Message<V, P> {
    fn write(&self, writer: &mut impl BufMut) {
        match self {
            Self::Dealer(pub_msg, priv_msg) => {
                0u8.write(writer);
                pub_msg.write(writer);
                priv_msg.write(writer);
            }
            Self::Ack(ack) => {
                1u8.write(writer);
                ack.write(writer);
            }
        }
    }
}

impl<V: Variant, P: PublicKey> EncodeSize for Message<V, P> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Dealer(pub_msg, priv_msg) => pub_msg.encode_size() + priv_msg.encode_size(),
            Self::Ack(ack) => ack.encode_size(),
        }
    }
}

impl<V: Variant, P: PublicKey> Message<V, P> {
    /// Returns an upper bound on the encoded size of a message for at most `max_participants`
    /// participants.
    pub fn max_encode_size(max_participants: NonZeroU32) -> usize {
        let dealer =
            DealerPubMsg::<V>::max_encode_size(max_participants) + DealerPrivMsg::MAX_ENCODE_SIZE;
        dealer.max(PlayerAck::<P>::MAX_ENCODE_SIZE) + u8::SIZE
    }
}

impl<V: Variant, P: PublicKey> Read for Message<V, P> {
    type Cfg = NonZeroU32;

    fn read_cfg(reader: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let tag = u8::read(reader)?;
        match tag {
            0 => {
                let pub_msg = DealerPubMsg::read_cfg(reader, cfg)?;
                let priv_msg = DealerPrivMsg::read(reader)?;
                Ok(Self::Dealer(pub_msg, priv_msg))
            }
            1 => {
                let ack = PlayerAck::read(reader)?;
                Ok(Self::Ack(ack))
            }
            n => Err(CodecError::InvalidEnum(n)),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant, P: PublicKey> arbitrary::Arbitrary<'_> for Message<V, P>
where
    DealerPubMsg<V>: for<'a> arbitrary::Arbitrary<'a>,
    PlayerAck<P>: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(if u.arbitrary::<bool>()? {
            Self::Dealer(u.arbitrary()?, u.arbitrary()?)
        } else {
            Self::Ack(u.arbitrary()?)
        })
    }
}

#[cfg(all(test, feature = "arbitrary"))]
mod conformance {
    use super::*;
    use crate::dkg::network::Addresses;
    use commonware_codec::conformance::CodecConformance;
    use commonware_cryptography::{bls12381::primitives::variant::MinSig, ed25519};

    commonware_conformance::conformance_tests! {
        CodecConformance<EpochOutcome>,
        CodecConformance<Participants<ed25519::PublicKey>>,
        CodecConformance<EpochInfo<MinSig, ed25519::PublicKey>> => 8192,
        CodecConformance<EpochInfo<MinSig, ed25519::PublicKey, Addresses<ed25519::PublicKey>>> => 8192,
        CodecConformance<Payload<MinSig, ed25519::PublicKey>> => 8192,
        CodecConformance<Payload<MinSig, ed25519::PublicKey, Addresses<ed25519::PublicKey>>> => 8192,
        CodecConformance<Message<MinSig, ed25519::PublicKey>>,
    }
}
