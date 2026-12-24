//! Public epoch artifacts encoded in Vera blocks. Adapted from Commonware Glue (MIT).

use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize, MaxEncodeSize, RangeCfg, Read, ReadExt, Write,
};
use commonware_consensus::{Block, types::Epoch};
use commonware_cryptography::{
    PublicKey,
    bls12381::{
        dkg::feldman_desmedt::{Output, SignedDealerLog},
        primitives::{sharing::ModeVersion, variant::Variant},
    },
};
use commonware_utils::{Array, Widen, ordered::Set, sequence::Unit};
use std::{fmt::Debug, num::NonZeroU32};
use thiserror::Error;

/// A [`Block`] that may carry a reshare [`Payload`].
pub trait ReshareBlock: Block {
    /// BLS variant used by the DKG payload.
    type Variant: Variant;

    /// Participant public key type carried by DKG payloads.
    type PublicKey: PublicKey;

    /// Transport directory type carried by this block's epoch artifacts.
    type Directory: Directory<Self::PublicKey>;

    /// Returns the [`Payload`] carried by this block, if any.
    fn payload(&self) -> Option<Payload<Self::Variant, Self::PublicKey, Self::Directory>>;
}

/// Epoch-scoped reachability data for DKG participants, carried in-band by
/// [`EpochInfo`].
///
/// A directory is part of the agreed epoch artifact, so all honest nodes use the
/// same directory for an epoch. It MUST contain exactly the epoch's dealers,
/// players, and next players. Decoding an
/// [`EpochInfo`] rejects a directory for which
/// [`matches`](Self::matches) returns `false`.
pub trait Directory<N: Array>:
    Clone + Debug + Eq + Send + Sync + 'static + Read + Write + EncodeSize
{
    /// Derives codec configuration for a directory containing exactly `peers`.
    fn codec_config(peers: &Set<N>) -> Self::Cfg;

    /// Returns an upper bound on the encoded size of a directory containing at most `peers` peers.
    fn max_encode_size(peers: usize) -> usize;

    /// Returns whether the directory contains exactly `peers`.
    fn matches(&self, peers: &Set<N>) -> bool;
}

/// Key-only directory for transports that dial by public key alone.
impl<N: Array> Directory<N> for Unit {
    fn codec_config(_: &Set<N>) -> Self::Cfg {}

    fn max_encode_size(_: usize) -> usize {
        Self::MAX_ENCODE_SIZE
    }

    fn matches(&self, _: &Set<N>) -> bool {
        true
    }
}

/// Result of a DKG or reshare ceremony.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub enum EpochOutcome {
    /// The ceremony produced a new public output.
    Success,
    /// The ceremony failed, and the previous public output carries forward.
    Failure,
}

impl Write for EpochOutcome {
    fn write(&self, writer: &mut impl BufMut) {
        let tag = match self {
            Self::Success => 0u8,
            Self::Failure => 1u8,
        };
        tag.write(writer);
    }
}

impl FixedSize for EpochOutcome {
    const SIZE: usize = u8::SIZE;
}

impl Read for EpochOutcome {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        match u8::read(reader)? {
            0 => Ok(Self::Success),
            1 => Ok(Self::Failure),
            n => Err(CodecError::InvalidEnum(n)),
        }
    }
}

/// Participants for a DKG/reshare epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Participants<P: PublicKey> {
    /// Peers that distribute dealings in this epoch.
    pub dealers: Set<P>,
    /// Peers that receive shares in this epoch.
    pub players: Set<P>,
    /// Players of the next epoch, tracked early for connectivity.
    pub next_players: Set<P>,
}

/// Reasons [`Participants::validate`] rejects a participant set.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParticipantsError {
    /// The dealer set is empty.
    #[error("dealers must not be empty")]
    EmptyDealers,
    /// The player set is empty.
    #[error("players must not be empty")]
    EmptyPlayers,
    /// A participant set (dealers, players, or next players) has `actual` members, more than
    /// `max`.
    #[error("too many participants: {actual} > {max}")]
    TooManyParticipants {
        /// Number of entries supplied.
        actual: usize,
        /// Configured bound for each set.
        max: usize,
    },
    /// In reshare round zero, the dealers are not exactly the previous output's players.
    #[error("round-zero reshare dealers must equal previous output players")]
    InitialReshareDealers,
    /// In a later reshare round, a dealer is not one of the previous output's players.
    #[error("reshare dealer is not a previous player")]
    UnknownReshareDealer,
}

impl<P: PublicKey> Participants<P> {
    /// Checks that the participants are usable for `round`.
    ///
    /// Returns [`ParticipantsError::EmptyDealers`] or [`ParticipantsError::EmptyPlayers`]
    /// for an empty set, and [`ParticipantsError::TooManyParticipants`] if any set exceeds
    /// `max_participants`. With a `previous` output, round zero requires the dealers to
    /// equal its players ([`ParticipantsError::InitialReshareDealers`]), and later rounds
    /// require every dealer to be one of its players
    /// ([`ParticipantsError::UnknownReshareDealer`]). Returns `Ok(())` otherwise.
    pub fn validate<V: Variant>(
        &self,
        max_participants: NonZeroU32,
        previous: Option<&Output<V, P>>,
        round: u64,
    ) -> Result<(), ParticipantsError> {
        if self.dealers.is_empty() {
            return Err(ParticipantsError::EmptyDealers);
        }
        if self.players.is_empty() {
            return Err(ParticipantsError::EmptyPlayers);
        }

        let max = max_participants.get() as usize;
        for actual in [
            self.dealers.len(),
            self.players.len(),
            self.next_players.len(),
        ] {
            if actual > max {
                return Err(ParticipantsError::TooManyParticipants { actual, max });
            }
        }

        let Some(previous) = previous else {
            return Ok(());
        };

        if round == 0 {
            if &self.dealers != previous.players() {
                return Err(ParticipantsError::InitialReshareDealers);
            }
            return Ok(());
        }

        if self
            .dealers
            .iter()
            .any(|dealer| previous.players().position(dealer).is_none())
        {
            return Err(ParticipantsError::UnknownReshareDealer);
        }

        Ok(())
    }
}

impl<P: PublicKey> Write for Participants<P> {
    fn write(&self, writer: &mut impl BufMut) {
        self.dealers.write(writer);
        self.players.write(writer);
        self.next_players.write(writer);
    }
}

impl<P: PublicKey> EncodeSize for Participants<P> {
    fn encode_size(&self) -> usize {
        self.dealers.encode_size() + self.players.encode_size() + self.next_players.encode_size()
    }
}

impl<P: PublicKey> Read for Participants<P> {
    /// Maximum number of participants accepted in any single set.
    type Cfg = NonZeroU32;

    fn read_cfg(reader: &mut impl Buf, max: &Self::Cfg) -> Result<Self, CodecError> {
        let cfg = (RangeCfg::new(0..=max.get() as usize), ());
        Ok(Self {
            dealers: Set::read_cfg(reader, &cfg)?,
            players: Set::read_cfg(reader, &cfg)?,
            next_players: Set::read_cfg(reader, &cfg)?,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<P: PublicKey> arbitrary::Arbitrary<'_> for Participants<P>
where
    P: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            dealers: u.arbitrary()?,
            players: u.arbitrary()?,
            next_players: u.arbitrary()?,
        })
    }
}

/// The public description of an epoch.
///
/// It holds the epoch's threshold output, the participant sets that output does not
/// carry, and the transport [`Directory`] for every peer of the epoch. Genesis carries the
/// [`EpochInfo`] for epoch 0, and the final block of each epoch carries the [`EpochInfo`]
/// for the next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochInfo<V: Variant, P: PublicKey, D: Directory<P> = Unit> {
    /// Outcome of the ceremony that produced this artifact (on
    /// [`EpochOutcome::Failure`], `output` is the previous output carried forward).
    pub outcome: EpochOutcome,
    /// Epoch this artifact describes.
    pub epoch: Epoch,
    /// Public threshold output whose players are this epoch's dealers.
    pub output: Output<V, P>,
    /// Peers that receive shares in this epoch.
    pub players: Set<P>,
    /// Players of the next epoch, tracked early for connectivity.
    pub next_players: Set<P>,
    /// Transport directory containing exactly this epoch's dealers, players,
    /// and next players.
    pub directory: D,
}

impl<V: Variant, P: PublicKey, D: Directory<P>> EpochInfo<V, P, D> {
    /// Returns an upper bound on the encoded size of an artifact whose participant sets each hold
    /// at most `max_participants` participants.
    pub fn max_encode_size(max_participants: NonZeroU32) -> usize {
        let participants: usize = Widen::widen(max_participants.get());
        let set = Set::<P>::max_encode_size(participants);

        // The directory names the union of the output's players, the players, and the next
        // players.
        let directory = D::max_encode_size(3 * participants);
        Output::<V, P>::max_encode_size(max_participants)
            + EpochOutcome::MAX_ENCODE_SIZE
            + Epoch::MAX_ENCODE_SIZE
            + set * 2
            + directory
    }

    /// Returns the epoch's participants, with the output's players as dealers.
    pub fn participants(&self) -> Participants<P> {
        Participants {
            dealers: self.output.players().clone(),
            players: self.players.clone(),
            next_players: self.next_players.clone(),
        }
    }
}

impl<V: Variant, P: PublicKey, D: Directory<P>> Write for EpochInfo<V, P, D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.outcome.write(buf);
        self.epoch.write(buf);
        self.output.write(buf);
        self.players.write(buf);
        self.next_players.write(buf);
        self.directory.write(buf);
    }
}

impl<V: Variant, P: PublicKey, D: Directory<P>> EncodeSize for EpochInfo<V, P, D> {
    fn encode_size(&self) -> usize {
        self.outcome.encode_size()
            + self.epoch.encode_size()
            + self.output.encode_size()
            + self.players.encode_size()
            + self.next_players.encode_size()
            + self.directory.encode_size()
    }
}

impl<V: Variant, P: PublicKey, D: Directory<P>> Read for EpochInfo<V, P, D> {
    /// Maximum entries accepted in each participant set and maximum supported
    /// sharing mode version.
    type Cfg = (NonZeroU32, ModeVersion);

    fn read_cfg(
        buf: &mut impl Buf,
        (max_participants, max_supported_mode): &Self::Cfg,
    ) -> Result<Self, CodecError> {
        let outcome = EpochOutcome::read(buf)?;
        let epoch = Epoch::read(buf)?;
        let output = Output::<V, P>::read_cfg(buf, &(*max_participants, *max_supported_mode))?;
        let players = Set::read_cfg(
            buf,
            &(RangeCfg::new(0..=max_participants.get() as usize), ()),
        )?;
        let next_players = Set::read_cfg(
            buf,
            &(RangeCfg::new(0..=max_participants.get() as usize), ()),
        )?;
        let peers = Set::from_iter_dedup(
            output
                .players()
                .iter()
                .chain(players.iter())
                .chain(next_players.iter())
                .cloned(),
        );
        let directory = D::read_cfg(buf, &D::codec_config(&peers))?;
        if !directory.matches(&peers) {
            return Err(CodecError::Invalid(
                "EpochInfo",
                "directory does not match participants",
            ));
        }
        Ok(Self {
            outcome,
            epoch,
            output,
            players,
            next_players,
            directory,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant, P: PublicKey, D: Directory<P>> arbitrary::Arbitrary<'_> for EpochInfo<V, P, D>
where
    P: for<'a> arbitrary::Arbitrary<'a>,
    D: for<'a> arbitrary::Arbitrary<'a>,
    Output<V, P>: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            outcome: u.arbitrary()?,
            epoch: u.arbitrary()?,
            output: u.arbitrary()?,
            players: u.arbitrary()?,
            next_players: u.arbitrary()?,
            directory: u.arbitrary()?,
        })
    }
}

/// A public reshare artifact carried by an application block.
#[derive(Debug)]
pub enum Payload<V: Variant, P: PublicKey, D: Directory<P> = Unit> {
    /// A signed dealer log, carried from the epoch midpoint up to, but not including, the
    /// final block.
    DealerLog(SignedDealerLog<V, P>),
    /// An epoch's [`EpochInfo`]: epoch zero's in genesis (and in a one-shot DKG's final
    /// block), and otherwise the next epoch's in the final block of the current epoch.
    EpochInfo(EpochInfo<V, P, D>),
}

impl<V: Variant, P: PublicKey, D: Directory<P>> Clone for Payload<V, P, D> {
    fn clone(&self) -> Self {
        match self {
            Self::DealerLog(log) => Self::DealerLog(log.clone()),
            Self::EpochInfo(info) => Self::EpochInfo(info.clone()),
        }
    }
}

impl<V: Variant, P: PublicKey, D: Directory<P>> PartialEq for Payload<V, P, D> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::DealerLog(a), Self::DealerLog(b)) => a == b,
            (Self::EpochInfo(a), Self::EpochInfo(b)) => a == b,
            _ => false,
        }
    }
}

impl<V: Variant, P: PublicKey, D: Directory<P>> Eq for Payload<V, P, D> {}

impl<V: Variant, P: PublicKey, D: Directory<P>> Write for Payload<V, P, D> {
    fn write(&self, writer: &mut impl BufMut) {
        match self {
            Self::DealerLog(log) => {
                0u8.write(writer);
                log.write(writer);
            }
            Self::EpochInfo(info) => {
                1u8.write(writer);
                info.write(writer);
            }
        }
    }
}

impl<V: Variant, P: PublicKey, D: Directory<P>> EncodeSize for Payload<V, P, D> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::DealerLog(log) => log.encode_size(),
            Self::EpochInfo(info) => info.encode_size(),
        }
    }
}

impl<V: Variant, P: PublicKey, D: Directory<P>> Payload<V, P, D> {
    /// Returns an upper bound on the encoded size of a payload for at most `max_participants`
    /// participants.
    pub fn max_encode_size(max_participants: NonZeroU32) -> usize {
        let log = SignedDealerLog::<V, P>::max_encode_size(max_participants);
        let info = EpochInfo::<V, P, D>::max_encode_size(max_participants);
        log.max(info) + u8::SIZE
    }
}

impl<V: Variant, P: PublicKey, D: Directory<P>> Read for Payload<V, P, D> {
    /// Maximum entries accepted in each participant set and maximum supported
    /// sharing mode version.
    type Cfg = (NonZeroU32, ModeVersion);

    fn read_cfg(reader: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        match u8::read(reader)? {
            0 => Ok(Self::DealerLog(SignedDealerLog::read_cfg(reader, &cfg.0)?)),
            1 => Ok(Self::EpochInfo(EpochInfo::read_cfg(reader, cfg)?)),
            n => Err(CodecError::InvalidEnum(n)),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant, P: PublicKey, D: Directory<P>> arbitrary::Arbitrary<'_> for Payload<V, P, D>
where
    SignedDealerLog<V, P>: for<'a> arbitrary::Arbitrary<'a>,
    EpochInfo<V, P, D>: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(if u.arbitrary::<bool>()? {
            Self::DealerLog(u.arbitrary()?)
        } else {
            Self::EpochInfo(u.arbitrary()?)
        })
    }
}
