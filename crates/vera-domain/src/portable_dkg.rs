//! Block DKG wire artifacts for targets without the Commonware Glue runtime.

use bytes::BufMut;
use commonware_codec::{Buf, EncodeSize, Error, RangeCfg, Read, ReadExt, Write};
use commonware_consensus::types::Epoch;
use commonware_cryptography::{
    bls12381::dkg::feldman_desmedt::{Output, SignedDealerLog},
    ed25519::PublicKey,
};
use commonware_utils::ordered::Set;

use crate::{DkgPayloadCfg, DkgVariant};

/// Epoch artifact in the block wire format. Vera uses a zero-byte directory.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_arch = "wasm32"), allow(unreachable_pub))]
pub struct EpochInfo {
    /// Whether the ceremony failed and retained the previous output.
    pub failed: bool,
    /// Epoch described by the artifact.
    pub epoch: Epoch,
    /// Public threshold output and its participants.
    pub output: Output<DkgVariant, PublicKey>,
    /// Members receiving shares in this epoch.
    pub players: Set<PublicKey>,
    /// Members expected in the next epoch.
    pub next_players: Set<PublicKey>,
}

/// Commonware Glue's DKG payload wire format with Vera's concrete key and directory types.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(not(target_arch = "wasm32"), allow(unreachable_pub))]
pub enum Payload {
    /// Signed dealer log.
    DealerLog(SignedDealerLog<DkgVariant, PublicKey>),
    /// Public artifact for the next epoch.
    EpochInfo(EpochInfo),
}

impl Eq for Payload {}

impl Write for Payload {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::DealerLog(log) => {
                0_u8.write(buf);
                log.write(buf);
            }
            Self::EpochInfo(info) => {
                1_u8.write(buf);
                u8::from(info.failed).write(buf);
                info.epoch.write(buf);
                info.output.write(buf);
                info.players.write(buf);
                info.next_players.write(buf);
            }
        }
    }
}

impl EncodeSize for Payload {
    fn encode_size(&self) -> usize {
        match self {
            Self::DealerLog(log) => 1 + log.encode_size(),
            Self::EpochInfo(info) => {
                2 + info.epoch.encode_size()
                    + info.output.encode_size()
                    + info.players.encode_size()
                    + info.next_players.encode_size()
            }
        }
    }
}

impl Read for Payload {
    type Cfg = DkgPayloadCfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, Error> {
        match u8::read(buf)? {
            0 => Ok(Self::DealerLog(SignedDealerLog::read_cfg(buf, &cfg.0)?)),
            1 => {
                let failed = match u8::read(buf)? {
                    0 => false,
                    1 => true,
                    tag => return Err(Error::InvalidEnum(tag)),
                };
                let bounds = (RangeCfg::new(0..=cfg.0.get() as usize), ());
                Ok(Self::EpochInfo(EpochInfo {
                    failed,
                    epoch: Epoch::read(buf)?,
                    output: Output::read_cfg(buf, cfg)?,
                    players: Set::read_cfg(buf, &bounds)?,
                    next_players: Set::read_cfg(buf, &bounds)?,
                }))
            }
            tag => Err(Error::InvalidEnum(tag)),
        }
    }
}
