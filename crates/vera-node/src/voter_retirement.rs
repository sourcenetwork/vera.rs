//! Durable, explicitly armed retirement at a certified successor boundary.

use std::{fs::File, io::Read as _, path::Path};

use alloy_primitives::B256;
use vera_domain::{Block, Mldsa65TransitionTrust, TermCut};
#[cfg(feature = "post-quantum")]
use vera_domain::{BlockId, PublicKey};
use vera_modules::vera::devices::DeviceSet;

const FILE: &str = "planned-voter-retirement.json";

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VoterRetirement {
    version: u8,
    pub genesis: B256,
    pub participant: B256,
    pub from: (B256, u64),
    pub to: (B256, u64),
    pub term: u64,
    pub epoch: u64,
    pub predecessor: B256,
    pub successor: B256,
    pub boundary: Option<B256>,
}

impl VoterRetirement {
    pub(crate) fn load(home: &Path) -> anyhow::Result<Option<Self>> {
        let file = match File::open(home.join(FILE)) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut bytes = Vec::new();
        file.take(4097).read_to_end(&mut bytes)?;
        anyhow::ensure!(
            bytes.len() <= 4096,
            "voter retirement intent exceeds its size limit"
        );
        let intent: Self = serde_json::from_slice(&bytes)?;
        anyhow::ensure!(
            intent.version == 1,
            "unknown voter retirement intent version"
        );
        Ok(Some(intent))
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn arm(self, home: &Path) -> anyhow::Result<()> {
        if let Some(existing) = Self::load(home)? {
            anyhow::ensure!(
                existing == self,
                "a different voter retirement is already recorded"
            );
            return Ok(());
        }
        self.store(home)
    }

    pub(crate) fn store(&self, home: &Path) -> anyhow::Result<()> {
        vera_cli::write_durable(home.join(FILE), &serde_json::to_vec(self)?)?;
        Ok(())
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn new(
        genesis: BlockId,
        participant: PublicKey,
        devices: (&DeviceSet, B256, B256),
        term: u64,
        epoch: u64,
        commitments: (B256, B256),
    ) -> anyhow::Result<Self> {
        let (devices, from, to) = devices;
        let admission = |key: B256| {
            devices
                .get(&key.0)
                .filter(|entry| entry.removed.is_none())
                .map(|entry| entry.admission)
                .ok_or_else(|| {
                    anyhow::anyhow!("planned voter retirement requires an admitted device")
                })
        };
        anyhow::ensure!(
            from != to,
            "planned retirement must name a different holder"
        );
        Ok(Self {
            version: 1,
            genesis: genesis.0,
            participant: crate::term::device_id(&participant),
            from: (from, admission(from)?),
            to: (to, admission(to)?),
            term,
            epoch,
            predecessor: commitments.0,
            successor: commitments.1,
            boundary: None,
        })
    }

    pub(crate) fn check(
        &self,
        schedule: &Mldsa65TransitionTrust,
        boundary: &Block,
        devices: Option<&DeviceSet>,
    ) -> anyhow::Result<TermCut> {
        let previous = self
            .epoch
            .checked_sub(1)
            .and_then(|epoch| schedule.checkpoint_at(epoch))
            .ok_or_else(|| anyhow::anyhow!("retiring voter has no authenticated predecessor"))?;
        let next = schedule
            .checkpoint_at(self.epoch)
            .ok_or_else(|| anyhow::anyhow!("retiring voter has no authenticated successor"))?;
        let key = |checkpoint: &vera_domain::Mldsa65Checkpoint| {
            checkpoint
                .validators
                .iter()
                .find(|(identity, _)| crate::term::device_id(identity) == self.participant)
                .map(|(_, key)| *key)
        };
        let block = boundary.id().0;
        anyhow::ensure!(
            schedule.genesis().0 == self.genesis
                && previous.commitment() == self.predecessor
                && next.commitment() == self.successor
                && key(previous).is_some()
                && key(next).is_some()
                && key(previous) != key(next)
                && boundary.term == self.term
                && self.boundary.is_none_or(|expected| expected == block),
            "certified boundary differs from the armed voter retirement",
        );
        if let Some(devices) = devices {
            for (device, admission) in [self.from, self.to] {
                anyhow::ensure!(
                    devices.get(&device.0).is_some_and(
                        |entry| entry.removed.is_none() && entry.admission == admission
                    ),
                    "planned voter retirement device admission changed",
                );
            }
        }
        Ok(TermCut {
            height: boundary.height,
            block,
        })
    }
}
