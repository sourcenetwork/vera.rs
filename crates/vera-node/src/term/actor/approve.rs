//! A device's own approval of a term change.

use commonware_codec::DecodeExt as _;
use commonware_p2p::{Receiver, Sender};
use vera_domain::{DeviceApproval, PublicKey, TermChange, TermError};

use super::{Actor, TermRefusal};

impl<S, R> Actor<S, R>
where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
{
    /// Sign `change` with this device's transport key.
    ///
    /// Two approvals move the active role, so a device signs only what it
    /// can stand behind. The active device gives the role up by announcing
    /// a handover and approves that change alone. A backup approves a holder
    /// its state lists and a cut that voids none of its own blocks.
    pub(super) fn approve(&self, change: &TermChange) -> Result<DeviceApproval, TermRefusal> {
        let key = &self.switching()?.device_key;
        if change.genesis_id != self.genesis_id {
            return Err(TermError::Deployment.into());
        }
        let held = self
            .seen()
            .max(self.record.change().map_or(0, |held| held.term));
        if change.term <= held {
            return Err(TermRefusal::Stale {
                offered: change.term,
                held,
            });
        }
        if self.backup {
            self.stands_behind(change)?;
        } else if self.record.handed_over != Some(*change) {
            return Err(TermRefusal::Active);
        }
        let seed: [u8; 32] = key
            .encode()
            .as_slice()
            .try_into()
            .map_err(|_| TermRefusal::Policy("transport key is not a 32-byte seed".into()))?;
        let seed = zeroize::Zeroizing::new(seed);
        Ok(DeviceApproval::sign(&seed, change))
    }

    fn stands_behind(&self, change: &TermChange) -> Result<(), TermRefusal> {
        if !self.lists(&change.holder)? {
            return Err(
                PublicKey::decode(commonware_codec::Copying(change.holder.as_slice())).map_or(
                    TermRefusal::Certificate(TermError::Holder(change.holder)),
                    |holder| TermRefusal::UnknownDevice(Box::new(holder)),
                ),
            );
        }
        let head = self.head();
        if head.height > change.cut.height {
            return Err(TermRefusal::NotAtCut {
                head: head.height,
                cut: change.cut.height,
            });
        }
        if head.height == change.cut.height && head.block != change.cut.block {
            return Err(TermRefusal::Diverged {
                height: change.cut.height,
            });
        }
        Ok(())
    }
}
