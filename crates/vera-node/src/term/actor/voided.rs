//! A backup learning that a later term voids its newest blocks.

use commonware_p2p::{Receiver, Sender};
use vera_domain::{PublicKey, TermChange};

use super::{Actor, Status, TermRefusal};

impl<S, R> Actor<S, R>
where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
{
    /// Stop a backup whose blocks the term of `status`'s certificate voids.
    ///
    /// The active device tells a backup its status before it turns the
    /// backup away for holding blocks it does not. A certificate there of a
    /// later term than this backup holds, naming another device, that
    /// verifies and voids this device's newest block is stored, and the
    /// node ends with [`TermRefusal::LaterTerm`]: its next start rewinds the
    /// directory to the cut.
    pub(super) fn notice(&mut self, status: &Status) {
        let (true, Some(authorization)) = (self.backup, status.authorization()) else {
            return;
        };
        let Some(certificate) = authorization.classical().cloned() else {
            return;
        };
        let Ok(this) = self.this_device() else {
            return;
        };
        let change = certificate.change;
        let held = self.view.guard.term();
        let stored = self.record.change().map_or(0, |stored| stored.term);
        if change.term <= held.max(stored)
            || change.holder == this
            || !self.voided(&change)
            || self.verify_authorization(&authorization).is_err()
        {
            return;
        }
        if let Err(error) = self.store(authorization) {
            tracing::error!(%error, "term certificate could not be stored");
            return;
        }
        tracing::warn!(
            term = change.term,
            cut = change.cut.height,
            "a later term voids this backup's newest blocks; the next start rewinds to its cut"
        );
        let _ = self.refused.send(TermRefusal::LaterTerm {
            height: change.cut.height + 1,
            term: change.term,
            held,
            certificate: Some(Box::new(certificate)),
        });
    }

    /// Whether `change` voids this device's newest block: its block at the
    /// cut's height is another block, or it holds blocks above the cut in a
    /// lower term. A device below the cut cannot tell.
    fn voided(&self, change: &TermChange) -> bool {
        let head = self.head();
        let cut = change.cut;
        if head.height < cut.height {
            return false;
        }
        let at_cut = match head.height == cut.height {
            true => Some(head.block),
            false => (self.blocks)(cut.height).ok().flatten(),
        };
        if at_cut.is_some_and(|block| block != cut.block) {
            return true;
        }
        let newest = self.view.guard.tip().map_or(0, |(_, term)| term);
        head.height > cut.height && newest < change.term
    }
}
