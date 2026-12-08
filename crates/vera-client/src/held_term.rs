//! The term this client holds, and the check of a home's signer against it.
//!
//! A home finalizes with one signature by any device key its epoch's
//! committee lists. A client that holds a verified term certificate refuses
//! a revision of that term signed by a device other than its holder, as the
//! light client does; a revision of another term is accepted from any listed
//! key.

use std::sync::RwLock;

use vera_domain::{Block, FinalityTrust, LightBlock, LightBlockError, TermChange};

use crate::VeraClient;

/// The change of the newest term certificate this client holds.
#[derive(Debug, Default)]
pub(crate) struct HeldTerm(RwLock<Option<TermChange>>);

impl HeldTerm {
    fn hold(&self, change: TermChange) {
        let mut held = self.0.write().expect("held term lock poisoned");
        if held.is_none_or(|held| held.term < change.term) {
            *held = Some(change);
        }
    }

    fn get(&self) -> Option<TermChange> {
        *self.0.read().expect("held term lock poisoned")
    }
}

/// A finality trust whose home revisions of the held term must carry the
/// holder's signature.
pub(crate) struct HolderChecked<'a, T> {
    trust: &'a T,
    held: Option<TermChange>,
}

impl<T: FinalityTrust> FinalityTrust for HolderChecked<'_, T> {
    fn finalized_block(&self, light: &LightBlock) -> Result<Block, LightBlockError> {
        #[cfg(feature = "post-quantum")]
        return self.finalized_block_signed(light).map(|(block, _)| block);
        #[cfg(not(feature = "post-quantum"))]
        return self.trust.finalized_block(light);
    }

    #[cfg(feature = "post-quantum")]
    fn finalized_block_signed(
        &self,
        light: &LightBlock,
    ) -> Result<(Block, Option<vera_domain::HomeSigner>), LightBlockError> {
        let (block, signer) = self.trust.finalized_block_signed(light)?;
        if let (Some(change), Some(signer)) = (&self.held, &signer) {
            check_holder(change, signer)?;
        }
        Ok((block, signer))
    }
}

/// Refuse `signer` when it signed a block of `change`'s term and is not that
/// term's holder.
#[cfg(feature = "post-quantum")]
pub(crate) fn check_holder(
    change: &TermChange,
    signer: &vera_domain::HomeSigner,
) -> Result<(), LightBlockError> {
    if change.term != signer.term || change.holder.as_slice() == signer.device.as_ref() {
        Ok(())
    } else {
        Err(LightBlockError::NotTermHolder { term: signer.term })
    }
}

impl VeraClient {
    /// Hold `change`, the change of a term certificate the caller verified,
    /// unless a later term is held. Certified reads then refuse a home
    /// revision of its term that a device other than its holder signed.
    ///
    /// [`Self::verify_term_certificate`] and
    /// [`Self::read_hybrid_term_evidence`] hold the change they verify.
    pub fn hold_term(&self, change: TermChange) {
        self.held_term.hold(change);
    }

    /// The change of the newest term this client holds.
    #[must_use]
    pub fn held_term(&self) -> Option<TermChange> {
        self.held_term.get()
    }

    /// `trusted`, with home revisions of the held term refused unless its
    /// holder signed them.
    pub(crate) fn holder_checked<'a, T>(&self, trusted: &'a T) -> HolderChecked<'a, T> {
        HolderChecked {
            trust: trusted,
            held: self.held_term.get(),
        }
    }

    /// Verify `revision` under `trusted` and name the home device whose key
    /// finalized it, when its epoch is a home's.
    ///
    /// A revision of the held term signed by another device is refused with
    /// [`LightBlockError::NotTermHolder`]. A caller holding a certificate of
    /// another term compares the signer with that certificate's holder.
    #[cfg(feature = "post-quantum")]
    pub fn verify_signed_revision(
        &self,
        revision: &LightBlock,
        trusted: &impl FinalityTrust,
    ) -> Result<(Block, Option<vera_domain::HomeSigner>), crate::ClientError> {
        Ok(self
            .holder_checked(trusted)
            .finalized_block_signed(revision)?)
    }
}

#[cfg(all(test, feature = "post-quantum"))]
#[path = "held_term_tests.rs"]
mod tests;
