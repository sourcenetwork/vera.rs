//! Which device may sign a home's block, as far as a verifier knows the home's terms.
//!
//! A home finalizes with one signature by a device key its epoch's committee
//! lists, and only the device that holds the term of a block may sign it. The
//! holder of term 0 is the home's creator; the holder of a later term is the
//! device its certificate names, from the block after the certificate's cut.
//! A verifier judges a signer against the terms it holds: the creator, when
//! it knows it, and the changes of the certificates it verified.

use std::collections::BTreeMap;

use commonware_codec::{Copying, DecodeExt as _};

use super::LightBlockError;
use crate::{PublicKey, TermChange};

/// The device whose key finalized a home's block, and the term and height
/// of the block it signed.
///
/// A home finalizes with one signature by a device key its committee lists,
/// and only the holder of a block's term may sign it. A verifier judges the
/// signer against the terms it holds ([`HomeTerms::judge`]), or
/// compares it with a holder it knows ([`HomeSigner::check_holder`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeSigner {
    /// Identity of the device whose voter key signed.
    pub device: PublicKey,
    /// Term of the certified block: the requested block or its certifying descendant.
    pub term: u64,
    /// Height of the certified block.
    pub height: u64,
}

impl HomeSigner {
    /// Refuse the signature unless `holder` is the device that signed.
    pub fn check_holder(&self, holder: &PublicKey) -> Result<(), LightBlockError> {
        if &self.device == holder {
            Ok(())
        } else {
            Err(LightBlockError::NotTermHolder { term: self.term })
        }
    }
}

/// Whether the device that signed a home's block is known to hold its term.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HomeStanding {
    /// The verifier knows the holder of the block's term, and it signed.
    Holder,
    /// The block is in an earlier term than the newest the verifier holds,
    /// at or below every later cut it knows, and the verifier does not know
    /// who held that term.
    Unknown,
}

/// The terms of a home a verifier holds.
///
/// It keeps the creator and the change of every certificate it was given.
/// Without either it knows no holder: [`Self::judge`] then answers
/// [`HomeStanding::Unknown`] for term 0 and refuses every later term.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HomeTerms {
    creator: Option<PublicKey>,
    changes: BTreeMap<u64, TermChange>,
    followed: bool,
}

impl HomeTerms {
    /// A verifier that knows neither the creator nor a certificate.
    #[must_use]
    pub const fn unknown() -> Self {
        Self {
            creator: None,
            changes: BTreeMap::new(),
            followed: false,
        }
    }

    /// The terms of a home whose creator, the holder of term 0, is `creator`.
    #[must_use]
    pub const fn new(creator: PublicKey) -> Self {
        Self {
            creator: Some(creator),
            changes: BTreeMap::new(),
            followed: false,
        }
    }

    /// Hold `change`, the change of a term certificate the caller verified.
    /// A change already held for its term stays.
    pub fn hold(&mut self, change: TermChange) {
        self.insert(change);
    }

    pub(super) fn insert(&mut self, change: TermChange) -> bool {
        if let std::collections::btree_map::Entry::Vacant(entry) = self.changes.entry(change.term) {
            entry.insert(change);
            true
        } else {
            false
        }
    }

    /// As [`Self::hold`], by value.
    #[must_use]
    pub fn holding(mut self, change: TermChange) -> Self {
        self.hold(change);
        self
    }

    /// Accept a changed committee certified in a term whose holder is not
    /// known ([`HomeStanding::Unknown`]).
    ///
    /// Only for a verifier that takes committee evidence from the device it
    /// follows over an authenticated channel, or reads it from its own
    /// storage: that device held the terms since, and a verifier that missed
    /// a term's certificate cannot learn its holder otherwise.
    #[must_use]
    pub const fn from_followed_device(mut self) -> Self {
        self.followed = true;
        self
    }

    /// The home's creator, when this verifier knows it.
    #[must_use]
    pub const fn creator(&self) -> Option<&PublicKey> {
        self.creator.as_ref()
    }

    /// The change of the newest term held.
    #[must_use]
    pub fn newest(&self) -> Option<&TermChange> {
        self.changes.last_key_value().map(|(_, change)| change)
    }

    /// Whether a verified cut block belongs to the predecessor of this change.
    /// A holder replaced before its first write inherits the exact same cut.
    /// The caller must verify the block signature and match its ID and height
    /// to the proposed cut independently.
    #[must_use]
    pub fn permits_cut(&self, change: &TermChange, block_term: u64) -> bool {
        let Some((_, prior)) = self.changes.range(..change.term).next_back() else {
            return block_term == 0 && change.term > 0;
        };
        if change.cut == prior.cut {
            block_term < prior.term
        } else {
            change.cut.height > prior.cut.height && block_term == prior.term
        }
    }

    /// The changes held, in term order.
    pub fn changes(&self) -> impl Iterator<Item = &TermChange> {
        self.changes.values()
    }

    /// The device that holds the newest term held: the creator in term 0.
    #[must_use]
    pub fn current(&self) -> Option<PublicKey> {
        self.newest()
            .map_or_else(|| self.creator.clone(), holder_key)
    }

    /// The device that holds `term`, when this verifier knows it.
    #[must_use]
    pub fn holder(&self, term: u64) -> Option<PublicKey> {
        match self.changes.get(&term) {
            Some(change) => holder_key(change),
            None if term == 0 => self.creator.clone(),
            None => None,
        }
    }

    /// Refuse a block of `term` at `height` that the terms held place nowhere:
    /// a term above the newest held, whose certificate must come first; a
    /// block at or below the cut of its own term; and a block above the cut
    /// of a later term, which that term voids.
    pub fn place(&self, term: u64, height: u64) -> Result<(), LightBlockError> {
        let certified = self.newest().map_or(0, |change| change.term);
        if term > certified {
            return Err(LightBlockError::TermNotCertified { term, certified });
        }
        if let Some(own) = self.changes.get(&term)
            && height <= own.cut.height
        {
            return Err(LightBlockError::TermBelowCut {
                term,
                height,
                cut: own.cut.height,
            });
        }
        self.changes
            .range((std::ops::Bound::Excluded(term), std::ops::Bound::Unbounded))
            .map(|(_, change)| change)
            .filter(|change| height > change.cut.height)
            .min_by_key(|change| change.cut.height)
            .map_or(Ok(()), |later| {
                Err(LightBlockError::VoidedTerm {
                    term,
                    height,
                    voided_by: later.term,
                    cut: later.cut.height,
                })
            })
    }

    /// Judge the device that signed a block of a term at a height.
    ///
    /// Refused are a block [`Self::place`] refuses, and a signer other than
    /// the term's holder, when the holder is known.
    pub fn judge(&self, signer: &HomeSigner) -> Result<HomeStanding, LightBlockError> {
        self.place(signer.term, signer.height)?;
        match self.holder(signer.term) {
            Some(holder) if holder == signer.device => Ok(HomeStanding::Holder),
            Some(_) => Err(LightBlockError::NotTermHolder { term: signer.term }),
            None => Ok(HomeStanding::Unknown),
        }
    }

    /// Verify a block at a later term's cut against the hash the certificate names.
    pub fn check_cut_block(
        &self,
        term: u64,
        height: u64,
        hash: alloy_primitives::B256,
    ) -> Result<(), LightBlockError> {
        for change in self.changes.values() {
            if change.term > term && change.cut.height == height && change.cut.block != hash {
                return Err(LightBlockError::ConflictingTermCut {
                    height,
                    term: change.term,
                });
            }
        }
        Ok(())
    }

    /// Judge both the requested block and its certifying home signature.
    /// A descendant's signature cannot place a voided ancestor on the held branch.
    pub fn verify_revision(
        &self,
        block: &crate::Block,
        signer: &HomeSigner,
        light: &crate::LightBlock,
    ) -> Result<(), LightBlockError> {
        self.require_holder(signer)?;
        self.verify_ancestry(block, &light.artifacts()?.descendants)
    }

    pub(super) fn verify_ancestry(
        &self,
        block: &crate::Block,
        descendants: &[Vec<u8>],
    ) -> Result<(), LightBlockError> {
        self.place(block.term, block.height)?;
        self.check_cut_block(block.term, block.height, block.id().0)?;
        for descendant in descendants {
            let descendant_block = super::decode_block(descendant)?;
            self.place(descendant_block.term, descendant_block.height)?;
            self.check_cut_block(
                descendant_block.term,
                descendant_block.height,
                alloy_primitives::keccak256(descendant),
            )?;
        }
        Ok(())
    }

    /// Require a signature from the independently known holder of its term.
    pub fn require_holder(&self, signer: &HomeSigner) -> Result<(), LightBlockError> {
        match self.judge(signer)? {
            HomeStanding::Holder => Ok(()),
            HomeStanding::Unknown => Err(LightBlockError::TermHolderUnknown { term: signer.term }),
        }
    }

    /// Refuse `signer` as the certifier of a home's next committee.
    ///
    /// A committee that differs from the one before must be certified by the
    /// known holder of the certifying block's term. An unchanged committee
    /// is the one the verifier holds already, so only the refusals of
    /// [`Self::judge`] apply to it.
    pub fn certifies(&self, signer: &HomeSigner, changed: bool) -> Result<(), LightBlockError> {
        match self.judge(signer)? {
            HomeStanding::Unknown if changed && !self.followed => {
                Err(LightBlockError::TermHolderUnknown { term: signer.term })
            }
            HomeStanding::Holder | HomeStanding::Unknown => Ok(()),
        }
    }
}

fn holder_key(change: &TermChange) -> Option<PublicKey> {
    PublicKey::decode(Copying(change.holder.as_slice())).ok()
}

#[cfg(test)]
#[path = "tests/home_terms.rs"]
mod tests;
