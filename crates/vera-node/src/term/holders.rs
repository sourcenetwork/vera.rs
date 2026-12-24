//! Which device holds each term a home's node knows the holder of.

use std::path::Path;

use commonware_codec::{Copying, DecodeExt as _};
use serde::{Deserialize, Serialize};
use vera_domain::{PublicKey, TermChange};

use super::{Authorization, TermRefusal};

const FILE: &str = "term-holders.json";
/// Most changes a directory keeps; the newest stay.
const MAX_KEPT: usize = 1024;

/// The holders of term 0 and of every term whose certificate this node
/// accepted.
///
/// Term 0 is the creator's, the registry's only validator. A later term is
/// the holder its certificate names. A node keeps the change of each
/// certificate it accepted in its directory, so the holder of a replaced
/// term stays known; the holder of a term whose certificate the node never
/// held is not.
#[derive(Clone, Debug)]
pub(crate) struct TermHolders {
    current: PublicKey,
    terms: vera_domain::HomeTerms,
}

/// The changes of the certificates a device accepted, kept in its directory.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    changes: Vec<TermChange>,
}

impl TermHolders {
    pub(crate) fn new(
        creator: PublicKey,
        deciding: Option<&Authorization>,
    ) -> anyhow::Result<Self> {
        Self::of_changes(creator, deciding.map(Authorization::change).copied())
    }

    /// The holders `record` names: the deciding certificate's and, while a
    /// takeover is staged, the certificate's it replaces.
    #[cfg(test)]
    pub(crate) fn of_record(
        creator: PublicKey,
        record: &super::TermRecord,
    ) -> anyhow::Result<Self> {
        Self::of_changes(creator, changes_of(record))
    }

    /// The holders `record` names and those of every certificate `directory`
    /// kept, with the record's added to the directory.
    pub(crate) fn kept(
        creator: PublicKey,
        record: &super::TermRecord,
        directory: &Path,
    ) -> anyhow::Result<Self> {
        let changes = keep(directory, record)?;
        // A staged takeover decides the startup's in-memory scheme, but
        // seating may abandon it, so archive it only when committed.
        Self::of_changes(
            creator,
            changes
                .into_iter()
                .chain(record.taking_over.as_ref().map(|held| *held.change())),
        )
    }

    /// Read archived changes and the latest change accepted by the running node.
    pub(crate) fn accepted(
        creator: PublicKey,
        directory: &Path,
        latest: Option<TermChange>,
    ) -> anyhow::Result<Self> {
        let kept = load_kept(directory)?;
        Self::of_changes(creator, kept.changes.into_iter().chain(latest))
    }

    fn of_changes(
        creator: PublicKey,
        changes: impl IntoIterator<Item = TermChange>,
    ) -> anyhow::Result<Self> {
        let mut terms = vera_domain::HomeTerms::new(creator.clone());
        for change in changes {
            holder_key(&change.holder)?;
            terms.hold(change);
        }
        let current = terms.current().unwrap_or(creator);
        Ok(Self { current, terms })
    }

    #[cfg(test)]
    pub(crate) fn of_parts(creator: PublicKey, deciding: Option<(u64, PublicKey, u64)>) -> Self {
        Self::of_changes(
            creator,
            deciding.map(|(term, holder, cut)| TermChange {
                genesis_id: alloy_primitives::B256::ZERO,
                term,
                holder: super::device_id(&holder),
                cut: vera_domain::TermCut {
                    height: cut,
                    block: alloy_primitives::B256::ZERO,
                },
            }),
        )
        .expect("test holders decode")
    }

    /// The device holding the newest term this node knows.
    pub(crate) const fn current(&self) -> &PublicKey {
        &self.current
    }

    /// The device holding `term`, when this node knows it.
    pub(crate) fn of(&self, term: u64) -> Option<PublicKey> {
        self.terms.holder(term)
    }

    /// The terms as a verifier of the home's committees judges by them.
    pub(crate) const fn terms(&self) -> &vera_domain::HomeTerms {
        &self.terms
    }
}

impl TermHolders {
    /// The refusal of a finalization that `signer` gave, unless `signer` is
    /// the device this node knows to hold the term of the block it signed.
    ///
    /// A term above the newest certificate needs its certificate first; a
    /// block of an earlier term whose certificate this node never held has
    /// no holder it can check, and neither is applied.
    #[cfg(feature = "post-quantum")]
    pub(crate) fn refusal(&self, signer: &vera_domain::HomeSigner) -> Option<TermRefusal> {
        use vera_domain::{HomeStanding, LightBlockError};

        let (height, term) = (signer.height, signer.term);
        match self.terms.judge(signer) {
            Ok(HomeStanding::Holder) => None,
            Ok(HomeStanding::Unknown) => Some(TermRefusal::HolderUnknown { height, term }),
            Err(LightBlockError::NotTermHolder { .. }) => Some(TermRefusal::NotTermHolder {
                height,
                term,
                signer: Box::new(signer.device.clone()),
            }),
            Err(LightBlockError::TermNotCertified { certified, .. }) => {
                Some(TermRefusal::LaterTerm {
                    height,
                    term,
                    held: certified,
                    certificate: None,
                })
            }
            Err(reason) => Some(TermRefusal::Unheld { height, reason }),
        }
    }

    /// The refusal of a block of `term` at `height` that a descendant
    /// certifies, when the terms this node holds place no block of that
    /// term there.
    #[cfg(feature = "post-quantum")]
    pub(crate) fn misplaced(&self, term: u64, height: u64) -> Option<TermRefusal> {
        use vera_domain::LightBlockError;

        match self.terms.place(term, height) {
            Ok(()) => None,
            Err(LightBlockError::TermNotCertified { certified, .. }) => {
                Some(TermRefusal::LaterTerm {
                    height,
                    term,
                    held: certified,
                    certificate: None,
                })
            }
            Err(reason) => Some(TermRefusal::Unheld { height, reason }),
        }
    }
}

#[cfg(test)]
fn changes_of(record: &super::TermRecord) -> impl Iterator<Item = TermChange> {
    [record.certificate.as_ref(), record.taking_over.as_ref()]
        .into_iter()
        .flatten()
        .map(|held| *held.change())
}

/// The changes `directory` kept together with those `record` names, stored
/// again when the record added one.
fn keep(directory: &Path, record: &super::TermRecord) -> anyhow::Result<Vec<TermChange>> {
    let mut kept = load_kept(directory)?;
    let before = kept.changes.len();
    if let Some(change) = record.certificate.as_ref().map(|held| *held.change())
        && !kept.changes.iter().any(|held| held.term == change.term)
    {
        kept.changes.push(change);
    }
    if kept.changes.len() != before {
        kept.changes.sort_by_key(|change| change.term);
        let excess = kept.changes.len().saturating_sub(MAX_KEPT);
        kept.changes.drain(..excess);
        vera_cli::write_durable(directory.join(FILE), &serde_json::to_vec(&kept)?)?;
    }
    Ok(kept.changes)
}

fn load_kept(directory: &Path) -> anyhow::Result<Kept> {
    let path = directory.join(FILE);
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|error| anyhow::anyhow!("term holders {}: {error}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Kept::default()),
        Err(error) => Err(anyhow::anyhow!("term holders {}: {error}", path.display())),
    }
}

fn holder_key(holder: &alloy_primitives::B256) -> anyhow::Result<PublicKey> {
    PublicKey::decode(Copying(holder.as_slice()))
        .map_err(|_| anyhow::anyhow!("the stored term names an invalid holder key"))
}

#[cfg(test)]
mod tests {
    use commonware_cryptography::{Signer as _, ed25519::PrivateKey};

    use super::*;

    fn key(seed: u64) -> PublicKey {
        PrivateKey::from_seed(seed).public_key()
    }

    fn change(term: u64, holder: &PublicKey, cut: u64) -> TermChange {
        TermChange {
            genesis_id: alloy_primitives::B256::ZERO,
            term,
            holder: super::super::device_id(holder),
            cut: vera_domain::TermCut {
                height: cut,
                block: alloy_primitives::B256::ZERO,
            },
        }
    }

    fn certified(change: TermChange) -> Authorization {
        Authorization::Classical(vera_domain::TermCertificate::by_operators(
            change,
            Vec::new(),
        ))
    }

    #[test]
    fn a_node_knows_the_creator_and_the_holder_of_its_newest_term() {
        let creator = key(1);
        let holder = key(2);
        let holders = TermHolders::of_parts(creator.clone(), Some((3, holder.clone(), 30)));
        assert_eq!(holders.of(0), Some(creator.clone()));
        assert_eq!(holders.of(3), Some(holder.clone()));
        assert_eq!(holders.of(2), None);
        assert_eq!(holders.of(4), None);
        assert_eq!(holders.current(), &holder);
        let fresh = TermHolders::of_parts(creator.clone(), None);
        assert_eq!(fresh.of(0), Some(creator.clone()));
        assert_eq!(fresh.of(1), None);
        assert_eq!(fresh.current(), &creator);
    }

    #[test]
    fn a_takeover_keeps_the_holder_of_the_term_it_replaces() {
        let (creator, phone) = (key(1), key(2));
        let record = super::super::TermRecord {
            certificate: Some(certified(change(1, &phone, 10))),
            taking_over: Some(certified(change(2, &creator, 20))),
            ..Default::default()
        };
        let holders = TermHolders::of_record(creator.clone(), &record).unwrap();
        assert_eq!(holders.of(1), Some(phone));
        assert_eq!(holders.of(2), Some(creator.clone()));
        assert_eq!(holders.of(0), Some(creator.clone()));
        assert_eq!(holders.current(), &creator);
    }

    #[test]
    fn a_provisional_takeover_is_not_archived_before_it_commits() {
        let directory = tempfile::tempdir().unwrap();
        let (creator, phone) = (key(1), key(2));
        let mut record = super::super::TermRecord {
            certificate: Some(certified(change(1, &phone, 10))),
            taking_over: Some(certified(change(2, &creator, 20))),
            ..Default::default()
        };
        let staged = TermHolders::kept(creator.clone(), &record, directory.path()).unwrap();
        assert_eq!(staged.current(), &creator);
        assert_eq!(staged.of(1), Some(phone.clone()));
        record.taking_over = None;
        let reopened = TermHolders::kept(creator, &record, directory.path()).unwrap();
        assert_eq!(reopened.of(2), None);
        assert_eq!(reopened.current(), &phone);
    }

    /// F2 (c): the holder of a replaced term stays known across restarts,
    /// so a block labelled with that term is checked against it.
    #[test]
    fn a_directory_keeps_the_holder_of_every_certificate_it_accepted() {
        let directory = tempfile::tempdir().unwrap();
        let (creator, phone, tablet) = (key(1), key(2), key(3));
        let first = super::super::TermRecord {
            certificate: Some(certified(change(1, &phone, 10))),
            ..Default::default()
        };
        let holders = TermHolders::kept(creator.clone(), &first, directory.path()).unwrap();
        assert_eq!(holders.of(1), Some(phone.clone()));

        let second = super::super::TermRecord {
            certificate: Some(certified(change(4, &tablet, 40))),
            ..Default::default()
        };
        let holders = TermHolders::kept(creator.clone(), &second, directory.path()).unwrap();
        assert_eq!(holders.of(1), Some(phone.clone()));
        assert_eq!(holders.of(4), Some(tablet.clone()));
        assert_eq!(holders.current(), &tablet);

        let reopened = TermHolders::kept(
            creator,
            &super::super::TermRecord::default(),
            directory.path(),
        )
        .unwrap();
        assert_eq!(reopened.of(1), Some(phone));
        assert_eq!(reopened.current(), &tablet);
    }

    /// F2 (a) and (c): a finalization is applied only when the device this
    /// node knows to hold the block's term signed it.
    #[cfg(feature = "post-quantum")]
    #[test]
    fn a_signature_is_refused_unless_the_known_holder_of_the_blocks_term_gave_it() {
        use super::super::TermRefusal;

        let (creator, holder, deposed) = (key(1), key(2), key(3));
        let holders = TermHolders::of_parts(creator.clone(), Some((3, holder.clone(), 30)));
        let signed = |device: &PublicKey, term, height| vera_domain::HomeSigner {
            device: device.clone(),
            term,
            height,
        };
        assert!(holders.refusal(&signed(&holder, 3, 31)).is_none());
        assert!(holders.refusal(&signed(&creator, 0, 4)).is_none());
        match holders.refusal(&signed(&deposed, 3, 31)) {
            Some(TermRefusal::NotTermHolder {
                height: 31,
                term: 3,
                signer,
            }) => assert_eq!(*signer, deposed),
            other => panic!("expected the deposed signer to be refused, got {other:?}"),
        }
        assert!(matches!(
            holders.refusal(&signed(&holder, 0, 1)),
            Some(TermRefusal::NotTermHolder { term: 0, .. })
        ));
        assert!(
            matches!(
                holders.refusal(&signed(&deposed, 4, 35)),
                Some(TermRefusal::LaterTerm {
                    height: 35,
                    term: 4,
                    held: 3,
                    certificate: None
                })
            ),
            "a term above the newest certificate needs its certificate first"
        );
        assert!(
            matches!(
                holders.refusal(&signed(&deposed, 2, 7)),
                Some(TermRefusal::HolderUnknown { height: 7, term: 2 })
            ),
            "a term whose certificate the node never held has no holder to check"
        );
        assert!(
            matches!(
                holders.refusal(&signed(&creator, 0, 31)),
                Some(TermRefusal::Unheld { height: 31, .. })
            ),
            "a block of an earlier term above the cut is void"
        );
        assert!(holders.misplaced(3, 31).is_none());
        assert!(holders.misplaced(0, 30).is_none());
        assert!(matches!(
            holders.misplaced(4, 31),
            Some(TermRefusal::LaterTerm { term: 4, .. })
        ));
        assert!(matches!(
            holders.misplaced(2, 31),
            Some(TermRefusal::Unheld { height: 31, .. })
        ));
    }
}
