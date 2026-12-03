//! The newest term a device holds, kept in its directory.

use std::{
    io::Write as _,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use vera_domain::{TermCertificate, TermChange, TermCut};

use super::{
    TermRefusal,
    seating::{Role, Seating},
};

const FILE: &str = "term.json";
const PENDING: &str = "term.pending";

/// What a device knows about the deployment's term. Neither part is secret.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TermRecord {
    /// The newest certificate this device verified against its own state.
    pub certificate: Option<TermCertificate>,
    /// A handover this device announced. It proposes nothing until the
    /// handover is certified or the host resumes.
    pub handed_over: Option<TermChange>,
    /// A certificate this device accepted as holder and has not started
    /// under. It becomes `certificate` once the device has started as the
    /// validator with no block above the cut.
    pub taking_over: Option<TermCertificate>,
    /// The role consensus last opened its storage in. A start as a backup
    /// after one as the validator removes the backup's journals.
    pub ran: Option<Role>,
    /// Consensus storage a start decided to clear. A start that finds it
    /// finishes the clearing before anything opens that storage.
    pub seating: Option<Seating>,
    /// Whether the consensus archives and state journals must be taken
    /// again from the device this one follows: they hold blocks a later term
    /// voided, which cannot be cut out of them.
    pub resync: bool,
    /// Whether the device last ran as a backup. It validates again only
    /// under a certificate that names it.
    pub followed: bool,
    /// The newest block this device shares with the holder of `certificate`,
    /// when its history left the holder's below the cut. A rewind cuts the
    /// history back to it instead of to the cut.
    pub common: Option<TermCut>,
    /// The one change this device approved for its term. It approves no
    /// other change for that term and none for a lower one, until it accepts
    /// a certificate of that term or a later one.
    pub approved: Option<TermChange>,
}

impl TermRecord {
    /// The record in `directory`, or an empty one when none was stored.
    pub(crate) fn load(directory: &Path) -> Result<Self, TermRefusal> {
        let path = directory.join(FILE);
        match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|error| TermRefusal::Record {
                path,
                reason: error.to_string(),
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(source) => Err(TermRefusal::Io { path, source }),
        }
    }

    /// Replace the record in `directory`. It is durable when this returns.
    pub(crate) fn store(&self, directory: &Path) -> Result<(), TermRefusal> {
        let path = directory.join(FILE);
        let pending = directory.join(PENDING);
        let bytes = serde_json::to_vec_pretty(self).map_err(|error| TermRefusal::Record {
            path: path.clone(),
            reason: error.to_string(),
        })?;
        write(&pending, &path, directory, &bytes).map_err(|source| TermRefusal::Io { path, source })
    }

    /// The change of the newest certified term.
    pub(crate) fn change(&self) -> Option<&TermChange> {
        self.certificate
            .as_ref()
            .map(|certificate| &certificate.change)
    }

    /// The certificate that decides whether this device may validate: the
    /// one it is taking over under, or else the newest it holds.
    pub(crate) fn deciding(&self) -> Option<&TermCertificate> {
        self.taking_over.as_ref().or(self.certificate.as_ref())
    }

    /// The approval that still binds this device once it has accepted a
    /// certificate of `term`: one for a later term.
    pub(crate) fn approved_above(&self, term: u64) -> Option<TermChange> {
        self.approved.filter(|approved| approved.term > term)
    }

    /// The change this device names next for `holder` at `cut`, where
    /// `seen` is the newest term it holds or has seen in a block.
    ///
    /// It is in the next term, unless the device approved a change for that
    /// term or a later one: the same change is named again, and any other
    /// takes the term after the approved one.
    pub(crate) fn next_change(
        &self,
        genesis_id: alloy_primitives::B256,
        seen: u64,
        holder: alloy_primitives::B256,
        cut: TermCut,
    ) -> TermChange {
        let mut change = TermChange {
            genesis_id,
            term: seen + 1,
            holder,
            cut,
        };
        if let Some(approved) = self.approved
            && approved.term >= change.term
        {
            change.term = approved.term;
            if approved != change {
                change.term += 1;
            }
        }
        change
    }

    /// Why this device does not stand behind `change`, if it approved
    /// another change for that term or one for a later term.
    pub(crate) fn contradicts(&self, change: &TermChange) -> Option<TermRefusal> {
        self.approved
            .filter(|approved| approved.term >= change.term && approved != change)
            .map(|approved| TermRefusal::Approved(Box::new(approved)))
    }
}

fn write(pending: &PathBuf, path: &Path, directory: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::create_dir_all(directory)?;
    let mut file = std::fs::File::create(pending)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(pending, path)?;
    std::fs::File::open(directory)?.sync_all()
}

#[cfg(test)]
mod tests {
    use alloy_primitives::B256;
    use vera_domain::TermCut;

    use super::*;

    fn change(term: u64) -> TermChange {
        TermChange {
            genesis_id: B256::repeat_byte(1),
            term,
            holder: B256::repeat_byte(term as u8),
            cut: TermCut {
                height: 10 * term,
                block: B256::repeat_byte(3),
            },
        }
    }

    #[test]
    fn a_stored_record_is_read_back_and_an_absent_one_is_empty() {
        let directory = tempfile::tempdir().unwrap();
        assert_eq!(
            TermRecord::load(directory.path()).unwrap(),
            TermRecord::default()
        );
        let record = TermRecord {
            certificate: Some(TermCertificate::by_operators(change(2), Vec::new())),
            handed_over: Some(change(3)),
            taking_over: None,
            ran: Some(Role::Validator),
            seating: Some(Seating {
                role: Role::Validator,
                cut: Some(7),
            }),
            resync: false,
            followed: false,
            common: Some(TermCut {
                height: 4,
                block: B256::repeat_byte(5),
            }),
            approved: Some(change(4)),
        };
        record.store(directory.path()).unwrap();
        assert_eq!(TermRecord::load(directory.path()).unwrap(), record);
        assert_eq!(record.deciding(), record.certificate.as_ref());
        assert!(!directory.path().join(PENDING).exists());
        TermRecord::default().store(directory.path()).unwrap();
        assert_eq!(
            TermRecord::load(directory.path()).unwrap(),
            TermRecord::default()
        );
    }

    #[test]
    fn a_device_names_one_change_per_term_it_approved() {
        let genesis = B256::repeat_byte(1);
        let cut = |height| TermCut {
            height,
            block: B256::repeat_byte(3),
        };
        let mut record = TermRecord::default();
        let first = record.next_change(genesis, 0, B256::repeat_byte(2), cut(10));
        assert_eq!(first.term, 1);
        assert!(record.contradicts(&first).is_none());
        record.approved = Some(first);
        // The approved change is named again; any other takes the next term.
        assert_eq!(
            record.next_change(genesis, 0, B256::repeat_byte(2), cut(10)),
            first
        );
        assert!(record.contradicts(&first).is_none());
        for other in [
            record.next_change(genesis, 0, B256::repeat_byte(4), cut(10)),
            record.next_change(genesis, 0, B256::repeat_byte(2), cut(11)),
        ] {
            assert_eq!(other.term, 2);
            assert!(record.contradicts(&other).is_none());
            let same_term = TermChange { term: 1, ..other };
            assert!(matches!(
                record.contradicts(&same_term),
                Some(TermRefusal::Approved(approved)) if *approved == first
            ));
        }
        // A change for a lower term than the approved one is refused too.
        record.approved = Some(TermChange { term: 3, ..first });
        assert!(record.contradicts(&first).is_some());
        // Past the approved term the approval decides nothing.
        assert_eq!(
            record
                .next_change(genesis, 3, B256::repeat_byte(4), cut(12))
                .term,
            4
        );
        assert_eq!(record.approved_above(2), record.approved);
        assert_eq!(record.approved_above(3), None);
    }

    #[test]
    fn a_record_that_does_not_decode_is_an_error() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join(FILE), b"{\"term\": 3}").unwrap();
        assert!(matches!(
            TermRecord::load(directory.path()),
            Err(TermRefusal::Record { .. })
        ));
    }
}
