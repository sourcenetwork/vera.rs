//! The newest term a device holds, kept in its directory.

use std::{
    io::Write as _,
    path::{Path, PathBuf},
    sync::Arc,
};

use serde::{Deserialize, Serialize};
use vera_domain::{TermChange, TermCut};

use vera_permission::TermHistoryEntry;

use super::{
    Authorization, TermRefusal,
    seating::{Role, Seating},
};

const FILE: &str = "term.json";
const PENDING: &str = "term.pending";

/// What a device knows about the deployment's term. Neither part is secret.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TermRecord {
    /// The newest certificate this device verified against its own state.
    pub certificate: Option<Authorization>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cut_evidence: Option<Box<vera_permission::TermEvidence>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_evidence: Option<Box<vera_permission::TermEvidence>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) history: Vec<Arc<TermHistoryEntry>>,
    /// The newest hybrid device-approved term ever accepted. Account recovery
    /// does not restore the authority of classical device approvals.
    #[serde(default)]
    pub hybrid_term: Option<u64>,
    /// A handover this device announced. It proposes nothing until the
    /// handover is certified or the host resumes.
    pub handed_over: Option<TermChange>,
    /// A certificate this device accepted as holder and has not started
    /// under. It becomes `certificate` once the device has started as the
    /// validator with no block above the cut.
    pub taking_over: Option<Authorization>,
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
    /// Only a vote persisted by the approval path can be replayed after
    /// advancing past the cut. A takeover reservation also prevents a
    /// conflicting vote, but never authorizes issuing a new one.
    #[serde(default)]
    pub vote_recorded: bool,
    /// The devices that followed this device while it was active.
    pub followers: Followers,
}

/// The devices that followed a device as its backups while it was active in
/// one term. The device dials only these when they do not find it: a backup
/// that has not followed its term may hold what the term voids, and takes
/// the term through `follow`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Followers {
    /// The term the device held when they followed it.
    pub term: u64,
    /// Their transport keys.
    pub devices: Vec<alloy_primitives::B256>,
}

/// Most followers a device keeps: the records the device list holds.
const MAX_FOLLOWERS: usize = 64;

impl TermRecord {
    /// The record in `directory`, or an empty one when none was stored.
    pub(crate) fn load(directory: &Path) -> Result<Self, TermRefusal> {
        let path = directory.join(FILE);
        match std::fs::read(&path) {
            Ok(bytes) => {
                let mut record: Self =
                    serde_json::from_slice(&bytes).map_err(|error| TermRefusal::Record {
                        path,
                        reason: error.to_string(),
                    })?;
                record.hybrid_term = record.hybrid_term();
                Ok(record)
            }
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
        self.certificate.as_ref().map(Authorization::change)
    }

    /// The certificate that decides whether this device may validate: the
    /// one it is taking over under, or else the newest it holds.
    pub(crate) fn deciding(&self) -> Option<&Authorization> {
        self.taking_over.as_ref().or(self.certificate.as_ref())
    }

    /// Include a staged hybrid takeover before it becomes the running term;
    /// also retain its floor after an operator-approved change.
    pub(crate) fn hybrid_term(&self) -> Option<u64> {
        [self.certificate.as_ref(), self.taking_over.as_ref()]
            .into_iter()
            .flatten()
            .filter(|held| held.classical().is_none())
            .map(|held| held.change().term)
            .chain(self.hybrid_term)
            .max()
    }

    /// The term cut cannot move behind a previously accepted cut.
    pub(crate) fn check_cut(&self, change: &TermChange) -> Result<(), TermRefusal> {
        if let Some(held) = self.deciding().map(Authorization::change)
            && change.term > held.term
            && !change.cut.is_at_or_after(&held.cut)
        {
            return Err(TermRefusal::Policy(
                "term cut conflicts with the accepted term cut".into(),
            ));
        }
        Ok(())
    }

    /// Include the active authorization only after seating has accepted it.
    /// A staged or abandoned takeover must never appear in the served window.
    pub(crate) fn history_window(&self) -> Vec<Arc<TermHistoryEntry>> {
        let mut entries = self.history.clone();
        if let Some(entry) = self.current_entry() {
            entries.push(Arc::new(entry));
        }
        entries
    }

    fn current_entry(&self) -> Option<TermHistoryEntry> {
        let held = self.certificate.as_ref()?;
        #[cfg(feature = "post-quantum")]
        if let Authorization::Hybrid(term) = held {
            return Some(TermHistoryEntry::Hybrid(Box::new(
                vera_permission::CertifiedHybridTerm {
                    certificate: term.certificate.clone(),
                    evidence: term.evidence.clone(),
                },
            )));
        }
        Some(TermHistoryEntry::Classical {
            certificate: Box::new(held.classical()?.clone()),
            evidence: self.cut_evidence.clone()?,
        })
    }

    fn previous_entries(&self) -> Vec<Arc<TermHistoryEntry>> {
        const MAX_PRIOR: usize = 7;
        const MAX_BYTES: usize = 96 << 20;
        let mut entries = self.history_window();
        let mut left = MAX_BYTES;
        let keep = entries
            .iter()
            .rev()
            .take(MAX_PRIOR)
            .take_while(|entry| {
                let Ok(bytes) = vera_permission::encoded_size(entry, left) else {
                    return false;
                };
                left -= bytes;
                true
            })
            .count();
        entries.drain(..entries.len() - keep);
        entries
    }

    pub(crate) fn activate(&mut self, certificate: Authorization) {
        self.history = self.previous_entries();
        self.cut_evidence = self.pending_evidence.take();
        self.certificate = Some(certificate);
    }

    /// This record holding `certificate` of another device's term: a
    /// handover, a takeover and the shared block of an earlier term are
    /// dropped, and so is an approval below the term.
    pub(crate) fn under(&self, certificate: Authorization) -> Self {
        Self {
            approved: self.approved_above(certificate.change().term),
            vote_recorded: self.vote_recorded
                && self.approved_above(certificate.change().term).is_some(),
            hybrid_term: self.hybrid_term().max(
                certificate
                    .classical()
                    .is_none()
                    .then_some(certificate.change().term),
            ),
            history: self.previous_entries(),
            pending_evidence: None,
            cut_evidence: None,
            certificate: Some(certificate),
            handed_over: None,
            taking_over: None,
            ran: self.ran,
            seating: self.seating,
            resync: self.resync,
            followed: self.followed,
            common: None,
            followers: self.followers.clone(),
        }
    }

    /// Whether `device` followed this device while it was active in `term`.
    pub(crate) fn followed(&self, term: u64, device: &alloy_primitives::B256) -> bool {
        self.followers.term == term && self.followers.devices.contains(device)
    }

    /// This record with `device` among the followers of `term`, if it is
    /// not there yet. Followers of another term are forgotten.
    pub(crate) fn following(&self, term: u64, device: alloy_primitives::B256) -> Option<Self> {
        if self.followed(term, &device) {
            return None;
        }
        let mut record = self.clone();
        if record.followers.term != term {
            record.followers = Followers {
                term,
                devices: Vec::new(),
            };
        }
        if record.followers.devices.len() >= MAX_FOLLOWERS {
            record.followers.devices.remove(0);
        }
        record.followers.devices.push(device);
        Some(record)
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
    ) -> Result<TermChange, TermRefusal> {
        let mut change = TermChange {
            genesis_id,
            term: seen.checked_add(1).ok_or(TermRefusal::TermExhausted)?,
            holder,
            cut,
        };
        if let Some(approved) = self.approved
            && approved.term >= change.term
        {
            change.term = approved.term;
            if approved != change {
                change.term = change
                    .term
                    .checked_add(1)
                    .ok_or(TermRefusal::TermExhausted)?;
            }
        }
        Ok(change)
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
    use vera_domain::{TermCertificate, TermCut};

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
            history: Vec::new(),
            pending_evidence: None,
            cut_evidence: None,
            certificate: Some(Authorization::Classical(TermCertificate::by_operators(
                change(2),
                Vec::new(),
            ))),
            hybrid_term: None,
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
            vote_recorded: true,
            followers: Followers {
                term: 2,
                devices: vec![B256::repeat_byte(6)],
            },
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

    #[cfg(feature = "post-quantum")]
    #[test]
    fn history_keeps_eight_accepted_terms_across_restart_and_excludes_staged_takeover() {
        use super::super::authorization::hybrid_fixture;
        let directory = tempfile::tempdir().unwrap();
        let mut record = TermRecord::default();
        for term in 1..=10 {
            let next = hybrid_fixture(change(term));
            if term % 2 == 0 {
                record.activate(next);
            } else {
                record = record.under(next);
            }
        }
        record.taking_over = Some(hybrid_fixture(change(11)));
        record.store(directory.path()).unwrap();
        let restored = TermRecord::load(directory.path()).unwrap();
        let held: Vec<_> = restored
            .history_window()
            .iter()
            .map(|entry| entry.change().term)
            .collect();
        assert_eq!(held, (3..=10).collect::<Vec<_>>());
    }

    #[cfg(feature = "post-quantum")]
    #[test]
    fn a_hybrid_term_remains_held_after_account_recovery_and_restart() {
        let directory = tempfile::tempdir().unwrap();
        let hybrid = super::super::authorization::hybrid_fixture(change(1));
        let mut record = TermRecord {
            taking_over: Some(hybrid),
            ..TermRecord::default()
        };
        record.store(directory.path()).unwrap();
        record = TermRecord::load(directory.path()).unwrap();
        assert_eq!(record.hybrid_term(), Some(1));
        let account = TermCertificate::by_operators(change(2), Vec::new());
        record = record.under(account.into());
        record.store(directory.path()).unwrap();
        let record = TermRecord::load(directory.path()).unwrap();
        assert_eq!(record.hybrid_term(), Some(1));
        assert_eq!(record.change(), Some(&change(2)));
    }

    #[test]
    fn a_device_names_one_change_per_term_it_approved() {
        let genesis = B256::repeat_byte(1);
        let cut = |height| TermCut {
            height,
            block: B256::repeat_byte(3),
        };
        let mut record = TermRecord::default();
        let first = record
            .next_change(genesis, 0, B256::repeat_byte(2), cut(10))
            .unwrap();
        assert_eq!(first.term, 1);
        assert!(record.contradicts(&first).is_none());
        record.approved = Some(first);
        // The approved change is named again; any other takes the next term.
        assert_eq!(
            record
                .next_change(genesis, 0, B256::repeat_byte(2), cut(10))
                .unwrap(),
            first
        );
        assert!(record.contradicts(&first).is_none());
        for other in [
            record
                .next_change(genesis, 0, B256::repeat_byte(4), cut(10))
                .unwrap(),
            record
                .next_change(genesis, 0, B256::repeat_byte(2), cut(11))
                .unwrap(),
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
                .unwrap()
                .term,
            4
        );
        assert_eq!(record.approved_above(2), record.approved);
        assert_eq!(record.approved_above(3), None);
    }

    #[test]
    fn the_highest_term_can_be_retried_but_never_wraps() {
        let change = TermChange {
            genesis_id: B256::repeat_byte(1),
            term: u64::MAX,
            holder: B256::repeat_byte(2),
            cut: TermCut {
                height: 10,
                block: B256::repeat_byte(3),
            },
        };
        let record = TermRecord {
            approved: Some(change),
            ..TermRecord::default()
        };
        assert_eq!(
            record
                .next_change(change.genesis_id, u64::MAX - 1, change.holder, change.cut)
                .unwrap(),
            change,
        );
        assert!(matches!(
            record.next_change(change.genesis_id, u64::MAX - 1, B256::ZERO, change.cut),
            Err(TermRefusal::TermExhausted),
        ));
        assert!(matches!(
            record.next_change(change.genesis_id, u64::MAX, change.holder, change.cut),
            Err(TermRefusal::TermExhausted),
        ));
    }

    #[test]
    fn followers_are_kept_for_one_term() {
        let (first, second) = (B256::repeat_byte(1), B256::repeat_byte(2));
        let record = TermRecord::default().following(0, first).unwrap();
        assert!(record.followed(0, &first));
        assert!(!record.followed(0, &second) && !record.followed(1, &first));
        assert!(record.following(0, first).is_none());
        let record = record.following(0, second).unwrap();
        assert_eq!(record.followers.devices, [first, second]);
        // A follower of the next term replaces those of the term before.
        let record = record.following(1, second).unwrap();
        assert!(record.followed(1, &second) && !record.followed(1, &first));
        assert!(!record.followed(0, &second));
        let mut full = record;
        for device in 0..=MAX_FOLLOWERS as u8 {
            if let Some(next) = full.following(1, B256::repeat_byte(100 + device)) {
                full = next;
            }
        }
        assert_eq!(full.followers.devices.len(), MAX_FOLLOWERS);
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
