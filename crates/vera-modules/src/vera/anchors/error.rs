//! Why an anchor submission or record is refused.

/// Errors of the anchor module and of anchor records read back.
///
/// A revision that is not finalized under the consensus key is refused by the
/// caller that verifies it, before the module sees it.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AnchorError {
    /// The finality artifacts exceed the anchor limit.
    #[error("anchored revision exceeds {} bytes", super::MAX_ANCHOR_ARTIFACT_BYTES)]
    TooLarge,
    /// The consensus key does not decode.
    #[error("consensus key does not decode")]
    InvalidConsensusKey,
    /// The revision is not higher than the deployment's latest anchor.
    #[error("revision {height} is not above the latest anchor at {latest}")]
    NotNewer {
        /// Height of the latest anchor.
        latest: u64,
        /// Height of the submitted revision.
        height: u64,
    },
    /// The revision's term is below the certified one, which voids it.
    #[error("revision term {term} is below the certified term {latest}")]
    LowerTerm {
        /// The term certified last.
        latest: u64,
        /// Term of the submitted revision.
        term: u64,
    },
    /// The revision is not shown to descend from the deployment's latest anchor.
    #[error("revision {height} is not shown to descend from the latest anchor at {latest}")]
    NotDescendant {
        /// Height of the latest anchor.
        latest: u64,
        /// Height of the submitted revision.
        height: u64,
    },
    /// The deployment has no anchor a fork could conflict with.
    #[error("the deployment has no anchor")]
    NoAnchor,
    /// The reported block does not conflict with the deployment's latest anchor.
    #[error("revision {height} is not shown to conflict with the latest anchor at {latest}")]
    NotAFork {
        /// Height of the latest anchor.
        latest: u64,
        /// Height of the reported revision.
        height: u64,
    },
    /// The fork is already recorded.
    #[error("the fork is already recorded")]
    ForkRecorded,
    /// The revision's term is above the one the deployment's operators certified.
    #[error("revision term {term} is above the certified term {certified}")]
    TermNotCertified {
        /// The term certified last.
        certified: u64,
        /// Term of the submitted revision.
        term: u64,
    },
    /// The certificate's term is not above the one recorded last.
    #[error("term {term} is not above the certified term {certified}")]
    TermNotNewer {
        /// The term certified last.
        certified: u64,
        /// The certificate's term.
        term: u64,
    },
    /// The deployment is not registered for anchoring.
    #[error("the deployment is not registered")]
    NotRegistered,
    /// A registration names no genesis block, an invalid operator policy,
    /// devices that are not valid keys in ascending order, or another genesis
    /// block than the deployment is registered with.
    #[error("the registration is invalid or names another genesis block")]
    InvalidRegistration,
    /// A grant names an invalid signer or a quota of zero.
    #[error("the submitter grant is invalid")]
    InvalidGrant,
    /// The signer has no grant to submit for the deployment.
    #[error("the signer has no grant to submit for the deployment")]
    NotGranted,
    /// The signer used its quota of submissions for the day.
    #[error("the signer used its {quota} submissions for the day")]
    QuotaExceeded {
        /// Submissions the grant allows in one day.
        quota: u32,
    },
    /// The deployment is not registered with ML-DSA-65 finality.
    #[error("the deployment has no ML-DSA-65 committee")]
    NoCommittee,
    /// This deployment does not hold the deployment's committee of the epoch.
    #[error("no committee of epoch {epoch} is held; the latest held is of epoch {known}")]
    CommitteeUnknown {
        /// The epoch asked for.
        epoch: u64,
        /// The latest epoch whose committee is held.
        known: u64,
    },
    /// A committee is not of the epoch after the latest one held.
    #[error("committee of epoch {epoch} does not follow the latest held, of epoch {known}")]
    CommitteeGap {
        /// The latest epoch whose committee is held.
        known: u64,
        /// The committee's epoch.
        epoch: u64,
    },
    /// A home's block of a recorded term was finalized by a device that does
    /// not hold the term.
    #[error("block of term {term} was finalized by a device that does not hold the term")]
    NotTermHolder {
        /// The block's term.
        term: u64,
    },
    /// A stored anchor record does not decode or names another deployment.
    #[error("anchor record is malformed")]
    MalformedRecord,
}
