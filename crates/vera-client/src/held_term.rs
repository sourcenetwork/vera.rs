//! The terms this client holds and the signature checks of a home's revisions.

use std::{collections::BTreeMap, sync::RwLock};

use vera_domain::{Block, FinalityTrust, LightBlock, LightBlockError, TermChange};

use crate::{ClientError, VeraClient};

#[derive(Debug, Default)]
struct Terms {
    changes: BTreeMap<u64, TermChange>,
    hybrid_term: Option<u64>,
    #[cfg(feature = "post-quantum")]
    devices: Option<crate::devices::DeviceList>,
}

impl Terms {
    #[cfg(feature = "post-quantum")]
    fn observe_devices(&mut self, devices: Option<&crate::devices::DeviceList>) {
        if let Some(devices) = devices
            && self.devices.as_ref().is_none_or(|previous| {
                (devices.term, devices.revision) >= (previous.term, previous.revision)
            })
        {
            self.devices = Some(devices.clone());
        }
    }

    fn check_change(&self, change: &TermChange) -> Result<(), ClientError> {
        if self.changes.last_key_value().is_some_and(|(_, previous)| {
            change.genesis_id != previous.genesis_id
                || change.term < previous.term
                || !change.cut.is_at_or_after(&previous.cut)
                || (change.term == previous.term && change != previous)
        }) {
            return Err(ClientError::InvalidResponse(
                "term cut regresses the held term",
            ));
        }
        Ok(())
    }

    fn check_classical(
        &self,
        certificate: &vera_domain::TermCertificate,
    ) -> Result<(), ClientError> {
        if let Some(hybrid) = self.hybrid_term {
            certificate.check_after_hybrid(hybrid)?;
        }
        self.check_change(&certificate.change)
    }
}

#[derive(Debug, Default)]
pub(crate) struct HeldTerm(RwLock<Terms>);

impl HeldTerm {
    #[cfg(feature = "post-quantum")]
    pub(crate) fn observe_devices(&self, devices: &crate::devices::DeviceList) {
        let mut held = self.0.write().expect("held term lock poisoned");
        held.observe_devices(Some(devices));
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn check_devices(
        &self,
        certificate: &vera_domain::HybridTermCertificate,
    ) -> Result<(), ClientError> {
        if let Some(listed) = self
            .0
            .read()
            .expect("held term lock poisoned")
            .devices
            .as_ref()
            .filter(|listed| listed.revision >= certificate.change.cut.height)
        {
            vera_permission::judge_hybrid_term_devices(certificate, &listed.devices, listed.term)?;
        }
        Ok(())
    }

    fn hold(&self, change: TermChange) {
        let mut held = self.0.write().expect("held term lock poisoned");
        if held.changes.last_key_value().is_none_or(|(_, previous)| {
            previous.genesis_id == change.genesis_id
                && previous.term < change.term
                && change.cut.is_at_or_after(&previous.cut)
        }) {
            held.changes.insert(change.term, change);
        }
    }

    fn get(&self) -> Option<TermChange> {
        self.0
            .read()
            .expect("held term lock poisoned")
            .changes
            .last_key_value()
            .map(|(_, change)| *change)
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn check_cut(&self, change: &TermChange) -> Result<(), ClientError> {
        self.0
            .read()
            .expect("held term lock poisoned")
            .check_change(change)
    }

    pub(crate) fn check_classical(
        &self,
        certificate: &vera_domain::TermCertificate,
    ) -> Result<(), ClientError> {
        self.0
            .read()
            .expect("held term lock poisoned")
            .check_classical(certificate)
    }

    pub(crate) fn hold_classical(
        &self,
        certificate: &vera_domain::TermCertificate,
    ) -> Result<(), ClientError> {
        self.hold_classical_with_devices(certificate, None)
    }

    pub(crate) fn hold_classical_with_devices(
        &self,
        certificate: &vera_domain::TermCertificate,
        devices: Option<&crate::devices::DeviceList>,
    ) -> Result<(), ClientError> {
        let mut held = self.0.write().expect("held term lock poisoned");
        held.check_classical(certificate)?;
        #[cfg(feature = "post-quantum")]
        if let Some(listed) = held
            .devices
            .as_ref()
            .filter(|listed| listed.revision >= certificate.change.cut.height)
        {
            listed.term_devices().check_classical(certificate)?;
        }
        held.changes
            .insert(certificate.change.term, certificate.change);
        #[cfg(feature = "post-quantum")]
        held.observe_devices(devices);
        #[cfg(not(feature = "post-quantum"))]
        let _ = devices;
        Ok(())
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn hold_hybrid(
        &self,
        certificate: &vera_domain::HybridTermCertificate,
    ) -> Result<(), ClientError> {
        self.hold_hybrid_with_devices(certificate, None)
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn hold_hybrid_with_devices(
        &self,
        certificate: &vera_domain::HybridTermCertificate,
        devices: Option<&crate::devices::DeviceList>,
    ) -> Result<(), ClientError> {
        let change = certificate.change;
        let mut held = self.0.write().expect("held term lock poisoned");
        if let Some(listed) = held
            .devices
            .as_ref()
            .filter(|listed| listed.revision >= change.cut.height)
        {
            vera_permission::judge_hybrid_term_devices(certificate, &listed.devices, listed.term)?;
        }
        held.check_change(&change)?;
        held.changes.insert(change.term, change);
        held.hybrid_term.get_or_insert(change.term);
        held.observe_devices(devices);
        Ok(())
    }
}

/// A finality trust that checks home signatures against the terms held.
pub(crate) struct HolderChecked<'a, T> {
    trust: &'a T,
    held: &'a HeldTerm,
    candidate: Option<TermChange>,
}

impl<T: FinalityTrust> HolderChecked<'_, T> {
    pub(crate) const fn with_candidate(mut self, change: TermChange) -> Self {
        self.candidate = Some(change);
        self
    }

    pub(crate) fn checked_terms(&self) -> Result<vera_domain::HomeTerms, LightBlockError> {
        let mut terms = self.trust.home_terms().unwrap_or_default();
        let held = self.held.0.read().expect("held term lock poisoned");
        for change in terms.changes() {
            if held
                .changes
                .get(&change.term)
                .is_some_and(|known| known != change)
            {
                return Err(LightBlockError::ConflictingHomeTerm { term: change.term });
            }
        }
        for change in held.changes.values() {
            terms.hold(*change);
        }
        let mut previous: Option<&TermChange> = None;
        for change in terms.changes() {
            if previous.is_some_and(|prior| {
                change.genesis_id != prior.genesis_id || !change.cut.is_at_or_after(&prior.cut)
            }) {
                return Err(LightBlockError::ConflictingHomeTerm { term: change.term });
            }
            previous = Some(change);
        }
        Ok(terms)
    }
}

impl<T: FinalityTrust> FinalityTrust for HolderChecked<'_, T> {
    fn finalized_block(&self, light: &LightBlock) -> Result<Block, LightBlockError> {
        self.finalized_block_signed(light).map(|(block, _)| block)
    }

    fn home_terms(&self) -> Option<vera_domain::HomeTerms> {
        self.checked_terms().ok()
    }

    fn finalized_block_signed(
        &self,
        light: &LightBlock,
    ) -> Result<(Block, Option<vera_domain::HomeSigner>), LightBlockError> {
        let (block, signer) = self.trust.finalized_block_signed(light)?;
        let mut terms = self.checked_terms()?;
        if let Some(signer) = &signer {
            if let Some(change) = self.candidate
                && signer.term >= change.term
            {
                if terms.newest().is_some_and(|held| {
                    change.genesis_id != held.genesis_id
                        || change.term < held.term
                        || !change.cut.is_at_or_after(&held.cut)
                        || (change.term == held.term && change != *held)
                }) {
                    return Err(LightBlockError::ConflictingHomeTerm { term: change.term });
                }
                terms.hold(change);
            }
            terms.verify_revision(&block, signer, light)?;
        }
        Ok((block, signer))
    }
}

impl VeraClient {
    /// Hold the change of a term certificate the caller verified, unless a later term is held.
    pub fn hold_term(&self, change: TermChange) {
        self.held_term.hold(change);
    }

    /// Hold a hybrid term certificate the caller has verified independently.
    /// Later classical device-majority certificates will be refused.
    #[cfg(feature = "post-quantum")]
    pub fn hold_hybrid_term(
        &self,
        certificate: &vera_domain::HybridTermCertificate,
    ) -> Result<(), ClientError> {
        self.held_term.hold_hybrid(certificate)
    }

    /// The change of the newest term this client holds.
    #[must_use]
    pub fn held_term(&self) -> Option<TermChange> {
        self.held_term.get()
    }

    pub(crate) const fn holder_checked<'a, T>(&'a self, trusted: &'a T) -> HolderChecked<'a, T> {
        HolderChecked {
            trust: trusted,
            held: &self.held_term,
            candidate: None,
        }
    }

    /// Verify a revision and name the home device that finalized it, when its epoch is a home's.
    #[cfg(feature = "post-quantum")]
    pub fn verify_signed_revision(
        &self,
        revision: &LightBlock,
        trusted: &impl FinalityTrust,
    ) -> Result<(Block, Option<vera_domain::HomeSigner>), ClientError> {
        Ok(self
            .holder_checked(trusted)
            .finalized_block_signed(revision)?)
    }
}

#[cfg(all(test, feature = "post-quantum"))]
#[path = "held_term_tests.rs"]
mod tests;
