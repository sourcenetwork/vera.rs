//! Hybrid term approval credentials proved at one finalized branch cut.

#[cfg(feature = "post-quantum")]
use alloy_primitives::B256;
use serde::{Deserialize, Serialize};
#[cfg(feature = "post-quantum")]
use vera_domain::{
    FinalityTrust, HybridTermCertificate, HybridTermDevice, MAX_HYBRID_APPROVALS, ModuleId,
    TermChange, TermError,
};
use vera_domain::{LIGHT_BLOCK_RESPONSE_BYTES, LightBlock};
#[cfg(feature = "post-quantum")]
use vera_modules::vera::devices::{
    DEVICE_PREFIX, DEVICE_TRANSPORT_PREFIX, DeviceSet, DeviceTransportKey, device_transport_key,
};

#[cfg(feature = "post-quantum")]
use crate::{PermissionError, encoded_size};
use crate::{PrefixProof, RECORD_PROOF_BYTES, RecordProof};

/// Wire budget for a certified cut, its bounded proofs and the RPC envelope.
pub const HYBRID_TERM_EVIDENCE_RESPONSE_BYTES: usize =
    LIGHT_BLOCK_RESPONSE_BYTES + 2 * RECORD_PROOF_BYTES + 1024;

/// Wire budget for an accepted hybrid term, its cut evidence and the RPC envelope.
#[cfg(feature = "post-quantum")]
pub const HYBRID_TERM_CERTIFICATE_RESPONSE_BYTES: usize =
    HYBRID_TERM_EVIDENCE_RESPONSE_BYTES + vera_domain::MAX_HYBRID_TERM_CERTIFICATE_BYTES;

/// Wire budget for the accepted hybrid term and its signed RPC route.
#[cfg(feature = "post-quantum")]
pub const HYBRID_TERM_AUTHORIZATION_RESPONSE_BYTES: usize =
    HYBRID_TERM_CERTIFICATE_RESPONSE_BYTES + (32 << 10);

/// An accepted hybrid term and the public evidence authenticating its exact cut.
#[cfg(feature = "post-quantum")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertifiedHybridTerm {
    /// The approved deployment, holder, term, and predecessor cut.
    pub certificate: HybridTermCertificate,
    /// Certified credentials for the holder and signers at that cut.
    pub evidence: HybridTermEvidence,
}

/// The finalized cut and the device transport credentials used to approve it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridTermEvidence {
    /// The exact finalized block named by the proposed cut.
    pub revision: LightBlock,
    /// Credential proofs for the holder and all signers, in device order.
    /// If the holder signed, its credential appears only once.
    pub credentials: Vec<RecordProof>,
    /// The complete device list at the cut: a certificate needs a majority
    /// of the devices it lists.
    pub devices: PrefixProof,
}

/// Judge the devices of a hybrid certificate under the device list of the
/// verifier's own finalized state, read at a revision whose block is in
/// `read_term`, by the rule classical device certificates follow
/// ([`DeviceSet::counts`]).
///
/// [`HybridTermEvidence::verify_holder`] judges the certificate under the
/// list at its cut, which holds no removal above it. A verifier that
/// finalized such a removal in a term below the certificate's must also
/// apply this check: otherwise devices removed after the cut undo their
/// removal by choosing an earlier cut.
#[cfg(feature = "post-quantum")]
pub fn judge_hybrid_term_devices(
    certificate: &HybridTermCertificate,
    devices: &DeviceSet,
    read_term: u64,
) -> Result<(), TermError> {
    let change = &certificate.change;
    let counts =
        |device: &B256| devices.counts(&device.0, change.cut.height, change.term, read_term);
    if !counts(&change.holder) {
        return Err(TermError::Holder(change.holder));
    }
    if let Some(approval) = certificate
        .devices
        .iter()
        .find(|approval| !counts(&approval.device))
    {
        return Err(TermError::Device(approval.device));
    }
    let counting = devices.counting(change.cut.height, change.term, read_term);
    let required = vera_domain::term_device_quorum(counting);
    if certificate.devices.len() < required {
        return Err(TermError::Devices { required });
    }
    Ok(())
}

/// Failure to authenticate the cut, enrolled credentials or hybrid signatures.
#[cfg(feature = "post-quantum")]
#[derive(Debug, thiserror::Error)]
pub enum HybridTermProofError {
    /// Finality or state proof verification failed.
    #[error(transparent)]
    Evidence(#[from] PermissionError),
    /// The certificate does not authorize the switch.
    #[error(transparent)]
    Certificate(#[from] TermError),
}

#[cfg(feature = "post-quantum")]
impl HybridTermEvidence {
    /// Authenticate all credentials against the exact cut's Vera state root,
    /// then verify the certificate using only those credentials.
    ///
    /// The initial deployment binding and finality policy come from the caller.
    /// Bound the response before decoding it from an untrusted source.
    pub fn verify(
        &self,
        certificate: &HybridTermCertificate,
        genesis: &B256,
        trust: &impl FinalityTrust,
    ) -> Result<(), HybridTermProofError> {
        self.verify_holder(certificate, genesis, trust).map(|_| ())
    }

    /// Verify the term certificate and return the active holder’s certified key.
    ///
    /// The holder and every signer must be listed at the cut, and the
    /// signers must be a majority of the devices listed there
    /// ([`vera_domain::term_device_quorum`]).
    pub fn verify_holder(
        &self,
        certificate: &HybridTermCertificate,
        genesis: &B256,
        trust: &impl FinalityTrust,
    ) -> Result<DeviceTransportKey, HybridTermProofError> {
        if certificate.devices.len() > MAX_HYBRID_APPROVALS {
            return Err(PermissionError::Limit.into());
        }
        let mut devices: Vec<_> = certificate
            .devices
            .iter()
            .map(|proof| proof.device)
            .collect();
        devices.push(certificate.change.holder);
        devices.sort_unstable();
        devices.dedup();
        let change = &certificate.change;
        let block = self.cut(change, genesis, trust)?;
        let credentials = self.credentials_at(&block, genesis, &devices)?;
        let listed = self.listed_at(&block)?;
        // State at the cut holds no removal above it: the term a reader is
        // in does not matter.
        let counts = |device: &B256| listed.counts(&device.0, change.cut.height, change.term, 0);
        let counting = listed.counting(change.cut.height, change.term, 0);
        certificate.verify(genesis, counting, |device| {
            if !counts(device) {
                return None;
            }
            let key = &credentials[devices.binary_search(device).ok()?];
            if listed.get(&device.0)?.admission != key.admission {
                return None;
            }
            Some(HybridTermDevice {
                admission: key.admission,
                public_key: &key.public_key,
            })
        })?;
        let index = devices
            .binary_search(&certificate.change.holder)
            .expect("the expected proofs include the holder");
        Ok(credentials[index].clone())
    }

    /// Authenticate the active holder's transport key at an account-authorized cut.
    ///
    /// The caller must separately verify the account's authorization of the change.
    pub fn verify_account_holder_transport(
        &self,
        change: &TermChange,
        genesis: &B256,
        trust: &impl FinalityTrust,
    ) -> Result<DeviceTransportKey, HybridTermProofError> {
        let (_, binding) = self
            .account_device_transport(change, genesis, &change.holder, trust)?
            .ok_or(PermissionError::Invalid(
                "missing account holder transport proof",
            ))?;
        if self.credentials.len() == 2 {
            let holder_key = device_transport_key(&change.holder.0);
            let other = self
                .credentials
                .iter()
                .find(|proof| proof.key.as_ref() != holder_key)
                .and_then(|proof| proof.key.strip_prefix(DEVICE_TRANSPORT_PREFIX))
                .and_then(|device| <[u8; 32]>::try_from(device).ok())
                .ok_or(PermissionError::Invalid(
                    "invalid supplemental account transport proof",
                ))?;
            self.account_device_transport(change, genesis, &B256::from(other), trust)?;
        }
        Ok(binding)
    }

    /// Authenticate a device's transport record bundled with an account-approved cut.
    pub fn account_device_transport(
        &self,
        change: &TermChange,
        genesis: &B256,
        device: &B256,
        trust: &impl FinalityTrust,
    ) -> Result<Option<(&RecordProof, DeviceTransportKey)>, HybridTermProofError> {
        if self.credentials.len() > 2 {
            return Err(PermissionError::Limit.into());
        }
        encoded_size(&self.credentials, RECORD_PROOF_BYTES)?;
        let key = device_transport_key(&device.0);
        let mut proofs = self
            .credentials
            .iter()
            .filter(|proof| proof.key.as_ref() == key);
        let Some(proof) = proofs.next() else {
            return Ok(None);
        };
        if proofs.next().is_some() {
            return Err(PermissionError::Invalid("duplicate account transport proof").into());
        }
        let block = self.cut(change, genesis, trust)?;
        let listed = self.listed_at(&block)?;
        let entry = listed
            .get(&device.0)
            .filter(|_| listed.counts(&device.0, change.cut.height, change.term, 0))
            .ok_or_else(|| {
                if *device == change.holder {
                    TermError::Holder(*device)
                } else {
                    TermError::Device(*device)
                }
            })?;
        proof.verify(
            block.module_state_root,
            ModuleId::Vera,
            &key,
            RECORD_PROOF_BYTES,
        )?;
        let binding = proof
            .value
            .as_ref()
            .and_then(|value| DeviceTransportKey::decode(value).ok())
            .filter(|binding| {
                binding.admission == entry.admission && binding.genesis_id == genesis.0
            })
            .ok_or(PermissionError::Invalid(
                "device credential has no matching admission",
            ))?;
        Ok(Some((proof, binding)))
    }

    /// Verify credentials at the exact cut, in ascending order of device identity.
    pub fn verify_credentials(
        &self,
        change: &TermChange,
        genesis: &B256,
        devices: &[B256],
        trust: &impl FinalityTrust,
    ) -> Result<Vec<DeviceTransportKey>, HybridTermProofError> {
        let block = self.cut(change, genesis, trust)?;
        self.credentials_at(&block, genesis, devices)
    }

    /// The complete device list at the cut, every record removed ones
    /// included, authenticated by [`Self::devices`].
    pub fn listed(
        &self,
        change: &TermChange,
        genesis: &B256,
        trust: &impl FinalityTrust,
    ) -> Result<DeviceSet, HybridTermProofError> {
        let block = self.cut(change, genesis, trust)?;
        self.listed_at(&block)
    }

    /// Device approvals a certificate of `change` needs: a majority of the
    /// devices the list at the cut holds ([`vera_domain::term_device_quorum`]).
    pub fn required(
        &self,
        change: &TermChange,
        genesis: &B256,
        trust: &impl FinalityTrust,
    ) -> Result<usize, HybridTermProofError> {
        let counting =
            self.listed(change, genesis, trust)?
                .counting(change.cut.height, change.term, 0);
        Ok(vera_domain::term_device_quorum(counting))
    }

    fn cut(
        &self,
        change: &TermChange,
        genesis: &B256,
        trust: &impl FinalityTrust,
    ) -> Result<vera_domain::Block, HybridTermProofError> {
        if change.genesis_id != *genesis {
            return Err(TermError::Deployment.into());
        }
        encoded_size(&self.revision, LIGHT_BLOCK_RESPONSE_BYTES)?;
        let (block, signer) = trust
            .finalized_block_signed(&self.revision)
            .map_err(PermissionError::from)?;
        if let Some(signer) = signer {
            let terms = trust
                .home_terms()
                .ok_or(PermissionError::Invalid("missing holder history"))?;
            terms
                .verify_revision(&block, &signer, &self.revision)
                .map_err(PermissionError::from)?;
            // A restart can recheck the exact change already recorded at this cut.
            let prior = terms
                .changes()
                .filter(|held| held.term < change.term)
                .last();
            if (terms.newest().is_some_and(|held| held.term >= change.term)
                && !terms.changes().any(|held| held == change))
                || block.term != prior.map_or(0, |held| held.term)
                || signer.term != block.term
                || prior.is_some_and(|held| block.height < held.cut.height)
            {
                return Err(PermissionError::Invalid("cut is outside the held term").into());
            }
        }
        let cut = change.cut;
        if block.height != cut.height || block.id().0 != cut.block || block.term >= change.term {
            return Err(PermissionError::Invalid("revision differs from term cut").into());
        }
        Ok(block)
    }

    fn credentials_at(
        &self,
        block: &vera_domain::Block,
        genesis: &B256,
        devices: &[B256],
    ) -> Result<Vec<DeviceTransportKey>, HybridTermProofError> {
        if devices.is_empty() || devices.len() > MAX_HYBRID_APPROVALS + 1 {
            return Err(PermissionError::Limit.into());
        }
        if self.credentials.len() != devices.len()
            || devices.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(PermissionError::Invalid("incomplete term credential proofs").into());
        }
        encoded_size(&self.credentials, RECORD_PROOF_BYTES)?;
        let mut credentials = Vec::with_capacity(devices.len());
        for (device, proof) in devices.iter().zip(&self.credentials) {
            proof.verify(
                block.module_state_root,
                ModuleId::Vera,
                &device_transport_key(&device.0),
                RECORD_PROOF_BYTES,
            )?;
            // Vera deletes the transport record on removal and restores it
            // only after enrolling a key for an active admission.
            let credential = proof
                .value
                .as_ref()
                .and_then(|value| DeviceTransportKey::decode(value).ok())
                .filter(|key| key.genesis_id == genesis.0)
                .ok_or(PermissionError::Invalid("missing enrolled term credential"))?;
            credentials.push(credential);
        }
        Ok(credentials)
    }

    fn listed_at(&self, block: &vera_domain::Block) -> Result<DeviceSet, HybridTermProofError> {
        let evidence = self.devices.verify(
            block.module_state_root,
            ModuleId::Vera,
            DEVICE_PREFIX,
            RECORD_PROOF_BYTES,
        )?;
        DeviceSet::decode_records(
            evidence
                .entries
                .iter()
                .map(|entry| (entry.key.as_slice(), entry.value.as_ref())),
        )
        .map_err(|_| PermissionError::Invalid("invalid device record").into())
    }
}
