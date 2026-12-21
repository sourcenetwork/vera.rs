//! Term certificates: approving a switch of the active device and checking one.

mod history;

use alloy_primitives::{B256, FixedBytes};
use k256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner as _};

pub use crate::passkey_approval::webauthn_term_approval;
pub use vera_domain::{
    DeviceApproval, MAX_TERM_DEVICE_APPROVALS, TermApproval, TermCertificate, TermChange, TermCut,
    TermError, TermPasskeyAssertion, term_device_quorum,
};
pub use vera_modules::vera::devices::DeviceSet;
pub use vera_permission::{TermDevices, TermPolicy, verify_term_certificate};

use crate::{ClientError, VeraClient, administration::OperatorPolicy, devices::DeviceList};
use vera_domain::FinalityTrust;
use vera_modules::vera::{administration, devices};
use vera_permission::{
    ModuleId, PrefixResponse, RECORD_PROOF_BYTES, RECORD_RESPONSE_BYTES, RecordResponse,
};

/// Approve `change` with a secp256k1 operator key, at its index in the operator policy.
pub fn approve_term(
    change: &TermChange,
    signer: u16,
    key: &SigningKey,
) -> Result<TermApproval, ClientError> {
    let signature: Signature = key
        .sign_prehash(&change.signing_digest())
        .map_err(|error| ClientError::Signing(error.to_string()))?;
    Ok(TermApproval {
        signer,
        signature: FixedBytes::from_slice(&signature.to_bytes()),
        webauthn: None,
    })
}

/// Approve `change` as a device, with the transport key whose 32-byte seed
/// is `seed`.
///
/// A majority of the devices the deployment lists at the change's cut
/// ([`term_device_quorum`]) approves a change that names a listed device as
/// holder ([`TermCertificate::by_devices`]). The device signs
/// [`TermChange::device_digest`], so its approval is never an operator's.
#[must_use]
pub fn device_term_approval(seed: &[u8; 32], change: &TermChange) -> DeviceApproval {
    DeviceApproval::sign(seed, change)
}

/// Build an approval of `change` from a signature made outside this library.
///
/// The operator signs [`TermChange::signing_digest`]: ECDSA keys (secp256k1,
/// P-256) as the prehash, Ed25519 keys as the message. `signature` is the raw
/// 64 bytes; either ECDSA `s` is accepted. A signature the key at `signer` in
/// `policy` did not make over this change is an error.
pub fn external_term_approval(
    change: &TermChange,
    policy: &OperatorPolicy,
    signer: u16,
    signature: &[u8],
) -> Result<TermApproval, ClientError> {
    let signing = |error: &dyn std::fmt::Display| ClientError::Signing(error.to_string());
    let operator = policy.operator_did(signer).map_err(|e| signing(&e))?;
    let signature =
        vera_crypto::actor::canonical_signature(&operator, signature).map_err(|e| signing(&e))?;
    checked(change, policy, signer, &signature)
}

/// Build an approval of `change` from an ASN.1 DER ECDSA signature, as
/// platform key stores return it. See [`external_term_approval`].
pub fn external_der_term_approval(
    change: &TermChange,
    policy: &OperatorPolicy,
    signer: u16,
    signature: &[u8],
) -> Result<TermApproval, ClientError> {
    let signing = |error: &dyn std::fmt::Display| ClientError::Signing(error.to_string());
    let operator = policy.operator_did(signer).map_err(|e| signing(&e))?;
    let signature = vera_crypto::actor::canonical_der_signature(&operator, signature)
        .map_err(|e| signing(&e))?;
    checked(change, policy, signer, &signature)
}

fn checked(
    change: &TermChange,
    policy: &OperatorPolicy,
    signer: u16,
    signature: &[u8],
) -> Result<TermApproval, ClientError> {
    let signature: [u8; 64] = signature
        .try_into()
        .map_err(|_| ClientError::Signing("operator signature must contain 64 bytes".into()))?;
    let approval = TermApproval {
        signer,
        signature: FixedBytes::from(signature),
        webauthn: None,
    };
    if !vera_permission::approves_term(policy, &approval, &change.signing_digest()) {
        return Err(ClientError::Signing(
            "signature is not the operator's approval of this term change".into(),
        ));
    }
    Ok(approval)
}

impl VeraClient {
    /// Fetch the certificate of the newest term the node holds, or `None`
    /// when the deployment's active device never changed.
    ///
    /// The response is not authenticated. Check it with
    /// [`Self::verify_term_certificate`] before acting on it.
    pub async fn term_certificate(&self) -> Result<Option<TermCertificate>, ClientError> {
        self.rpc_call_typed("vera_getTermCertificate", serde_json::json!([]))
            .await
    }

    /// Verify `certificate` against certified state and return the revision
    /// the operator policy was read at.
    ///
    /// The operators approve it under the operator policy, or a majority of
    /// the devices the device list holds at the cut. The policy is read at `minimum` or later and the
    /// device list at the policy's revision or later, both authenticated
    /// against `trusted`, as [`Self::read_administration`] and
    /// [`Self::read_devices`] do. A certificate is judged under one of the
    /// two, so they need not share a revision; devices are judged against the
    /// certificate's cut, with the term of the block the list was read at.
    /// `genesis_id` is the identifier of the deployment's genesis block,
    /// which the caller holds independently of the node it asks.
    ///
    /// Once every listed device holds a transport key, devices approve only
    /// hybrid certificates and a certificate they approve is refused with
    /// [`TermError::HybridDevices`]. A certificate that verifies is held
    /// ([`Self::hold_term`]).
    pub async fn verify_term_certificate(
        &self,
        certificate: &TermCertificate,
        genesis_id: &B256,
        minimum: u64,
        trusted: &vera_domain::ConsensusPublicKey,
    ) -> Result<u64, ClientError> {
        self.verify_term_certificate_with_trust(
            certificate,
            genesis_id,
            minimum,
            &self.established(trusted),
        )
        .await
    }

    /// Verify a classical term certificate with a supplied finality policy.
    /// For a home the predecessor holder must have certified the exact cut.
    pub async fn verify_term_certificate_with_trust(
        &self,
        certificate: &TermCertificate,
        genesis_id: &B256,
        minimum: u64,
        trusted: &(impl vera_domain::FinalityTrust + Sync),
    ) -> Result<u64, ClientError> {
        let change = certificate.change;
        self.held_term.check_classical(certificate)?;
        if trusted.home_terms().is_some() {
            let history = self
                .recover_predecessors(change, genesis_id, trusted)
                .await?;
            let checked = self.holder_checked(trusted).with_history(&history);
            let terms = checked.checked_terms()?;
            let held = terms.newest();
            if held.is_some_and(|held| {
                change.term < held.term
                    || !change.cut.is_at_or_after(&held.cut)
                    || (change.term == held.term && change != *held)
            }) {
                return Err(ClientError::InvalidResponse(
                    "term cut regresses the held term",
                ));
            }
            let (administration, prefix) = self.cut_term_evidence(change.cut).await?;
            let (block, signer) = checked.finalized_block_signed(&administration.revision)?;
            if held.is_none_or(|held| held.term < change.term)
                && (block.height != change.cut.height
                    || block.id().0 != change.cut.block
                    || !terms.permits_cut(&change, block.term)
                    || !signer.is_some_and(|signer| signer.term == block.term))
            {
                return Err(ClientError::InvalidResponse(
                    "term cut was not finalized by the held home term",
                ));
            }
            let (policy, _) = verify_administration(&administration, change.cut.height, &checked)?;
            let listed = verify_devices(&prefix, change.cut.height, &checked)?;
            verify_term_certificate(
                certificate,
                genesis_id,
                &TermPolicy {
                    operators: &policy,
                    devices: listed.term_devices(),
                },
            )?;
            let minimum = minimum.max(change.cut.height);
            let candidate = self
                .holder_checked(trusted)
                .with_history(&history)
                .with_candidate(change);
            let administration: RecordResponse = self
                .rpc_call_bounded(
                    "vera_getCurrentRecordProof",
                    serde_json::json!([
                        ModuleId::Vera,
                        alloy_primitives::Bytes::copy_from_slice(administration::STATE_KEY),
                        minimum
                    ]),
                    RECORD_RESPONSE_BYTES,
                )
                .await?;
            let (policy, revision) = verify_administration(&administration, minimum, &candidate)?;
            let current = self
                .read_candidate_devices(revision, change, trusted, &history)
                .await?;
            verify_term_certificate(
                certificate,
                genesis_id,
                &TermPolicy {
                    operators: &policy,
                    devices: current.term_devices(),
                },
            )?;
            self.held_term
                .hold_classical_with_history(certificate, Some(&current), &history)?;
            #[cfg(feature = "post-quantum")]
            self.observe_endpoint_devices(&current);
            return Ok(revision);
        }
        let administration = self
            .read_administration_with_trust(minimum, trusted)
            .await?;
        let state = administration.value.ok_or(ClientError::InvalidResponse(
            "operator authority is not configured",
        ))?;
        let devices = self
            .read_devices_with_trust(administration.revision, trusted)
            .await?;
        verify_term_certificate(
            certificate,
            genesis_id,
            &TermPolicy {
                operators: &state.policy,
                devices: devices.term_devices(),
            },
        )?;
        self.held_term.hold_classical(certificate)?;
        Ok(administration.revision)
    }

    async fn cut_term_evidence(
        &self,
        cut: TermCut,
    ) -> Result<(RecordResponse, PrefixResponse), ClientError> {
        let (administration, prefix) = match self
            .rpc_call_bounded(
                "vera_getTermEvidence",
                serde_json::json!([cut]),
                vera_permission::TERM_EVIDENCE_RESPONSE_BYTES,
            )
            .await
        {
            Ok(evidence) => vera_permission::TermEvidence::into_responses(evidence),
            Err(ClientError::Rpc { code: -32601, .. }) => {
                let administration: RecordResponse = self
                    .rpc_call_bounded(
                        "vera_getCurrentRecordProof",
                        serde_json::json!([
                            ModuleId::Vera,
                            alloy_primitives::Bytes::copy_from_slice(administration::STATE_KEY),
                            cut.height
                        ]),
                        RECORD_RESPONSE_BYTES,
                    )
                    .await?;
                let prefix: PrefixResponse = self
                    .rpc_call_bounded(
                        "vera_getCurrentPrefixProof",
                        serde_json::json!([
                            ModuleId::Vera,
                            alloy_primitives::Bytes::copy_from_slice(
                                devices::DEVICE_RECORDS_PREFIX
                            ),
                            cut.height
                        ]),
                        RECORD_RESPONSE_BYTES,
                    )
                    .await?;
                (administration, prefix)
            }
            Err(error) => return Err(error),
        };
        for revision in [&administration.revision, &prefix.revision] {
            if revision.height != cut.height
                || revision.block_hash.parse::<B256>().ok() != Some(cut.block)
            {
                return Err(ClientError::InvalidResponse(
                    "term evidence does not match the certified cut",
                ));
            }
        }
        Ok((administration, prefix))
    }

    pub(crate) async fn read_candidate_devices(
        &self,
        minimum: u64,
        change: TermChange,
        trusted: &(impl FinalityTrust + Sync),
        history: &[vera_permission::TermHistoryEntry],
    ) -> Result<DeviceList, ClientError> {
        let response: PrefixResponse = self
            .rpc_call_bounded(
                "vera_getCurrentPrefixProof",
                serde_json::json!([
                    ModuleId::Vera,
                    alloy_primitives::Bytes::copy_from_slice(devices::DEVICE_RECORDS_PREFIX),
                    minimum
                ]),
                RECORD_RESPONSE_BYTES,
            )
            .await?;
        let listed = verify_devices(
            &response,
            minimum,
            &self
                .holder_checked(trusted)
                .with_history(history)
                .with_candidate(change),
        )?;
        #[cfg(feature = "post-quantum")]
        if listed.term < change.term
            && (history.is_empty()
                || listed.term
                    <= self
                        .holder_checked(trusted)
                        .checked_terms()?
                        .newest()
                        .map_or(0, |change| change.term))
        {
            self.held_term.observe_devices(&listed);
            self.observe_endpoint_devices(&listed);
        }
        Ok(listed)
    }
}

fn verify_administration(
    response: &RecordResponse,
    minimum: u64,
    trusted: &impl FinalityTrust,
) -> Result<(OperatorPolicy, u64), ClientError> {
    response.verify(
        ModuleId::Vera,
        administration::STATE_KEY,
        minimum,
        trusted,
        RECORD_PROOF_BYTES,
    )?;
    let bytes = response
        .record
        .value
        .as_ref()
        .ok_or(ClientError::InvalidResponse(
            "operator authority is not configured",
        ))?;
    let state = administration::AdministrationState::decode(bytes.as_ref())
        .map_err(|_| ClientError::InvalidResponse("invalid administration record"))?;
    Ok((state.policy, response.revision.height))
}

fn verify_devices(
    response: &PrefixResponse,
    minimum: u64,
    trusted: &impl FinalityTrust,
) -> Result<DeviceList, ClientError> {
    let evidence = response.verify(
        ModuleId::Vera,
        devices::DEVICE_RECORDS_PREFIX,
        minimum,
        trusted,
        RECORD_PROOF_BYTES,
    )?;
    let block = trusted.finalized_block(&response.revision)?;
    DeviceList::from_evidence(&evidence, &block)
}

#[cfg(test)]
#[path = "term_device_tests.rs"]
mod device_tests;

#[cfg(test)]
mod tests {
    use ed25519_dalek::Signer as _;

    use super::*;

    const GENESIS: B256 = B256::repeat_byte(7);

    fn change() -> TermChange {
        TermChange {
            genesis_id: GENESIS,
            term: 1,
            holder: B256::repeat_byte(2),
            cut: TermCut {
                height: 12,
                block: B256::repeat_byte(3),
            },
        }
    }

    struct Operators {
        account: SigningKey,
        device: ed25519_dalek::SigningKey,
        policy: OperatorPolicy,
    }

    /// A secp256k1 account key and an Ed25519 device key, as a personal deployment lists them.
    fn operators(threshold: u16) -> Operators {
        let account = SigningKey::from_bytes((&[11u8; 32]).into()).unwrap();
        let device = ed25519_dalek::SigningKey::from_bytes(&[12; 32]);
        let mut keys = vec![
            hex::encode(account.verifying_key().to_sec1_bytes()),
            vera_crypto::actor::ed25519_did(&device.verifying_key().to_bytes()).unwrap(),
        ];
        keys.sort();
        let policy = OperatorPolicy { threshold, keys };
        policy.validate().unwrap();
        Operators {
            account,
            device,
            policy,
        }
    }

    impl Operators {
        fn term_policy(&self) -> TermPolicy<'_> {
            TermPolicy {
                operators: &self.policy,
                devices: TermDevices::Registered(&[]),
            }
        }

        fn index(&self, did: bool) -> u16 {
            let found = self
                .policy
                .keys
                .iter()
                .position(|key| key.starts_with("did:key:") == did);
            found.unwrap() as u16
        }

        fn account(&self, change: &TermChange) -> TermApproval {
            approve_term(change, self.index(false), &self.account).unwrap()
        }

        fn device(&self, change: &TermChange) -> TermApproval {
            let signature = self.device.sign(&change.signing_digest()).to_bytes();
            external_term_approval(change, &self.policy, self.index(true), &signature).unwrap()
        }
    }

    #[test]
    fn one_operator_approves_at_threshold_one() {
        let operators = operators(1);
        let change = change();
        for approval in [operators.account(&change), operators.device(&change)] {
            let certificate = TermCertificate::by_operators(change, vec![approval]);
            verify_term_certificate(&certificate, &GENESIS, &operators.term_policy()).unwrap();
        }
    }

    #[test]
    fn a_threshold_of_two_needs_both_operators() {
        let operators = operators(2);
        let change = change();
        let alone = TermCertificate::by_operators(change, vec![operators.device(&change)]);
        assert_eq!(
            verify_term_certificate(&alone, &GENESIS, &operators.term_policy()),
            Err(TermError::Approvals { threshold: 2 })
        );
        let mut approvals = vec![operators.account(&change), operators.device(&change)];
        approvals.sort_by_key(|approval| approval.signer);
        let both = TermCertificate::by_operators(change, approvals);
        verify_term_certificate(&both, &GENESIS, &operators.term_policy()).unwrap();
    }

    #[test]
    fn an_approval_of_another_change_does_not_verify() {
        let operators = operators(1);
        let mut other = change();
        other.holder = B256::repeat_byte(9);
        let approval = operators.device(&other);
        let certificate = TermCertificate::by_operators(change(), vec![approval.clone()]);
        assert_eq!(
            verify_term_certificate(&certificate, &GENESIS, &operators.term_policy()),
            Err(TermError::Signature(approval.signer))
        );
        let moved = TermCertificate::by_operators(other, vec![approval]);
        verify_term_certificate(&moved, &GENESIS, &operators.term_policy()).unwrap();
        assert_eq!(
            verify_term_certificate(&moved, &B256::ZERO, &operators.term_policy()),
            Err(TermError::Deployment)
        );
    }

    #[test]
    fn a_signature_made_outside_the_library_is_checked_against_its_operator() {
        let operators = operators(1);
        let change = change();
        let own = operators.account(&change);
        let signature: k256::ecdsa::Signature =
            k256::ecdsa::signature::hazmat::PrehashSigner::sign_prehash(
                &k256::ecdsa::SigningKey::from_slice(&[11; 32]).unwrap(),
                &change.signing_digest(),
            )
            .unwrap();
        let low = signature.normalize_s();
        let high = k256::ecdsa::Signature::from_scalars(low.r(), -*low.s()).unwrap();
        for raw in [low.to_vec(), high.to_vec()] {
            assert_eq!(
                external_term_approval(&change, &operators.policy, own.signer, &raw).unwrap(),
                own
            );
        }
        assert_eq!(
            external_der_term_approval(
                &change,
                &operators.policy,
                own.signer,
                low.to_der().as_bytes()
            )
            .unwrap(),
            own
        );
        let device = operators.index(true);
        assert!(external_term_approval(&change, &operators.policy, device, &low.to_vec()).is_err());
        assert!(external_term_approval(&change, &operators.policy, 2, &low.to_vec()).is_err());
    }
}
