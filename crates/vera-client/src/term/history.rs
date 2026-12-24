//! Authenticate missed home authorizations before judging a later term.

use alloy_primitives::B256;
use vera_domain::{FinalityTrust, HomeStanding, TermChange};
use vera_permission::{TermHistoryEntry, TermPolicy};

use super::{verify_administration, verify_devices, verify_term_certificate};
use crate::{ClientError, VeraClient};

const MAX_HANDOFFS: usize = 8;

impl VeraClient {
    /// The supplied finality already authenticates the committees used at
    /// each cut. Keep the changes tentative until the caller verifies the
    /// requested certificate and current membership.
    pub(crate) async fn recover_predecessors(
        &self,
        change: TermChange,
        genesis: &B256,
        trusted: &(impl FinalityTrust + Sync),
    ) -> Result<Vec<TermHistoryEntry>, ClientError> {
        if trusted.home_terms().is_none() {
            return Ok(Vec::new());
        }
        let held = self.holder_checked(trusted).checked_terms()?;
        let known = held.newest().map_or(0, |held| held.term);
        if change.term <= known {
            return Ok(Vec::new());
        }
        let mut history = Vec::new();
        let mut before = change.term;
        loop {
            let response = self
                .rpc_call_bounded::<Option<TermHistoryEntry>>(
                    "vera_getTermHistory",
                    serde_json::json!([before]),
                    vera_permission::TERM_HISTORY_RESPONSE_BYTES,
                )
                .await;
            let entry = match response {
                Ok(Some(entry)) => entry,
                Ok(None) | Err(ClientError::Rpc { code: -32601, .. }) if history.is_empty() => {
                    break;
                }
                Ok(None) => break,
                Err(error) => return Err(error),
            };
            let previous = entry.change();
            if previous.term >= before || previous.genesis_id != *genesis {
                return Err(ClientError::InvalidResponse(
                    "unordered or foreign term authorization",
                ));
            }
            if previous.term <= known {
                if previous.term == known && held.newest() != Some(&previous) {
                    return Err(ClientError::InvalidResponse("conflicting held term"));
                }
                break;
            }
            if history.len() == MAX_HANDOFFS {
                return Err(ClientError::InvalidResponse(
                    "too many missed authorizations",
                ));
            }
            before = previous.term;
            history.push(entry);
        }
        history.reverse();
        for (index, entry) in history.iter().enumerate() {
            let checked = self.holder_checked(trusted).with_history(&history[..index]);
            let terms = checked.checked_terms()?;
            let change = entry.change();
            let (block, signer) = checked.finalized_block_signed(entry.revision())?;
            if block.height != change.cut.height
                || block.id().0 != change.cut.block
                || !terms.permits_cut(&change, block.term)
                || !signer.is_some_and(|signer| {
                    signer.term == block.term && terms.judge(&signer) == Ok(HomeStanding::Holder)
                })
            {
                return Err(ClientError::InvalidResponse(
                    "term history cut not finalized by predecessor",
                ));
            }
            match entry {
                TermHistoryEntry::Classical {
                    certificate,
                    evidence,
                } => {
                    let (record, prefix) = evidence.as_ref().clone().into_responses();
                    let (policy, _) = verify_administration(&record, change.cut.height, &checked)?;
                    let devices = verify_devices(&prefix, change.cut.height, &checked)?;
                    verify_term_certificate(
                        certificate,
                        genesis,
                        &TermPolicy {
                            operators: &policy,
                            devices: devices.term_devices(),
                        },
                    )?;
                }
                #[cfg(feature = "post-quantum")]
                TermHistoryEntry::Hybrid(proof) => {
                    proof
                        .evidence
                        .verify(&proof.certificate, genesis, &checked)
                        .map_err(crate::hybrid_term::term_proof_error)?;
                }
            }
        }
        self.held_term.check_history(&history)?;
        Ok(history)
    }
}

#[cfg(all(test, feature = "post-quantum"))]
mod tests {
    use super::*;
    use crate::{
        client::stub::{Reply, Stub},
        devices::fixture::{Certified, key, operator, record, seed},
        term::approve_term,
    };
    use vera_crypto::mldsa65::SigningKey;
    use vera_domain::{
        CommitteeScheme, HomeTerms, HybridDeviceApproval, HybridTermCertificate, Mldsa65EpochTrust,
        Mldsa65TransitionTrust, TermCertificate, TermCut, testing::MldsaTestDeployment,
    };
    use vera_modules::vera::devices::{DeviceTransportKey, device_transport_key};
    use vera_permission::CertifiedHybridTerm;

    fn reply(value: impl serde::Serialize) -> Reply {
        Reply::Result(serde_json::to_value(value).unwrap())
    }

    #[tokio::test]
    async fn a_client_recovers_a_missed_home_predecessor_before_accepting_the_successor() {
        let genesis = B256::repeat_byte(7);
        let deployment = MldsaTestDeployment::new(
            genesis,
            CommitteeScheme::HomeMlDsa65,
            25,
            &[(key(1).0, [11; 32]), (key(2).0, [12; 32])],
        );
        let creator = deployment.index_of(&key(1).0);
        let backup = deployment.index_of(&key(2).0);
        let checkpoint = deployment.checkpoint(0);
        let terms = HomeTerms::new(checkpoint.validators[creator].0.clone());
        let trust = Mldsa65TransitionTrust::post_quantum_only(
            Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint).unwrap(),
            commonware_utils::NZU64!(25),
        )
        .with_home_terms(terms);
        let mut entries = Vec::new();
        let mut targets = Vec::new();
        for device in [1, 2] {
            entries.push(record(device, 0, None));
            let target = device_transport_key(&key(device).0);
            entries.push((
                target.clone(),
                borsh::to_vec(&DeviceTransportKey {
                    genesis_id: genesis.0,
                    admission: u64::from(device),
                    public_key: SigningKey::from_seed(&[device + 10; 32]).public_key(),
                })
                .unwrap(),
            ));
            targets.push(target);
        }
        targets.sort();
        let state = Certified::with_record_proofs(entries, targets);
        let cut = state.home_term_evidence(&deployment, 4, 0, creator);
        let first = TermChange {
            genesis_id: genesis,
            term: 1,
            holder: key(2),
            cut: TermCut {
                height: 4,
                block: cut.revision.block_hash.parse().unwrap(),
            },
        };
        let next_cut = state.home_term_evidence(&deployment, 5, 1, backup);
        let second = TermChange {
            genesis_id: genesis,
            term: 3,
            holder: key(1),
            cut: TermCut {
                height: 5,
                block: next_cut.revision.block_hash.parse().unwrap(),
            },
        };
        let signed = |change: TermChange, revision: vera_domain::LightBlock| {
            let mut approvals: Vec<_> = [1, 2]
                .into_iter()
                .map(|device| {
                    HybridDeviceApproval::sign(
                        &seed(device),
                        &change,
                        u64::from(device),
                        &SigningKey::from_seed(&[device + 10; 32]),
                        &mut commonware_utils::sys_rng(),
                    )
                    .unwrap()
                })
                .collect();
            approvals.sort_by_key(|approval| approval.device);
            let mut evidence = state.hybrid_term_evidence(change.cut.height, change.term - 1);
            evidence.revision = revision;
            CertifiedHybridTerm {
                certificate: HybridTermCertificate {
                    change,
                    devices: approvals,
                },
                evidence,
            }
        };
        let first_proof = signed(first, cut.revision);
        let second_proof = signed(second, next_cut.revision.clone());
        let second_classical = TermCertificate::by_operators(
            second,
            vec![approve_term(&second, 0, &operator()).unwrap()],
        );

        let absent = Stub::serve(vec![reply(serde_json::Value::Null), reply(&next_cut)]);
        let client = VeraClient::new(absent.url.clone());
        assert!(
            client
                .verify_term_certificate_with_trust(&second_classical, &genesis, 6, &trust)
                .await
                .is_err()
        );
        assert!(client.held_term().is_none());
        assert_eq!(absent.requests().len(), 2);

        let history = TermHistoryEntry::Hybrid(Box::new(first_proof));
        let (current_policy, current_devices) = state
            .home_term_evidence(&deployment, 6, 3, creator)
            .into_responses();
        let (_, stale_devices) = next_cut.clone().into_responses();
        let stale = Stub::serve(vec![
            reply(&history),
            reply(serde_json::Value::Null),
            reply(&next_cut),
            reply(&current_policy),
            reply(&stale_devices),
        ]);
        let client = VeraClient::new(stale.url.clone());
        assert!(
            client
                .verify_term_certificate_with_trust(&second_classical, &genesis, 6, &trust)
                .await
                .is_err()
        );
        assert!(client.held_term().is_none());
        assert_eq!(stale.requests().len(), 5);

        let removed = Stub::serve(vec![reply(&history), reply(serde_json::Value::Null)]);
        let client = VeraClient::new(removed.url.clone());
        let mut devices = vec![
            vera_modules::vera::devices::DeviceEntry {
                device: key(1),
                admission: 1,
                admitted: 0,
                removed: None,
            },
            vera_modules::vera::devices::DeviceEntry {
                device: key(2),
                admission: 2,
                admitted: 0,
                removed: Some(5),
            },
        ];
        devices.sort_by_key(|entry| entry.device);
        client
            .held_term
            .observe_devices(&crate::devices::DeviceList {
                revision: 5,
                timestamp: 0,
                term: 0,
                devices: devices.try_into().unwrap(),
                hybrid_only: true,
            });
        assert!(matches!(
            client
                .verify_term_certificate_with_trust(&second_classical, &genesis, 6, &trust)
                .await,
            Err(ClientError::Term(vera_domain::TermError::Holder(_)))
        ));
        assert!(client.held_term().is_none());
        assert_eq!(removed.requests().len(), 2);

        let classical = Stub::serve(vec![
            reply(&history),
            reply(serde_json::Value::Null),
            reply(&next_cut),
            reply(&current_policy),
            reply(&current_devices),
        ]);
        let client = VeraClient::new(classical.url.clone());
        assert_eq!(
            client
                .verify_term_certificate_with_trust(&second_classical, &genesis, 6, &trust)
                .await
                .unwrap(),
            6
        );
        assert_eq!(
            client
                .holder_checked(&trust)
                .checked_terms()
                .unwrap()
                .changes()
                .copied()
                .collect::<Vec<_>>(),
            [first, second]
        );
        let requests = classical.requests();
        assert_eq!(requests[0]["method"], "vera_getTermHistory");
        assert_eq!(requests[0]["params"], serde_json::json!([3]));
        assert_eq!(requests[1]["params"], serde_json::json!([1]));

        let hybrid = Stub::serve(vec![
            reply(&second_proof),
            reply(&history),
            reply(serde_json::Value::Null),
            reply(&current_devices),
        ]);
        let client = VeraClient::new(hybrid.url.clone());
        client
            .read_hybrid_term_evidence_at(&second_proof.certificate, &genesis, 6, &trust)
            .await
            .unwrap();
        assert_eq!(
            client
                .holder_checked(&trust)
                .checked_terms()
                .unwrap()
                .changes()
                .copied()
                .collect::<Vec<_>>(),
            [first, second]
        );
        assert_eq!(hybrid.requests().len(), 4);
    }
}
