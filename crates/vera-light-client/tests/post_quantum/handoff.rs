//! A client that slept through a handoff learns the successor from the
//! previous holder's signed cut and the devices enrolled there.

use super::*;
use commonware_codec::DecodeExt as _;
use commonware_glue::stateful::db::DatabaseSet as _;
use commonware_runtime::{Runner as _, Supervisor as _, buffer::paged::CacheRef, tokio};
use commonware_utils::{NZU16, NZUsize};
use vera_backend::native::{self, NativeStateSet};
use vera_domain::{
    FinalityTrust, HomeTerms, HybridDeviceApproval, HybridTermCertificate, TermChange, TermCut,
};
use vera_modules::vera::{
    devices::{DEVICE_PREFIX, DeviceRecord, DeviceTransportKey, device_key, device_transport_key},
    mldsa65::{PublishedCheckpoint, ValidatorKey},
};
use vera_permission::{CertifiedHybridTerm, HybridTermEvidence};

struct Device {
    identity: ed25519::PublicKey,
    seed: [u8; 32],
    voter: SigningKey,
    approval: SigningKey,
}

impl Device {
    fn new(index: u8) -> Self {
        let seed = [index; 32];
        let identity = ed25519::PrivateKey::decode(commonware_codec::Copying(&seed))
            .unwrap()
            .public_key();
        Self {
            identity,
            seed,
            voter: SigningKey::from_seed(&[10 + index; 32]),
            approval: SigningKey::from_seed(&[20 + index; 32]),
        }
    }
}

#[test]
fn recover_one_hybrid_handoff_at_a_committee_boundary() {
    const HEAD_EPOCH: u64 = 67;
    let directory = tempfile::tempdir().unwrap();
    tokio::Runner::new(tokio::Config::new().with_storage_directory(directory.path())).start(
        |context| async move {
            let genesis = BlockId(B256::repeat_byte(6));
            let mut devices = [Device::new(1), Device::new(2)];
            devices.sort_by_key(|device| device.identity.clone());
            let [creator, backup] = &devices;
            let checkpoint = Mldsa65Checkpoint {
                genesis,
                epoch: 1,
                scheme: CommitteeScheme::HomeMlDsa65,
                validators: devices
                    .iter()
                    .map(|d| (d.identity.clone(), d.voter.public_key()))
                    .collect(),
            };
            let namespace = Namespace::new(&checkpoint.simplex_namespace());
            let successor = PublishedCheckpoint {
                genesis_id: genesis.0.0,
                epoch: 2,
                scheme: checkpoint.scheme,
                validators: devices
                    .iter()
                    .map(|d| ValidatorKey {
                        identity: d.identity.as_ref().try_into().unwrap(),
                        public_key: d.voter.public_key(),
                    })
                    .collect(),
            };
            let key = successor_checkpoint_key(2);
            let mut entries = vec![(key.clone(), Some(borsh::to_vec(&successor).unwrap()))];
            let operator = k256::ecdsa::SigningKey::from_slice(&[51; 32]).unwrap();
            let administration = vera_modules::vera::administration::AdministrationState {
                policy: vera_modules::vera::administration::OperatorPolicy {
                    threshold: 1,
                    keys: vec![hex::encode(operator.verifying_key().to_sec1_bytes())],
                },
                sequence: 0,
                membership_policy: None,
            };
            entries.push((
                vera_modules::vera::administration::STATE_KEY.to_vec(),
                Some(borsh::to_vec(&administration).unwrap()),
            ));
            for epoch in 3..=HEAD_EPOCH {
                let mut next = successor.clone();
                next.epoch = epoch;
                entries.push((
                    successor_checkpoint_key(epoch),
                    Some(next.publication_digest().unwrap().to_vec()),
                ));
            }
            let mut targets = Vec::new();
            for device in &devices {
                let id = device.identity.as_ref().try_into().unwrap();
                let record = DeviceRecord {
                    admission: 1,
                    admitted: 0,
                    removed: None,
                };
                let credential = DeviceTransportKey {
                    genesis_id: genesis.0.0,
                    admission: 1,
                    public_key: device.approval.public_key(),
                };
                entries.push((device_key(id), Some(borsh::to_vec(&record).unwrap())));
                let target = device_transport_key(id);
                entries.push((target.clone(), Some(borsh::to_vec(&credential).unwrap())));
                targets.push(target);
            }
            entries.sort();
            let set = NativeStateSet::init(
                context.child("handoff"),
                native::state_config("handoff", CacheRef::new(NZU16!(4084), NZUsize!(64))),
                None,
            )
            .await;
            let readers = set.readers();
            let _set = set
                .apply(
                    native::prepare(
                        native::NativeStateSet::new_batches(&readers).await.unwrap(),
                        [vec![], vec![], entries, vec![]],
                    )
                    .await
                    .unwrap(),
                )
                .await;
            let (a, b, v, n) = futures::try_join!(
                readers.0.read(),
                readers.1.read(),
                readers.2.read(),
                readers.3.read()
            )
            .unwrap();
            let db = [&*a, &*b, &*v, &*n];
            let root = vera_modules::module_state::combine_module_roots(&[
                a.root().0,
                b.root().0,
                v.root().0,
                n.root().0,
            ]);
            let mut credentials = Vec::new();
            for target in targets {
                credentials.push(
                    native::record_proof_at(db, root, ModuleId::Vera, &target)
                        .await
                        .unwrap(),
                );
            }
            let deployment = TestDeployment::new(61);
            let mut cut = deployment.block(4, genesis.0, 0, root);
            cut.context.round = Round::new(Epoch::new(1), View::new(4));
            cut.context.leader = creator.identity.clone();
            let revision = certify_home(&cut, &namespace, 0, &creator.voter);
            let change = TermChange {
                genesis_id: genesis.0,
                // A conflicting vote reserved term 1 without installing a holder.
                term: 2,
                holder: B256::from_slice(backup.identity.as_ref()),
                cut: TermCut {
                    height: 4,
                    block: cut.id().0,
                },
            };
            let mut rng = StdRng::seed_from_u64(12);
            let approvals = devices
                .iter()
                .map(|d| {
                    HybridDeviceApproval::sign(&d.seed, &change, 1, &d.approval, &mut rng).unwrap()
                })
                .collect();
            let proof = CertifiedHybridTerm {
                certificate: HybridTermCertificate {
                    change,
                    devices: approvals,
                },
                evidence: HybridTermEvidence {
                    revision,
                    credentials,
                    devices: native::prefix_proof_at(db, root, ModuleId::Vera, DEVICE_PREFIX)
                        .await
                        .unwrap(),
                },
            };
            let mut boundary = deployment.block(6, cut.id().0, change.term, root);
            boundary.context.round = Round::new(Epoch::new(1), View::new(6));
            boundary.context.leader = backup.identity.clone();
            let record = native::record_proof_at(db, root, ModuleId::Vera, &key)
                .await
                .unwrap();
            let trust = Mldsa65TransitionTrust::new(
                deployment.key(),
                Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint).unwrap(),
                NZU64!(4),
            )
            .with_home_terms(HomeTerms::new(creator.identity.clone()));
            // A restore may have loaded only the predecessor even though
            // the boundary proof reached disk before the handoff.
            {
                use vera_client::administration::{Mldsa65EvidenceStore, Mldsa65LiveFinality};
                let mut last = deployment.block(7, cut.id().0, 0, root);
                last.context.round = Round::new(Epoch::new(1), View::new(7));
                last.context.leader = creator.identity.clone();
                let bytes = serde_json::to_vec(&evidence(
                    &certify_home(&last, &namespace, 0, &creator.voter),
                    &record,
                ))
                .unwrap();
                for hash in [last.id().0, B256::ZERO] {
                    let dir = tempfile::tempdir().unwrap();
                    let store = Mldsa65EvidenceStore::new(dir.path());
                    store.store_successor_under(&trust, 2, &bytes).unwrap();
                    let live = Mldsa65LiveFinality::new(
                        trust.clone(),
                        Arc::new(vera_client::VeraClient::new("http://127.0.0.1:1")),
                        store.clone(),
                    );
                    live.hold_term(TermChange {
                        cut: TermCut {
                            height: 7,
                            block: hash,
                        },
                        ..change
                    })
                    .unwrap();
                    assert_eq!(
                        store.archived_evidence(1, 2).unwrap().is_some(),
                        hash == last.id().0
                    );
                }
            }
            // A verifier slept through A -> B -> A, with a refused vote
            // consuming term 2. The later cut is signed by B and cannot be
            // verified using term zero alone.
            let mut second_cut = deployment.block(5, cut.id().0, change.term, root);
            second_cut.context.round = Round::new(Epoch::new(1), View::new(5));
            second_cut.context.leader = backup.identity.clone();
            let second = TermChange {
                genesis_id: genesis.0,
                term: 3,
                holder: B256::from_slice(creator.identity.as_ref()),
                cut: TermCut {
                    height: second_cut.height,
                    block: second_cut.id().0,
                },
            };
            let second_revision = certify_home(&second_cut, &namespace, 1, &backup.voter);
            let second_hybrid =
                vera_permission::TermHistoryEntry::Hybrid(Box::new(CertifiedHybridTerm {
                    certificate: HybridTermCertificate {
                        change: second,
                        devices: devices
                            .iter()
                            .map(|d| {
                                HybridDeviceApproval::sign(
                                    &d.seed,
                                    &second,
                                    1,
                                    &d.approval,
                                    &mut rng,
                                )
                                .unwrap()
                            })
                            .collect(),
                    },
                    evidence: HybridTermEvidence {
                        revision: second_revision.clone(),
                        credentials: proof.evidence.credentials.clone(),
                        devices: proof.evidence.devices.clone(),
                    },
                }));
            let administration_proof = native::record_proof_at(
                db,
                root,
                ModuleId::Vera,
                vera_modules::vera::administration::STATE_KEY,
            )
            .await
            .unwrap();
            let device_proof = native::prefix_proof_at(
                db,
                root,
                ModuleId::Vera,
                vera_modules::vera::devices::DEVICE_RECORDS_PREFIX,
            )
            .await
            .unwrap();
            let second_operator = vera_permission::TermHistoryEntry::Classical {
                certificate: Box::new(vera_domain::TermCertificate::by_operators(
                    second,
                    vec![vera_client::term::approve_term(&second, 0, &operator).unwrap()],
                )),
                evidence: Box::new(vera_permission::TermEvidence {
                    revision: second_revision.clone(),
                    policy: administration_proof.clone(),
                    devices: device_proof.clone(),
                }),
            };
            for (latest, crosses_epoch) in [(second_operator, false), (second_hybrid, true)] {
                let (sleeping_node, sleeping_headers) = Node::new();
                let sleeping_schedule =
                    Arc::new(FollowedSchedule::new(trust.clone(), sleeping_node.clone()));
                let sleeping = ProofClient::with_followed_schedule(
                    sleeping_node.clone(),
                    sleeping_schedule.clone(),
                );
                let method = "vera_getTermHistory";
                sleeping_node.answer_for(method, serde_json::json!([u64::MAX]), &latest);
                sleeping_node.answer_for(method, serde_json::json!([second.term]), Value::Null);
                sleeping_node.answer_for(method, serde_json::json!([change.term]), Value::Null);

                let height = if crosses_epoch { 8 } else { 6 };
                let epoch = if crosses_epoch { 2 } else { 1 };
                let mut head = deployment.block(height, second_cut.id().0, second.term, root);
                head.context.round = Round::new(Epoch::new(epoch), View::new(height));
                head.context.leader = creator.identity.clone();
                let head_light = certify_home(&head, &namespace, 0, &creator.voter);
                if crosses_epoch {
                    let mut boundary = deployment.block(7, second_cut.id().0, second.term, root);
                    boundary.context.round = Round::new(Epoch::new(1), View::new(7));
                    boundary.context.leader = creator.identity.clone();
                    sleeping_node.answer(
                        "vera_getMldsa65CommitteeEvidence",
                        evidence(
                            &certify_home(&boundary, &namespace, 0, &creator.voter),
                            &record,
                        ),
                    );
                }
                sleeping_node.serve_record(&head_light, &administration_proof);
                sleeping_node.answer(
                    "vera_getCurrentPrefixProof",
                    vera_permission::PrefixResponse {
                        revision: head_light.clone(),
                        prefix: device_proof.clone(),
                    },
                );
                assert!(sleeping.verify_finalized_block(&head_light).await.is_err());
                assert_eq!(sleeping_schedule.latest_epoch(), 1);
                assert!(sleeping_schedule.home_terms().unwrap().newest().is_none());
                sleeping_node.answer_for(
                    method,
                    serde_json::json!([second.term]),
                    vera_permission::TermHistoryEntry::Hybrid(Box::new(proof.clone())),
                );
                sleeping_node.answer(
                    "vera_getCurrentPrefixProof",
                    vera_permission::PrefixResponse {
                        revision: second_revision.clone(),
                        prefix: device_proof.clone(),
                    },
                );
                assert!(sleeping.verify_finalized_block(&head_light).await.is_err());
                assert_eq!(sleeping_schedule.latest_epoch(), 1);
                assert!(sleeping_schedule.home_terms().unwrap().newest().is_none());
                sleeping_node.answer(
                    "vera_getCurrentPrefixProof",
                    vera_permission::PrefixResponse {
                        revision: head_light.clone(),
                        prefix: device_proof.clone(),
                    },
                );
                sleeping.verify_finalized_block(&head_light).await.unwrap();
                let terms = sleeping_schedule.home_terms().unwrap();
                assert_eq!(
                    terms.changes().copied().collect::<Vec<_>>(),
                    [change, second]
                );
                assert_eq!(sleeping_schedule.latest_epoch(), epoch);
                if crosses_epoch {
                    // Following the committee recovered term 3 at height 8, but
                    // the first header to certify is its cut at height 9. The
                    // node already serves term 4 as its latest certificate.
                    let client = AcpLightClient::with_followed_schedule(
                        sleeping_node.clone(),
                        sleeping_schedule.clone(),
                        16,
                        FreshnessPolicy::default(),
                    )
                    .unwrap();
                    let mut last = deployment.block(9, head.id().0, second.term, root);
                    last.context.round = Round::new(Epoch::new(2), View::new(9));
                    last.context.leader = creator.identity.clone();
                    last.timestamp = unix_now();
                    let light = certify_home(&last, &namespace, 0, &creator.voter);
                    let next = TermChange {
                        term: second.term + 1,
                        cut: TermCut {
                            height: last.height,
                            block: last.id().0,
                        },
                        ..change
                    };
                    let certificate = vera_domain::TermCertificate::by_operators(
                        next,
                        vec![vera_client::term::approve_term(&next, 0, &operator).unwrap()],
                    );
                    sleeping_node.answer("vera_getLightBlock", &light);
                    sleeping_node.answer("vera_getTermCertificate", &certificate);
                    sleeping_node.answer_for(
                        method,
                        serde_json::json!([u64::MAX]),
                        vera_permission::TermHistoryEntry::Classical {
                            certificate: Box::new(certificate),
                            evidence: Box::new(vera_permission::TermEvidence {
                                revision: light.clone(),
                                policy: administration_proof.clone(),
                                devices: device_proof.clone(),
                            }),
                        },
                    );
                    sleeping_node.answer_for(method, serde_json::json!([next.term]), &latest);
                    sleeping_node.serve_record(&light, &administration_proof);
                    sleeping_node.answer(
                        "vera_getCurrentPrefixProof",
                        vera_permission::PrefixResponse {
                            revision: light,
                            prefix: device_proof.clone(),
                        },
                    );
                    sleeping_node.asked.lock().clear();
                    sleeping_headers
                        .unbounded_send(GossipHeader::from_block(&last, 0, 0))
                        .unwrap();
                    client
                        .wait_for_height(last.height, std::time::Duration::from_secs(15))
                        .await
                        .unwrap();
                    assert_eq!(client.header_chain().certified_term_change(), Some(second));
                    assert_eq!(
                        sleeping_schedule.home_terms().unwrap().newest(),
                        Some(&next)
                    );
                    assert!(
                        !sleeping_node
                            .asked
                            .lock()
                            .contains(&"vera_getTermCertificate")
                    );
                }
            }

            let (node, headers) = Node::new();
            let schedule = Arc::new(FollowedSchedule::new(trust.clone(), node.clone()));
            let method = "vera_getHybridTermCertificate";
            let committee = "vera_getMldsa65CommitteeEvidence";
            let valid = evidence(
                &certify_home(&boundary, &namespace, 1, &backup.voter),
                &record,
            );
            node.answer(committee, &valid);
            assert!(schedule.refresh_through(2).await.is_err());
            let mut skipped = boundary.clone();
            skipped.term = change.term + 1;
            node.answer(
                committee,
                evidence(
                    &certify_home(&skipped, &namespace, 1, &backup.voter),
                    &record,
                ),
            );
            node.asked.lock().clear();
            assert!(schedule.refresh_through(2).await.is_err());
            assert_eq!(
                *node.asked.lock(),
                [committee, "vera_getTermHistory", method]
            );
            node.answer(committee, &valid);

            let mut invalid = proof.clone();
            invalid.certificate.devices.pop();
            node.answer(method, invalid);
            assert!(matches!(
                schedule.refresh_through(2).await,
                Err(FollowError::Handoff(_))
            ));
            let mut wrong = proof.clone();
            wrong.evidence.revision = certify_home(&cut, &namespace, 1, &backup.voter);
            node.answer(method, wrong);
            assert!(schedule.refresh_through(2).await.is_err());
            node.answer(method, &proof);
            node.answer(
                committee,
                evidence(
                    &certify_home(&boundary, &namespace, 0, &creator.voter),
                    &record,
                ),
            );
            assert!(schedule.refresh_through(2).await.is_err());
            assert_eq!(schedule.latest_epoch(), 1);
            node.answer(committee, valid);
            node.answer(method, Value::Null);
            assert!(schedule.refresh_through(2).await.is_err());
            node.answer(method, proof);
            // If the predecessor's current list records the successor's removal,
            // the cut must not be used to roll that removal back.
            let removed_set = NativeStateSet::init(
                context.child("removed"),
                native::state_config("removed", CacheRef::new(NZU16!(4084), NZUsize!(64))),
                None,
            )
            .await;
            let removed = devices
                .iter()
                .map(|device| {
                    let record = DeviceRecord {
                        admission: 1,
                        admitted: 0,
                        removed: (device.identity == backup.identity).then_some(5),
                    };
                    (
                        device_key(device.identity.as_ref().try_into().unwrap()),
                        Some(borsh::to_vec(&record).unwrap()),
                    )
                })
                .collect();
            let removed_readers = removed_set.readers();
            let _removed_set = removed_set
                .apply(
                    native::prepare(
                        NativeStateSet::new_batches(&removed_readers).await.unwrap(),
                        [vec![], vec![], removed, vec![]],
                    )
                    .await
                    .unwrap(),
                )
                .await;
            let (ra, rb, rv, rn) = futures::try_join!(
                removed_readers.0.read(),
                removed_readers.1.read(),
                removed_readers.2.read(),
                removed_readers.3.read()
            )
            .unwrap();
            let removed_root = vera_modules::module_state::combine_module_roots(&[
                ra.root().0,
                rb.root().0,
                rv.root().0,
                rn.root().0,
            ]);
            let mut removal = deployment.block(5, cut.id().0, 0, removed_root);
            removal.context.round = Round::new(Epoch::new(1), View::new(5));
            removal.context.leader = creator.identity.clone();
            node.answer(
                "vera_getCurrentPrefixProof",
                vera_permission::PrefixResponse {
                    revision: certify_home(&removal, &namespace, 0, &creator.voter),
                    prefix: native::prefix_proof_at(
                        [&*ra, &*rb, &*rv, &*rn],
                        removed_root,
                        ModuleId::Vera,
                        vera_modules::vera::devices::DEVICE_RECORDS_PREFIX,
                    )
                    .await
                    .unwrap(),
                },
            );
            assert!(matches!(
                schedule.refresh_through(2).await,
                Err(FollowError::Devices(vera_domain::TermError::Holder(_)))
            ));
            assert_eq!(schedule.latest_epoch(), 1);
            let removed_schedule = schedule;
            let schedule = Arc::new(FollowedSchedule::new(trust.clone(), node.clone()));
            // A new client sees only a header from a far later successor epoch.
            for epoch in 3..=HEAD_EPOCH {
                let height = epoch * 4 - 1;
                let mut boundary = deployment.block(height, cut.id().0, change.term, root);
                boundary.context.round = Round::new(Epoch::new(epoch - 1), View::new(height));
                boundary.context.leader = backup.identity.clone();
                let record = native::record_proof_at(
                    db,
                    root,
                    ModuleId::Vera,
                    &successor_checkpoint_key(epoch),
                )
                .await
                .unwrap();
                node.answer_for(
                    committee,
                    serde_json::json!([format!("{epoch:#x}")]),
                    evidence(
                        &certify_home(&boundary, &namespace, 1, &backup.voter),
                        &record,
                    ),
                );
            }

            let client = AcpLightClient::with_followed_schedule(
                node.clone(),
                schedule.clone(),
                16,
                FreshnessPolicy::default(),
            )
            .unwrap();
            let head_height = HEAD_EPOCH * 4;
            let mut head = deployment.block(head_height, boundary.id().0, change.term, root);
            head.context.round = Round::new(Epoch::new(HEAD_EPOCH), View::new(head_height));
            head.context.leader = backup.identity.clone();
            head.timestamp = unix_now();
            let head_light = certify_home(&head, &namespace, 1, &backup.voter);
            node.answer("vera_getLightBlock", &head_light);
            node.answer(
                "vera_getCurrentPrefixProof",
                vera_permission::PrefixResponse {
                    revision: head_light,
                    prefix: native::prefix_proof_at(
                        db,
                        root,
                        ModuleId::Vera,
                        vera_modules::vera::devices::DEVICE_RECORDS_PREFIX,
                    )
                    .await
                    .unwrap(),
                },
            );
            node.answer("vera_getTermCertificate", Value::Null);
            assert!(matches!(
                removed_schedule.refresh_through(2).await,
                Err(FollowError::Devices(vera_domain::TermError::Holder(_)))
            ));
            assert_eq!(removed_schedule.latest_epoch(), 1);
            headers
                .unbounded_send(GossipHeader::from_block(&head, 1, 0))
                .unwrap();
            client
                .wait_for_height(head_height, std::time::Duration::from_secs(15))
                .await
                .unwrap();
            assert_eq!(client.header_chain().certified_term_change(), Some(change));
            assert_eq!(schedule.latest_epoch(), HEAD_EPOCH);

            // With no handoff, a sole header also spans more than one bounded refresh.
            let (plain_node, plain_headers) = Node::new();
            let plain = Arc::new(FollowedSchedule::new(trust.clone(), plain_node.clone()));
            let plain_client = AcpLightClient::with_followed_schedule(
                plain_node.clone(),
                plain.clone(),
                16,
                FreshnessPolicy::default(),
            )
            .unwrap();
            for epoch in 2..=HEAD_EPOCH {
                let height = epoch * 4 - 1;
                let mut block = deployment.block(height, cut.id().0, 0, root);
                block.context.round = Round::new(Epoch::new(epoch - 1), View::new(height));
                block.context.leader = creator.identity.clone();
                let record = native::record_proof_at(
                    db,
                    root,
                    ModuleId::Vera,
                    &successor_checkpoint_key(epoch),
                )
                .await
                .unwrap();
                plain_node.answer_for(
                    committee,
                    serde_json::json!([format!("{epoch:#x}")]),
                    evidence(
                        &certify_home(&block, &namespace, 0, &creator.voter),
                        &record,
                    ),
                );
            }
            head.term = 0;
            head.context.leader = creator.identity.clone();
            head.timestamp = unix_now();
            plain_node.answer(
                "vera_getLightBlock",
                certify_home(&head, &namespace, 0, &creator.voter),
            );
            plain_headers
                .unbounded_send(GossipHeader::from_block(&head, 1, 0))
                .unwrap();
            plain_client
                .wait_for_height(head_height, std::time::Duration::from_secs(15))
                .await
                .unwrap();
            assert_eq!(plain.latest_epoch(), HEAD_EPOCH);

            // A classical operator certificate can authenticate a successor
            // in the same epoch when its policy and cut are proved by the predecessor.
            let (classical_node, _) = Node::new();
            let classical = ProofClient::with_transition(classical_node.clone(), trust);
            let operator_certificate = vera_domain::TermCertificate::by_operators(
                change,
                vec![vera_client::term::approve_term(&change, 0, &operator).unwrap()],
            );
            classical_node.answer("vera_getTermCertificate", operator_certificate);
            let cut_light = certify_home(&cut, &namespace, 0, &creator.voter);
            let administration_proof = native::record_proof_at(
                db,
                root,
                ModuleId::Vera,
                vera_modules::vera::administration::STATE_KEY,
            )
            .await
            .unwrap();
            let prefix = vera_modules::vera::devices::DEVICE_RECORDS_PREFIX;
            let device_proof = native::prefix_proof_at(db, root, ModuleId::Vera, prefix)
                .await
                .unwrap();
            classical_node.answer(
                "vera_getTermEvidence",
                vera_permission::TermEvidence {
                    revision: certify_home(&cut, &namespace, 1, &backup.voter),
                    policy: administration_proof.clone(),
                    devices: device_proof.clone(),
                },
            );
            let mut successor_head = deployment.block(5, cut.id().0, change.term, root);
            successor_head.context.round = Round::new(Epoch::new(1), View::new(5));
            successor_head.context.leader = backup.identity.clone();
            let successor_light = certify_home(&successor_head, &namespace, 1, &backup.voter);
            assert!(
                classical
                    .verify_finalized_block(&successor_light)
                    .await
                    .is_err()
            );
            classical_node.answer(
                "vera_getTermEvidence",
                vera_permission::TermEvidence {
                    revision: cut_light.clone(),
                    policy: administration_proof.clone(),
                    devices: device_proof.clone(),
                },
            );
            classical_node.serve_record(&cut_light, &administration_proof);
            classical_node.answer(
                "vera_getCurrentPrefixProof",
                vera_permission::PrefixResponse {
                    revision: cut_light.clone(),
                    prefix: device_proof.clone(),
                },
            );
            // The authenticated cut alone does not meet the successor's freshness floor.
            assert!(
                classical
                    .verify_finalized_block(&successor_light)
                    .await
                    .is_err()
            );
            classical_node.answer(
                "vera_getCurrentPrefixProof",
                vera_permission::PrefixResponse {
                    revision: successor_light.clone(),
                    prefix: device_proof,
                },
            );
            // A fresh device list alone cannot stand in for a fresh operator policy.
            assert!(
                classical
                    .verify_finalized_block(&successor_light)
                    .await
                    .is_err()
            );

            // The operator who signed the cut certificate may have been rotated out
            // by the current successor state.
            let rotated_set = NativeStateSet::init(
                context.child("rotated"),
                native::state_config("rotated", CacheRef::new(NZU16!(4084), NZUsize!(64))),
                None,
            )
            .await;
            let mut rotated = administration.clone();
            let new_operator = k256::ecdsa::SigningKey::from_slice(&[52; 32]).unwrap();
            rotated.policy.keys = vec![hex::encode(new_operator.verifying_key().to_sec1_bytes())];
            let rotated_readers = rotated_set.readers();
            let _rotated_set = rotated_set
                .apply(
                    native::prepare(
                        NativeStateSet::new_batches(&rotated_readers).await.unwrap(),
                        [
                            vec![],
                            vec![],
                            vec![(
                                vera_modules::vera::administration::STATE_KEY.to_vec(),
                                Some(borsh::to_vec(&rotated).unwrap()),
                            )],
                            vec![],
                        ],
                    )
                    .await
                    .unwrap(),
                )
                .await;
            let (pa, pb, pv, pn) = futures::try_join!(
                rotated_readers.0.read(),
                rotated_readers.1.read(),
                rotated_readers.2.read(),
                rotated_readers.3.read()
            )
            .unwrap();
            let rotated_db = [&*pa, &*pb, &*pv, &*pn];
            let rotated_root = vera_modules::module_state::combine_module_roots(&[
                pa.root().0,
                pb.root().0,
                pv.root().0,
                pn.root().0,
            ]);
            let mut rotated_head = successor_head.clone();
            rotated_head.module_state_root = rotated_root;
            let rotated_light = certify_home(&rotated_head, &namespace, 1, &backup.voter);
            classical_node.serve_record(
                &rotated_light,
                &native::record_proof_at(
                    rotated_db,
                    rotated_root,
                    ModuleId::Vera,
                    vera_modules::vera::administration::STATE_KEY,
                )
                .await
                .unwrap(),
            );
            classical_node.answer(
                "vera_getCurrentPrefixProof",
                vera_permission::PrefixResponse {
                    revision: rotated_light.clone(),
                    prefix: native::prefix_proof_at(
                        rotated_db,
                        rotated_root,
                        ModuleId::Vera,
                        prefix,
                    )
                    .await
                    .unwrap(),
                },
            );
            assert!(matches!(
                classical
                    .verify_finalized_block(&rotated_light)
                    .await
                    .unwrap_err()
                    .downcast_ref::<vera_domain::TermError>(),
                Some(vera_domain::TermError::Signature(_))
            ));

            // A real successor serves historical evidence only through the term
            // evidence method; current proofs always name its latest block.
            classical_node.serve_record(&successor_light, &administration_proof);
            classical_node.answer(
                "vera_getCurrentPrefixProof",
                vera_permission::PrefixResponse {
                    revision: successor_light.clone(),
                    prefix: native::prefix_proof_at(db, root, ModuleId::Vera, prefix)
                        .await
                        .unwrap(),
                },
            );
            assert!(
                classical
                    .verify_finalized_block(&successor_light)
                    .await
                    .is_ok()
            );
        },
    );
}
