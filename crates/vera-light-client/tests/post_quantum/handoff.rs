//! A client that slept through a handoff learns the successor from the
//! previous holder's signed cut and the devices enrolled there.

use super::*;
use commonware_codec::DecodeExt as _;
use commonware_glue::stateful::db::DatabaseSet as _;
use commonware_runtime::{Runner as _, Supervisor as _, buffer::paged::CacheRef, tokio};
use commonware_utils::{NZU16, NZUsize};
use vera_backend::native::{self, NativeStateSet};
use vera_domain::{HomeTerms, HybridDeviceApproval, HybridTermCertificate, TermChange, TermCut};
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
            set.apply(
                native::prepare(set.new_batches().await, [vec![], vec![], entries, vec![]])
                    .await
                    .unwrap(),
            )
            .await;
            let (a, b, v, n) =
                futures::join!(set.0.read(), set.1.read(), set.2.read(), set.3.read());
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
                term: 1,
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
            let mut boundary = deployment.block(6, cut.id().0, 1, root);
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
            let (node, headers) = Node::new();
            let schedule = Arc::new(FollowedSchedule::new(trust, node.clone()));
            let method = "vera_getHybridTermCertificate";
            let committee = "vera_getMldsa65CommitteeEvidence";
            let valid = evidence(
                &certify_home(&boundary, &namespace, 1, &backup.voter),
                &record,
            );
            node.answer(committee, &valid);
            assert!(schedule.refresh_through(2).await.is_err());
            let mut skipped = boundary.clone();
            skipped.term = 2;
            node.answer(
                committee,
                evidence(
                    &certify_home(&skipped, &namespace, 1, &backup.voter),
                    &record,
                ),
            );
            node.asked.lock().clear();
            assert!(schedule.refresh_through(2).await.is_err());
            assert_eq!(*node.asked.lock(), [committee]);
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
            // A new client sees only a header from the successor epoch.
            let client = AcpLightClient::with_followed_schedule(
                node.clone(),
                schedule.clone(),
                16,
                FreshnessPolicy::default(),
            )
            .unwrap();
            let mut head = deployment.block(8, boundary.id().0, 1, root);
            head.context.round = Round::new(Epoch::new(2), View::new(8));
            head.context.leader = backup.identity.clone();
            head.timestamp = unix_now();
            node.answer(
                "vera_getLightBlock",
                certify_home(&head, &namespace, 1, &backup.voter),
            );
            node.answer("vera_getTermCertificate", Value::Null);
            headers
                .unbounded_send(GossipHeader::from_block(&head, 1, 0))
                .unwrap();
            client.wait_for_height(8, WAIT).await.unwrap();
            assert_eq!(client.header_chain().certified_term_change(), Some(change));
            assert_eq!(schedule.latest_epoch(), 2);
        },
    );
}
