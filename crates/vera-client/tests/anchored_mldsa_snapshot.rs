//! A policy snapshot of a deployment that finalizes with ML-DSA-65, anchored
//! by another, verified with the anchoring deployment's committee alone.

#![cfg(feature = "post-quantum")]

use alloy_primitives::{B256, keccak256};
use commonware_glue::stateful::db::DatabaseSet as _;
use commonware_runtime::{Runner as _, Supervisor as _, buffer::paged::CacheRef, tokio};
use commonware_utils::{NZU16, NZUsize};
use vera_backend::native::{self, NativeStateSet};
use vera_client::anchoring::{AnchoredSnapshot, AnchoringError};
use vera_domain::{
    CommitteeScheme, HomeTerms, Mldsa65EpochTrust, Mldsa65TransitionTrust, ModuleId,
    testing::MldsaTestDeployment,
};
use vera_modules::{
    acp::{AcpModule, types::PolicyMarshalingType},
    kv_store::InMemoryKvStore,
    vera::anchors::{AnchorRecord, CertifiedBy, anchor_key, keyless_deployment_id},
};
use vera_permission::{PolicySnapshotProof, RecordProof, RecordResponse};

const EPOCH: u64 = 4;
const OWNER: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
const DEFINITION: &str = "
name: notes
resources:
  - name: note
    relations:
      - name: reader
    permissions:
      - name: read
        expr: reader
";

fn identity(seed: u8) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

fn deployment(genesis: u8, scheme: CommitteeScheme, seeds: &[u8]) -> MldsaTestDeployment {
    let members: Vec<_> = seeds
        .iter()
        .map(|&seed| (identity(seed), [seed + 100; 32]))
        .collect();
    MldsaTestDeployment::new(B256::repeat_byte(genesis), scheme, EPOCH, &members)
}

/// Changes to the four native partitions, in partition order.
type Changes = [Vec<(Vec<u8>, Option<Vec<u8>>)>; 4];

struct Captured {
    root: B256,
    record: Option<RecordProof>,
    snapshot: Option<PolicySnapshotProof>,
}

/// Commit `changes` to the four partitions and prove `record` in the vera
/// partition and the snapshot of `policy` at the resulting root.
fn capture(changes: Changes, record: Option<Vec<u8>>, policy: Option<String>) -> Captured {
    let directory = tempfile::tempdir().unwrap();
    tokio::Runner::new(tokio::Config::new().with_storage_directory(directory.path())).start(
        |context| async move {
            let set = NativeStateSet::init(
                context.child("snapshot"),
                native::state_config("snapshot", CacheRef::new(NZU16!(4084), NZUsize!(64))),
                None,
            )
            .await;
            let readers = set.readers();
            let _set = set
                .apply(
                    native::prepare(
                        native::NativeStateSet::new_batches(&readers).await.unwrap(),
                        changes,
                    )
                    .await
                    .unwrap(),
                )
                .await;
            let (a, b, h, n) = futures::try_join!(
                readers.0.read(),
                readers.1.read(),
                readers.2.read(),
                readers.3.read()
            )
            .unwrap();
            let root = vera_modules::module_state::combine_module_roots(&[
                a.root().0,
                b.root().0,
                h.root().0,
                n.root().0,
            ]);
            let partitions = [&*a, &*b, &*h, &*n];
            let record = match record {
                Some(key) => Some(
                    native::record_proof_at(partitions, root, ModuleId::Vera, &key)
                        .await
                        .unwrap(),
                ),
                None => None,
            };
            let snapshot = match policy {
                Some(policy) => Some(
                    native::policy_snapshot_at(partitions, root, &policy)
                        .await
                        .unwrap(),
                ),
                None => None,
            };
            Captured {
                root,
                record,
                snapshot,
            }
        },
    )
}

/// The anchored deployment's policy, captured at a revision of its epoch 1,
/// and the anchor the anchoring deployment records for that revision.
struct Anchored {
    id: B256,
    policy: String,
    revision: vera_domain::LightBlock,
    proof: PolicySnapshotProof,
    record: AnchorRecord,
}

fn anchored(
    anchored: &MldsaTestDeployment,
    certified_by: impl Fn(B256, B256) -> CertifiedBy,
) -> Anchored {
    let mut acp = AcpModule::new();
    let policy = acp
        .create_policy(
            &OWNER.parse().unwrap(),
            DEFINITION,
            PolicyMarshalingType::ShortYaml,
            Default::default(),
        )
        .unwrap()
        .policy
        .id
        .to_string();
    let changes = acp.store().diff_from(&InMemoryKvStore::default());
    let captured = capture(
        [changes, vec![], vec![], vec![]],
        None,
        Some(policy.clone()),
    );
    let block = anchored.block(EPOCH + 2, B256::repeat_byte(4), 1, captured.root);
    let revision = anchored.light_block(&block, 0);
    let committee = anchored.checkpoint(1);
    let signer = B256::from_slice(committee.validators[0].0.as_ref());
    let id = keyless_deployment_id(&anchored.genesis().0, &anchored.checkpoint(0).commitment());
    let record = AnchorRecord {
        deployment: id,
        consensus_key: None,
        sequence: 1,
        order: 3,
        height: block.height,
        block_hash: keccak256(revision.artifacts().unwrap().block),
        term: 1,
        timestamp: block.timestamp,
        module_state_root: captured.root,
        anchored_at: 2,
        certified_by: certified_by(committee.commitment(), signer),
    };
    Anchored {
        id,
        policy,
        revision,
        proof: captured.snapshot.unwrap(),
        record,
    }
}

/// The anchoring deployment's evidence of `record` at a revision of its epoch 0.
fn anchor_evidence(anchoring: &MldsaTestDeployment, record: &AnchorRecord) -> RecordResponse {
    let key = anchor_key(&record.deployment);
    let captured = capture(
        [
            vec![],
            vec![],
            vec![(key.clone(), Some(record.encode()))],
            vec![],
        ],
        Some(key),
        None,
    );
    let block = anchoring.block(2, B256::repeat_byte(6), 0, captured.root);
    RecordResponse {
        revision: anchoring.light_block(&block, 0),
        record: captured.record.unwrap(),
    }
}

fn trust(anchoring: &MldsaTestDeployment) -> Mldsa65TransitionTrust {
    let checkpoint = anchoring.checkpoint(0);
    let creator = checkpoint.validators[0].0.clone();
    let epoch = Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint).unwrap();
    Mldsa65TransitionTrust::post_quantum_only(epoch, std::num::NonZeroU64::new(EPOCH).unwrap())
        .with_home_terms(HomeTerms::new(creator))
}

fn verifies_under_the_anchoring_committee(
    anchoring: &MldsaTestDeployment,
    anchored_deployment: &MldsaTestDeployment,
    certified_by: impl Fn(B256, B256) -> CertifiedBy,
) {
    let anchored = anchored(anchored_deployment, certified_by);
    let snapshot = AnchoredSnapshot {
        policy: anchored.policy.clone(),
        revision: anchored.revision.clone(),
        proof: anchored.proof.clone(),
        anchor: anchor_evidence(anchoring, &anchored.record),
    };
    let snapshot = AnchoredSnapshot::decode(&snapshot.encode()).unwrap();

    let verified = snapshot
        .verify(&anchored.id, &anchored.policy, &trust(anchoring), 2)
        .unwrap();
    assert_eq!(verified.anchor, anchored.record);
    assert_eq!(verified.anchor_revision, 2);

    // Another revision of the anchored deployment, with the same state, is
    // not the anchored block.
    let other = anchored_deployment.block(
        EPOCH + 3,
        B256::repeat_byte(4),
        1,
        anchored.record.module_state_root,
    );
    let mut moved = snapshot.clone();
    moved.revision = anchored_deployment.light_block(&other, 0);
    assert!(matches!(
        moved.verify(&anchored.id, &anchored.policy, &trust(anchoring), 2),
        Err(AnchoringError::NotAnchored { .. })
    ));

    // Anchor evidence of a committee the verifier does not trust is refused.
    let impostor = deployment(0x21, CommitteeScheme::MlDsa65, &[41, 42, 43]);
    let mut forged = snapshot.clone();
    forged.anchor = anchor_evidence(&impostor, &anchored.record);
    assert!(
        forged
            .verify(&anchored.id, &anchored.policy, &trust(anchoring), 2)
            .is_err()
    );

    // The anchoring deployment's revision must reach the caller's minimum.
    assert!(
        snapshot
            .verify(&anchored.id, &anchored.policy, &trust(anchoring), 3)
            .is_err()
    );
}

#[test]
fn a_home_anchored_by_a_committee_verifies_under_the_committee_alone() {
    let committee = deployment(0x11, CommitteeScheme::MlDsa65, &[1, 2, 3, 4]);
    let home = deployment(0x12, CommitteeScheme::HomeMlDsa65, &[7, 8]);
    verifies_under_the_anchoring_committee(&committee, &home, |committee, device| {
        CertifiedBy::Home {
            epoch: 1,
            committee,
            device,
        }
    });
}

#[test]
fn a_committee_anchored_by_a_home_verifies_under_the_home_alone() {
    let home = deployment(0x13, CommitteeScheme::HomeMlDsa65, &[7, 8]);
    let committee = deployment(0x14, CommitteeScheme::MlDsa65, &[1, 2, 3, 4]);
    verifies_under_the_anchoring_committee(&home, &committee, |committee, _| {
        CertifiedBy::Committee {
            epoch: 1,
            committee,
        }
    });
}

#[test]
fn a_threshold_anchor_without_a_key_is_refused() {
    let committee = deployment(0x15, CommitteeScheme::MlDsa65, &[1, 2, 3, 4]);
    let home = deployment(0x16, CommitteeScheme::HomeMlDsa65, &[7, 8]);
    let anchored = anchored(&home, |_, _| CertifiedBy::Threshold);
    let snapshot = AnchoredSnapshot {
        policy: anchored.policy.clone(),
        revision: anchored.revision,
        proof: anchored.proof,
        anchor: anchor_evidence(&committee, &anchored.record),
    };
    // A threshold anchor without a key does not decode as a record.
    assert!(
        snapshot
            .verify(&anchored.id, &anchored.policy, &trust(&committee), 0)
            .is_err()
    );
}
