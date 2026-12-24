//! Anchors of deployments that finalize with ML-DSA-65: a home registered by
//! its genesis committee, committees followed from evidence, its devices
//! checked against its terms, and a deployment that moved from BLS.

use commonware_glue::stateful::db::DatabaseSet as _;
use commonware_runtime::{Runner as _, Supervisor as _, buffer::paged::CacheRef};
use commonware_utils::{NZU16, NZUsize};
use vera_backend::native::{self, NativeStateSet};
use vera_domain::{
    CommitteeScheme, DeviceApproval, Mldsa65Checkpoint, ModuleId, TermCertificate, TermChange,
    TermCut, testing::MldsaTestDeployment,
};
use vera_modules::vera::anchors::{
    ANCHOR_GAS, AnchorRecord, CertifiedBy, FinalityRegistration, keyless_deployment_id,
};
use vera_modules::vera::mldsa65::{PublishedCheckpoint, ValidatorKey, successor_checkpoint_key};
use vera_permission::{RecordProof, RecordResponse};

use super::*;
use vera_modules::vera::VeraModule;

const EPOCH: u64 = 4;
const GENESIS_ID: B256 = B256::repeat_byte(9);
/// Price of an anchor of a home: one ML-DSA-65 signature.
const HOME_ANCHOR_GAS: u64 = 260_000;

/// The transport key of the device with secret `[seed; 32]`.
fn device(seed: u8) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

/// A home of `devices`, each with its own voter key.
fn home(devices: &[u8]) -> MldsaTestDeployment {
    let members: Vec<_> = devices
        .iter()
        .map(|&seed| (device(seed), [seed + 100; 32]))
        .collect();
    MldsaTestDeployment::new(GENESIS_ID, CommitteeScheme::HomeMlDsa65, EPOCH, &members)
}

fn published(checkpoint: &Mldsa65Checkpoint) -> PublishedCheckpoint {
    PublishedCheckpoint {
        genesis_id: checkpoint.genesis.0.0,
        epoch: checkpoint.epoch,
        scheme: checkpoint.scheme,
        validators: checkpoint
            .validators
            .iter()
            .map(|(identity, public_key)| ValidatorKey {
                identity: identity.as_ref().try_into().unwrap(),
                public_key: *public_key,
            })
            .collect(),
    }
}

fn finality(first: &Mldsa65Checkpoint) -> FinalityRegistration {
    FinalityRegistration {
        epoch_length: EPOCH,
        checkpoint: hex::encode(borsh::to_vec(&published(first)).unwrap()),
        // Device 1 created every home of these tests and holds term 0.
        creator: (first.scheme == vera_domain::CommitteeScheme::HomeMlDsa65).then(|| device(1)),
    }
}

fn keyless_id(first: &Mldsa65Checkpoint) -> B256 {
    keyless_deployment_id(&GENESIS_ID, &first.commitment())
}

/// Module state in which the operator applied `registrations` and granted
/// the signer with secret 13 the right to submit for each deployment.
fn administered(registrations: Vec<(B256, DeploymentRegistration)>) -> ModuleState {
    use k256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner as _};
    let operator = SigningKey::from_bytes(&[1; 32].into()).unwrap();
    let policy = OperatorPolicy {
        threshold: 1,
        keys: vec![hex::encode(operator.verifying_key().to_sec1_bytes())],
    };
    let mut modules = ModuleState::default();
    modules
        .vera
        .initialize_administration(policy.clone())
        .unwrap();
    let submitter = vera_crypto::bls::did_from_compressed_pubkey(&public(13)).unwrap();
    let commands = registrations
        .into_iter()
        .flat_map(|(deployment, registration)| {
            [
                AdministrativeCommand::RegisterDeployment(DeploymentRegistration {
                    operators: policy.clone(),
                    ..registration
                }),
                AdministrativeCommand::SetAnchorSubmitter(AnchorSubmitterGrant {
                    deployment: deployment.0,
                    submitter: submitter.clone(),
                    quota: QUOTA,
                }),
            ]
        });
    for (sequence, command) in commands.enumerate() {
        let request = AdministrativeRequest {
            genesis_id: GENESIS,
            sequence: sequence as u64,
            expires_at: 100,
            command,
        };
        let signature: Signature = operator
            .sign_prehash(&request.signing_digest().unwrap())
            .unwrap();
        let signed = SignedAdministrativeRequest {
            request,
            approvals: vec![OperatorApproval {
                signer: 0,
                signature: hex::encode(signature.to_bytes()),
                webauthn: None,
            }],
        };
        modules
            .vera
            .apply_administrative_request(&mut modules.acp, GENESIS, &NOW, &signed)
            .unwrap();
    }
    modules
}

/// A home registered by its committee of epoch 0.
fn home_registration(first: &Mldsa65Checkpoint) -> (B256, DeploymentRegistration) {
    (
        keyless_id(first),
        DeploymentRegistration {
            consensus_key: None,
            genesis_id: GENESIS_ID.0,
            operators: OperatorPolicy {
                threshold: 1,
                keys: Vec::new(),
            },
            devices: Vec::new(),
            finality: Some(finality(first)),
        },
    )
}

/// Execute `calls` in one block over `modules`; returns the receipts and the
/// identity module after the block.
fn run(modules: ModuleState, calls: Vec<Vec<u8>>) -> (Vec<ExecutionReceipt>, VeraModule) {
    let txs: Vec<Bytes> = calls
        .into_iter()
        .enumerate()
        .map(|(nonce, call)| native(nonce as u64, call))
        .collect();
    let executor = VeraExecutor::new(9001);
    executor.set_base_modules(modules);
    let (outcome, modules) = executor
        .execute_with_modules(
            &BlockContext::new(1, 100, 30_000_000),
            &txs,
            executor.snapshot(),
        )
        .unwrap();
    let [_, _, identity, _] = modules.changes_from(&VeraExecutor::new(9001).snapshot());
    let records = identity
        .into_iter()
        .filter_map(|(key, value)| value.map(|value| (key, value)))
        .collect();
    let vera = VeraModule::from_store(vera_modules::kv_store::InMemoryKvStore::from_pairs(records));
    (outcome.receipts, vera)
}

fn assert_refused(receipt: &ExecutionReceipt, kind: RefusalKind, gas: u64) {
    let refusal = receipt.refusal.as_ref().expect("refused");
    assert_eq!(
        (refusal.module, refusal.kind),
        (RefusingModule::Anchor, kind),
        "{}",
        refusal.message()
    );
    assert_eq!(receipt.gas_used, gas, "a refusal is charged in full");
}

fn assert_success(receipt: &ExecutionReceipt) {
    assert!(receipt.success(), "{:?}", receipt.refusal);
}

/// An anchor of `chain[height]`, finalized as `artifacts`, proving `chain[from]` its ancestor.
fn anchor_of(
    deployment: B256,
    chain: &[Block],
    from: usize,
    height: usize,
    artifacts: vera_domain::FinalizedArtifacts,
) -> Vec<u8> {
    IAnchor::anchorRevisionCall {
        deployment,
        block: artifacts.block.into(),
        descendants: Vec::new(),
        finalization: artifacts.finalization.into(),
        epochMaterial: artifacts.epoch_material.into(),
        ancestryProof: if from < height {
            proof(chain, from, height)
        } else {
            Bytes::new()
        },
    }
    .abi_encode()
}

fn advance(deployment: B256, evidence: &[Vec<u8>]) -> Vec<u8> {
    IAnchor::advanceCommitteeCall {
        deployment,
        successors: evidence.iter().cloned().map(Into::into).collect(),
    }
    .abi_encode()
}

/// The identity-partition `entries` in one native state: its combined root
/// and the record proof of each entry.
fn identity_state(entries: Vec<(Vec<u8>, Vec<u8>)>) -> (B256, Vec<RecordProof>) {
    let directory = tempfile::tempdir().unwrap();
    commonware_runtime::tokio::Runner::new(
        commonware_runtime::tokio::Config::new().with_storage_directory(directory.path()),
    )
    .start(|context| async move {
        let set = NativeStateSet::init(
            context.child("anchored"),
            native::state_config("anchored", CacheRef::new(NZU16!(4084), NZUsize!(64))),
            None,
        )
        .await;
        let identity = entries
            .iter()
            .map(|(key, value)| (key.clone(), Some(value.clone())))
            .collect();
        let readers = set.readers();
        let _set = set
            .apply(
                native::prepare(
                    native::NativeStateSet::new_batches(&readers).await.unwrap(),
                    [vec![], vec![], identity, vec![]],
                )
                .await
                .unwrap(),
            )
            .await;
        let states = futures::try_join!(
            readers.0.read(),
            readers.1.read(),
            readers.2.read(),
            readers.3.read()
        )
        .unwrap();
        let root = vera_modules::module_state::combine_module_roots(&[
            states.0.root().0,
            states.1.root().0,
            states.2.root().0,
            states.3.root().0,
        ]);
        let mut proofs = Vec::new();
        for (key, _) in &entries {
            proofs.push(
                native::record_proof_at(
                    [&states.0, &states.1, &states.2, &states.3],
                    root,
                    ModuleId::Vera,
                    key,
                )
                .await
                .unwrap(),
            );
        }
        (root, proofs)
    })
}

/// Evidence that `committee`, of `epoch - 1`, certified `record` at the last
/// block of its epoch, signed by its member at `signer`.
fn evidence(
    committee: &MldsaTestDeployment,
    signer: usize,
    epoch: u64,
    root: B256,
    record: RecordProof,
) -> Vec<u8> {
    let block = committee.block(epoch * EPOCH - 1, B256::repeat_byte(3), 0, root);
    serde_json::to_vec(&RecordResponse {
        revision: committee.light_block(&block, signer),
        record,
    })
    .unwrap()
}

/// Successor records of a home of devices 1 and 2 that admits device 3 from
/// epoch 2: epoch 1 unchanged, epoch 2 with the three devices. Returns the
/// committees of epoch 1 and 2 and the root holding both records with their
/// proofs.
fn admitting_third_device() -> (
    MldsaTestDeployment,
    MldsaTestDeployment,
    B256,
    Vec<RecordProof>,
) {
    let before = home(&[1, 2]);
    let after = home(&[1, 2, 3]);
    let unchanged = published(&before.checkpoint(1))
        .publication_digest()
        .unwrap()
        .to_vec();
    let changed = borsh::to_vec(&published(&after.checkpoint(2))).unwrap();
    let (root, proofs) = identity_state(vec![
        (successor_checkpoint_key(1), unchanged),
        (successor_checkpoint_key(2), changed),
    ]);
    (before, after, root, proofs)
}

#[test]
fn the_record_commitment_is_the_one_verifiers_pin() {
    let checkpoint = home(&[1, 2, 3]).checkpoint(5);
    assert_eq!(
        published(&checkpoint).commitment(),
        checkpoint.commitment().0
    );
}

#[test]
fn a_home_is_anchored_across_epochs_once_its_committees_are_shown() {
    let (before, after, root, proofs) = admitting_third_device();
    let first = before.checkpoint(0);
    let deployment = keyless_id(&first);
    let chain = after.chain(12, 0, 1);
    let creator = before.index_of(&device(1));
    let later = after.index_of(&device(1));
    let epoch_one = evidence(&before, creator, 1, root, proofs[0].clone());
    let epoch_two = evidence(&before, creator, 2, root, proofs[1].clone());
    let (receipts, modules) = run(
        administered(vec![home_registration(&first)]),
        vec![
            anchor_of(
                deployment,
                &chain,
                2,
                2,
                before.finalize(&chain[2], creator),
            ),
            // Epoch 2's committee is not shown yet.
            anchor_of(deployment, &chain, 2, 9, after.finalize(&chain[9], later)),
            advance(deployment, &[epoch_one.clone(), epoch_two.clone()]),
            anchor_of(deployment, &chain, 2, 9, after.finalize(&chain[9], later)),
            // Committees already held are skipped.
            advance(deployment, &[epoch_one, epoch_two]),
        ],
    );
    assert_success(&receipts[0]);
    assert_eq!(receipts[0].gas_used, HOME_ANCHOR_GAS);
    assert_refused(&receipts[1], RefusalKind::NotFound, HOME_ANCHOR_GAS);
    assert_success(&receipts[2]);
    // Two committee records cost less than the least any anchor call costs.
    assert_eq!(receipts[2].gas_used, ANCHOR_GAS);
    let event = IAnchor::CommitteeAdvanced::decode_log_data(&receipts[2].logs()[0].data).unwrap();
    assert_eq!((event.deployment.0, event.epoch), (deployment.0, 2));
    assert_success(&receipts[3]);
    assert_success(&receipts[4]);

    let vera = &modules;
    let latest = vera.latest_anchor(&deployment).unwrap().unwrap();
    assert_eq!((latest.sequence, latest.height), (2, 9));
    assert_eq!(latest.consensus_key, None);
    assert_eq!(
        latest.certified_by,
        CertifiedBy::Home {
            epoch: 2,
            committee: after.checkpoint(2).commitment(),
            device: B256::from(device(1)),
        }
    );
    let entry = vera.anchor_entry(&deployment, 1).unwrap().unwrap();
    assert_eq!(entry.certified_by.device(), Some(B256::from(device(1))));
    assert_eq!(
        AnchorRecord::decode(&deployment, &latest.encode()).unwrap(),
        latest
    );
    let registered = vera.registered_deployment(&deployment).unwrap();
    assert_eq!(registered.finality.unwrap().known_epoch, 2);
}

#[test]
fn a_committee_not_certified_by_its_predecessor_is_refused() {
    let (before, after, root, proofs) = admitting_third_device();
    let first = before.checkpoint(0);
    let deployment = keyless_id(&first);
    let third = after.index_of(&device(3));
    let epoch_one = evidence(
        &before,
        before.index_of(&device(1)),
        1,
        root,
        proofs[0].clone(),
    );
    // Epoch 2's record certified by a device that only epoch 2 lists.
    let by_newcomer = evidence(&after, third, 2, root, proofs[1].clone());
    // Epoch 1's record proven under another key.
    let misplaced = evidence(&before, 0, 1, root, proofs[1].clone());
    // A digest that is not the unchanged committee's.
    let (other_root, other_proofs) =
        identity_state(vec![(successor_checkpoint_key(1), vec![0xee; 32])]);
    let wrong_digest = evidence(&before, 0, 1, other_root, other_proofs[0].clone());
    let skipping = evidence(&before, 1, 2, root, proofs[1].clone());
    let (receipts, modules) = run(
        administered(vec![home_registration(&first)]),
        vec![
            advance(deployment, &[misplaced]),
            advance(deployment, &[wrong_digest]),
            advance(deployment, &[skipping]),
            advance(deployment, &[epoch_one.clone(), by_newcomer]),
            advance(deployment, &[epoch_one]),
        ],
    );
    assert_refused(&receipts[0], RefusalKind::InvalidProof, ANCHOR_GAS);
    assert_refused(&receipts[1], RefusalKind::InvalidProof, ANCHOR_GAS);
    assert_refused(&receipts[2], RefusalKind::NotFound, ANCHOR_GAS);
    assert_refused(&receipts[3], RefusalKind::InvalidProof, ANCHOR_GAS);
    assert_success(&receipts[4]);
    let registered = modules.registered_deployment(&deployment).unwrap();
    assert_eq!(registered.finality.unwrap().known_epoch, 1);
}

#[test]
fn a_changed_committee_is_admitted_only_when_the_holder_of_its_term_certified_it() {
    let (before, _, root, proofs) = admitting_third_device();
    let first = before.checkpoint(0);
    let deployment = keyless_id(&first);
    let [holder, listed] = [1, 2].map(|seed| before.index_of(&device(seed)));
    let epoch_one = evidence(&before, holder, 1, root, proofs[0].clone());
    // Device 2 is listed and holds no term. It certifies a committee with a
    // key added, which would let that key finalize alone from epoch 2 on.
    let by_listed = evidence(&before, listed, 2, root, proofs[1].clone());
    let by_holder = evidence(&before, holder, 2, root, proofs[1].clone());
    // Nor does it certify the committee the verifier already holds.
    let unchanged_by_listed = evidence(&before, listed, 1, root, proofs[0].clone());
    let (receipts, modules) = run(
        administered(vec![home_registration(&first)]),
        vec![
            advance(deployment, &[epoch_one.clone(), by_listed]),
            advance(deployment, &[unchanged_by_listed]),
            advance(deployment, &[epoch_one, by_holder]),
        ],
    );
    assert_refused(&receipts[0], RefusalKind::InvalidProof, ANCHOR_GAS);
    assert_refused(&receipts[1], RefusalKind::InvalidProof, ANCHOR_GAS);
    assert_success(&receipts[2]);
    let registered = modules.registered_deployment(&deployment).unwrap();
    assert_eq!(registered.finality.unwrap().known_epoch, 2);
}

#[test]
fn a_signature_by_a_key_the_committee_does_not_list_is_refused() {
    let listed = home(&[1, 2]);
    let first = listed.checkpoint(0);
    let deployment = keyless_id(&first);
    let chain = listed.chain(3, 0, 1);
    let outsider = vera_crypto::mldsa65::SigningKey::from_seed(&[77; 32]);
    let (receipts, _) = run(
        administered(vec![home_registration(&first)]),
        vec![
            anchor_of(
                deployment,
                &chain,
                2,
                2,
                listed.finalize_as(&chain[2], 0, &outsider),
            ),
            anchor_of(
                deployment,
                &chain,
                2,
                2,
                listed.finalize_as(&chain[2], 2, &outsider),
            ),
            anchor_of(
                deployment,
                &chain,
                2,
                2,
                listed.finalize(&chain[2], listed.index_of(&device(1))),
            ),
        ],
    );
    assert_refused(&receipts[0], RefusalKind::InvalidProof, HOME_ANCHOR_GAS);
    assert_refused(&receipts[1], RefusalKind::InvalidProof, HOME_ANCHOR_GAS);
    assert_success(&receipts[2]);
}

/// A change of the home to `term` held by device `holder` at `cut`, approved
/// by the devices `approvers`.
fn home_term(deployment: B256, term: u64, holder: u8, cut: &Block, approvers: &[u8]) -> Vec<u8> {
    let change = TermChange {
        genesis_id: GENESIS_ID,
        term,
        holder: B256::from(device(holder)),
        cut: TermCut {
            height: cut.height,
            block: cut.id().0,
        },
    };
    let approvals = approvers
        .iter()
        .map(|&approver| DeviceApproval::sign(&[approver; 32], &change))
        .collect();
    IAnchor::changeTermCall {
        deployment,
        certificate: serde_json::to_vec(&TermCertificate::by_devices(change, approvals))
            .unwrap()
            .into(),
    }
    .abi_encode()
}

#[test]
fn a_recorded_term_admits_anchors_signed_by_its_holder_only() {
    let (before, after, root, proofs) = admitting_third_device();
    let first = before.checkpoint(0);
    let deployment = keyless_id(&first);
    let mut chain = after.chain(9, 0, 1);
    for _ in 0..2 {
        let next = after.child(&chain[chain.len() - 1], 1, B256::repeat_byte(2));
        chain.push(next);
    }
    let [one, two] = [1, 2].map(|seed| after.index_of(&device(seed)));
    let creator = before.index_of(&device(1));
    let (receipts, modules) = run(
        administered(vec![home_registration(&first)]),
        vec![
            anchor_of(
                deployment,
                &chain,
                2,
                2,
                before.finalize(&chain[2], before.index_of(&device(1))),
            ),
            // The cut's epoch is not shown yet.
            home_term(deployment, 1, 1, &chain[9], &[1, 2]),
            advance(
                deployment,
                &[
                    evidence(&before, creator, 1, root, proofs[0].clone()),
                    evidence(&before, creator, 2, root, proofs[1].clone()),
                ],
            ),
            // Two of the three devices epoch 2 lists approve; one does not,
            // and a device it does not list does not count.
            home_term(deployment, 1, 1, &chain[9], &[2]),
            home_term(deployment, 1, 1, &chain[9], &[2, 4]),
            home_term(deployment, 1, 1, &chain[9], &[2, 3]),
            // Device 2 is listed but does not hold term 1.
            anchor_of(deployment, &chain, 9, 11, after.finalize(&chain[11], two)),
            anchor_of(deployment, &chain, 9, 11, after.finalize(&chain[11], one)),
        ],
    );
    assert_success(&receipts[0]);
    assert_refused(&receipts[1], RefusalKind::NotFound, ANCHOR_GAS);
    assert_success(&receipts[2]);
    assert_refused(&receipts[3], RefusalKind::InvalidProof, ANCHOR_GAS);
    assert_refused(&receipts[4], RefusalKind::InvalidProof, ANCHOR_GAS);
    assert_success(&receipts[5]);
    assert_refused(&receipts[6], RefusalKind::InvalidProof, HOME_ANCHOR_GAS);
    assert!(
        receipts[6]
            .refusal
            .as_ref()
            .unwrap()
            .message()
            .contains("does not hold the term"),
    );
    assert_success(&receipts[7]);
    let latest = modules.latest_anchor(&deployment).unwrap().unwrap();
    assert_eq!((latest.height, latest.term), (11, 1));
    assert_eq!(latest.certified_by.device(), Some(B256::from(device(1))));
}

#[test]
fn a_deployment_that_moved_from_bls_is_anchored_under_both_schemes() {
    let bls = TestDeployment::new(41);
    let members: Vec<_> = (1..=4)
        .map(|seed| (device(seed), [seed + 50; 32]))
        .collect();
    let committee = MldsaTestDeployment::new(GENESIS_ID, CommitteeScheme::MlDsa65, EPOCH, &members);
    let activation = committee.checkpoint(1);
    let key = bls.key().encode();
    let deployment = deployment_id(&key);
    let registration = DeploymentRegistration {
        consensus_key: Some(hex::encode(&key)),
        genesis_id: GENESIS_ID.0,
        operators: OperatorPolicy {
            threshold: 1,
            keys: Vec::new(),
        },
        devices: Vec::new(),
        finality: Some(finality(&activation)),
    };
    let chain = committee.chain(7, 0, 1);
    let committee_gas = ANCHOR_GAS + 3 * 10_000;
    let (receipts, modules) = run(
        administered(vec![(deployment, registration)]),
        vec![
            anchor_of(deployment, &chain, 2, 2, bls.finalize(&chain[2])),
            // The key does not finalize an epoch from activation on.
            anchor_of(deployment, &chain, 2, 6, bls.finalize(&chain[6])),
            anchor_of(deployment, &chain, 2, 6, committee.finalize(&chain[6], 0)),
        ],
    );
    assert_success(&receipts[0]);
    assert_eq!(receipts[0].gas_used, ANCHOR_GAS);
    assert_refused(&receipts[1], RefusalKind::InvalidProof, ANCHOR_GAS);
    assert_success(&receipts[2]);
    assert_eq!(receipts[2].gas_used, committee_gas);
    let vera = &modules;
    assert_eq!(
        vera.anchor_entry(&deployment, 1)
            .unwrap()
            .unwrap()
            .certified_by,
        CertifiedBy::Threshold
    );
    let latest = vera.latest_anchor(&deployment).unwrap().unwrap();
    assert_eq!(latest.consensus_key, Some(key.to_vec().into()));
    assert_eq!(
        latest.certified_by,
        CertifiedBy::Committee {
            epoch: 1,
            committee: activation.commitment(),
        }
    );
}
