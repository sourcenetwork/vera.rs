use alloy_primitives::B256;
use commonware_glue::stateful::db::DatabaseSet as _;
use commonware_runtime::{Runner as _, Supervisor as _, buffer::paged::CacheRef, tokio as runtime};
use commonware_utils::{NZU16, NZUsize};
use vera_backend::native::{self, NativeStateSet};
use vera_domain::{LightBlock, testing::TestDeployment};
use vera_modules::{
    ModuleState,
    acp::{relationship_values::actor_relationship, types::PolicyCmd},
    kv_store::ModuleKvStore as _,
    module_state::combine_module_roots,
    types::{BlockExecCtx, TxExecCtx},
    vera::VeraModule,
};
use vera_permission::{PermissionResponse, RecordResponse};

use super::*;
use crate::VeraClient;
use crate::client::stub::{Reply, Stub};
use crate::devices::fixture;

const NAMESPACE: &str = "bulletin/team";
const DEPLOYMENT: u64 = 7;
const OWNER: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

struct Evidence {
    policy: RecordResponse,
    reader: RecordResponse,
    device: RecordResponse,
    permission: PermissionResponse,
}

async fn evidence(
    set: &NativeStateSet,
    state: &ModuleState,
    policy: &str,
    device: &[u8; 32],
    revision: impl FnOnce(B256) -> LightBlock,
) -> Evidence {
    set.apply(
        native::prepare(
            set.new_batches().await,
            state.diff_from(&ModuleState::default()),
        )
        .await
        .unwrap(),
    )
    .await;
    let (a, b, h, n) = futures::join!(set.0.read(), set.1.read(), set.2.read(), set.3.read());
    let root = combine_module_roots(&[a.root().0, b.root().0, h.root().0, n.root().0]);
    let revision = revision(root);
    let partitions = [&*a, &*b, &*h, &*n];
    let namespace_policy = native::record_proof_at(
        partitions,
        root,
        ModuleId::Bulletin,
        &keys::sealed_namespace_policy_key(NAMESPACE),
    )
    .await
    .unwrap();
    let reader = native::record_proof_at(
        partitions,
        root,
        ModuleId::Bulletin,
        &keys::sealed_reader_key(NAMESPACE, device),
    )
    .await
    .unwrap();
    let admission = native::record_proof_at(partitions, root, ModuleId::Vera, &device_key(device))
        .await
        .unwrap();
    let permission = native::permission_proof_at(
        partitions,
        root,
        state.acp.store().clone(),
        policy,
        &reader_access(NAMESPACE, device).unwrap(),
        PERMISSION_LIMITS,
    )
    .await
    .unwrap();

    Evidence {
        policy: RecordResponse {
            revision: revision.clone(),
            record: namespace_policy,
        },
        reader: RecordResponse {
            revision: revision.clone(),
            record: reader,
        },
        device: RecordResponse {
            revision: revision.clone(),
            record: admission,
        },
        permission: PermissionResponse {
            revision,
            proof: permission,
        },
    }
}

fn eligible_state(device: &[u8; 32]) -> (ModuleState, String) {
    let mut state = ModuleState::default();
    let owner = OWNER.parse().unwrap();
    state.vera.seed_devices([*device]).unwrap();
    state.bulletin.seed_sealed_bulletin();
    state
        .bulletin
        .register_namespace(
            &mut state.acp,
            &BlockExecCtx::default(),
            &TxExecCtx {
                sequence: 0,
                tx_hash: vec![1; 32],
                signer: OWNER.into(),
            },
            &owner,
            NAMESPACE,
        )
        .unwrap();
    let policy = state
        .bulletin
        .enable_sealed_namespace(&mut state.acp, &owner, NAMESPACE)
        .unwrap();
    let signing = (1..=8)
        .map(|seed| ed25519_dalek::SigningKey::from_bytes(&fixture::seed(seed)))
        .find(|key| key.verifying_key().to_bytes() == *device)
        .unwrap();
    let admission = state.vera.devices().unwrap().get(device).unwrap().admission;
    let genesis = BlockExecCtx::default().genesis_id;
    let reader = ReaderPossession::sign(
        &signing,
        genesis,
        NAMESPACE,
        admission,
        &DeviceEncryptionKey::from_seed(&[4; 32]),
    )
    .unwrap();
    state
        .bulletin
        .set_sealed_reader(
            &mut state.acp,
            &state.vera,
            &genesis,
            &owner,
            NAMESPACE,
            device,
            Some(reader.public_key),
            &reader.proof,
        )
        .unwrap();
    (state, policy)
}

fn revoked_permission(mut state: ModuleState, policy: &str, device: &[u8; 32]) -> ModuleState {
    let request = reader_access(NAMESPACE, device).unwrap();
    let reader = actor_relationship("namespace", NAMESPACE, "reader", &request.actor.0).unwrap();
    state
        .acp
        .direct_policy_cmd(
            &OWNER.parse().unwrap(),
            policy,
            PolicyCmd::DeleteRelationship(reader),
        )
        .unwrap();
    state
}

fn removed_device(mut state: ModuleState, device: &[u8; 32]) -> ModuleState {
    let mut store = state.vera.store().clone();
    let key = device_key(device);
    let mut record = DeviceRecord::try_from_slice(store.get(&key).unwrap().as_ref()).unwrap();
    record.removed = Some(13);
    store.put(&key, borsh::to_vec(&record).unwrap());
    state.vera = VeraModule::from_store(store);
    state
}

fn response(value: &impl serde::Serialize) -> Reply {
    Reply::Result(serde_json::to_value(value).unwrap())
}

#[tokio::test]
async fn sdk_seals_only_when_recipient_evidence_allows_at_one_certified_root() {
    let device = fixture::key(1).0;
    let deployment = TestDeployment::new(DEPLOYMENT);
    let trust = deployment.key();
    let (active, revoked, removed) = std::thread::spawn(move || {
        let directory = tempfile::tempdir().unwrap();
        runtime::Runner::new(runtime::Config::new().with_storage_directory(directory.path())).start(
            |context| async move {
                let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
                let (active, policy) = eligible_state(&device);
                let revoked = revoked_permission(active.clone(), &policy, &device);
                let removed = removed_device(active.clone(), &device);
                let mut output = Vec::new();
                for (slot, height, state) in [
                    ("eligible", 12, active),
                    ("revoked", 13, revoked),
                    ("removed", 13, removed),
                ] {
                    let set = NativeStateSet::init(
                        context.child(slot),
                        native::state_config(slot, cache.clone()),
                        None,
                    )
                    .await;
                    output.push(
                        evidence(&set, &state, &policy, &device, |root| {
                            let block = deployment.block(height, B256::repeat_byte(0x10), 0, root);
                            deployment.light_block(&block)
                        })
                        .await,
                    );
                }
                let [active, revoked, removed]: [Evidence; 3] = output.try_into().ok().unwrap();
                (active, revoked, removed)
            },
        )
    })
    .join()
    .unwrap();

    let publication = || Publication {
        deployment_id: DEPLOYMENT,
        genesis_id: [3; 32],
        namespace: NAMESPACE,
        publisher: OWNER,
    };
    for (selection, permission, result) in [
        (&active, Some(&active.permission), "allowed"),
        (&revoked, Some(&revoked.permission), "denied"),
        (&removed, None, "denied"),
        (&active, Some(&revoked.permission), "mixed"),
    ] {
        let mut replies = vec![
            response(&selection.policy),
            response(&selection.reader),
            response(&selection.device),
        ];
        if let Some(permission) = permission {
            replies.push(response(permission));
        }
        let stub = Stub::serve(replies);
        let sealed = VeraClient::new(stub.url.clone())
            .prepare_sealed_bulletin_post(publication(), &[device], 10, &trust, b"body")
            .await;
        match result {
            "allowed" => assert_eq!(sealed.unwrap().header.recipients[0].device, device),
            "denied" => assert!(
                matches!(sealed, Err(SealedPostError::RecipientKeys)),
                "{sealed:?}"
            ),
            "mixed" => assert!(
                matches!(
                    sealed,
                    Err(SealedPostError::ReaderProof(ClientError::InvalidResponse(
                        "sealed bulletin proofs selected different state roots; retry"
                    )))
                ),
                "{sealed:?}"
            ),
            _ => unreachable!(),
        }
        let requests = stub.requests();
        for request in &requests[1..] {
            assert_eq!(fixture::minimum(request), selection.policy.revision.height);
        }
    }
}
