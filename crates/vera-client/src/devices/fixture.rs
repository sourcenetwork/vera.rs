//! Certified identity state holding an operator policy and device records,
//! with the responses a node gives for both.

use alloy_primitives::B256;
use serde_json::Value;
use vera_domain::{ConsensusPublicKey, ModuleId, testing::TestDeployment};
use vera_modules::vera::administration::{AdministrationState, OperatorPolicy, STATE_KEY};
use vera_modules::vera::devices::{DEVICE_PREFIX, DEVICE_RECORDS_PREFIX, DeviceRecord, device_key};
use vera_permission::{PrefixProof, PrefixResponse, RecordProof, RecordResponse};

use crate::client::stub::Reply;

/// The seed of test device `device`.
pub(crate) const fn seed(device: u8) -> [u8; 32] {
    [device; 32]
}

/// The transport key of test device `device`.
pub(crate) fn key(device: u8) -> B256 {
    B256::from(
        ed25519_dalek::SigningKey::from_bytes(&seed(device))
            .verifying_key()
            .to_bytes(),
    )
}

/// The stored record of `device`, admitted at `admitted` and removed at `removed`.
pub(crate) fn record(device: u8, admitted: u64, removed: Option<u64>) -> (Vec<u8>, Vec<u8>) {
    let record = DeviceRecord {
        admission: u64::from(device),
        admitted,
        removed,
    };
    (device_key(&key(device).0), borsh::to_vec(&record).unwrap())
}

/// The transport key `device` enrolled for the admission [`record`] gives it.
pub(crate) fn transport(device: u8) -> (Vec<u8>, Vec<u8>) {
    let binding = vera_modules::vera::devices::DeviceTransportKey {
        genesis_id: [7; 32],
        admission: u64::from(device),
        public_key: [device; vera_crypto::mldsa65::PUBLIC_KEY_BYTES],
    };
    (
        vera_modules::vera::devices::device_transport_key(&key(device).0),
        borsh::to_vec(&binding).unwrap(),
    )
}

/// The secp256k1 key of the fixture's only operator.
pub(crate) fn operator() -> k256::ecdsa::SigningKey {
    k256::ecdsa::SigningKey::from_bytes((&[11u8; 32]).into()).unwrap()
}

/// A deployment whose identity state holds an operator policy and `records`.
pub(crate) struct Certified {
    deployment: TestDeployment,
    root: B256,
    administration: RecordProof,
    devices: PrefixProof,
    device_records: PrefixProof,
    #[cfg(feature = "post-quantum")]
    records: Vec<RecordProof>,
}

impl Certified {
    pub(crate) fn new(records: Vec<(Vec<u8>, Vec<u8>)>) -> Self {
        Self::with_record_proofs(records, vec![])
    }

    pub(crate) fn with_record_proofs(
        records: Vec<(Vec<u8>, Vec<u8>)>,
        targets: Vec<Vec<u8>>,
    ) -> Self {
        let state = AdministrationState {
            policy: OperatorPolicy {
                threshold: 1,
                keys: vec![hex::encode(operator().verifying_key().to_sec1_bytes())],
            },
            sequence: 0,
            membership_policy: None,
        };
        let mut changes = vec![(STATE_KEY.to_vec(), Some(borsh::to_vec(&state).unwrap()))];
        changes.extend(records.into_iter().map(|(key, value)| (key, Some(value))));
        changes.sort();
        let (root, administration, [devices, device_records], _records) = proofs(changes, targets);
        Self {
            deployment: TestDeployment::new(7),
            root,
            administration,
            devices,
            device_records,
            #[cfg(feature = "post-quantum")]
            records: _records,
        }
    }

    pub(crate) fn key(&self) -> ConsensusPublicKey {
        self.deployment.key()
    }

    fn revision(&self, height: u64, term: u64) -> vera_domain::LightBlock {
        let block = self
            .deployment
            .block(height, B256::repeat_byte(0x10), term, self.root);
        self.deployment.light_block(&block)
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn hybrid_term_evidence(&self, height: u64, term: u64) -> crate::HybridTermEvidence {
        crate::HybridTermEvidence {
            revision: self.revision(height, term),
            credentials: self.records.clone(),
            devices: self.devices.clone(),
        }
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn home_term_evidence(
        &self,
        deployment: &vera_domain::testing::MldsaTestDeployment,
        height: u64,
        term: u64,
        signer: usize,
    ) -> vera_permission::TermEvidence {
        let mut block = deployment.block(height, B256::repeat_byte(0x10), term, self.root);
        block.context.leader = deployment.checkpoint(0).validators[signer].0.clone();
        vera_permission::TermEvidence {
            revision: deployment.light_block(&block, signer),
            policy: self.administration.clone(),
            devices: self.device_records.clone(),
        }
    }

    /// The operator policy as served at a block at `height` in `term`.
    pub(crate) fn administration(&self, height: u64, term: u64) -> Reply {
        reply(&RecordResponse {
            revision: self.revision(height, term),
            record: self.administration.clone(),
        })
    }

    /// The device records as served at a block at `height` in `term`.
    pub(crate) fn devices(&self, height: u64, term: u64) -> Reply {
        reply(&PrefixResponse {
            revision: self.revision(height, term),
            prefix: self.device_records.clone(),
        })
    }
}

fn reply(response: &impl serde::Serialize) -> Reply {
    Reply::Result(serde_json::to_value(response).unwrap())
}

/// The `minimum_height` a recorded proof request carried.
pub(crate) fn minimum(request: &Value) -> u64 {
    request["params"][2].as_u64().unwrap()
}

/// Commit `changes` to the identity partition and prove the administration
/// record, the complete device list and every device record at the
/// resulting root.
fn proofs(
    changes: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    targets: Vec<Vec<u8>>,
) -> (B256, RecordProof, [PrefixProof; 2], Vec<RecordProof>) {
    std::thread::spawn(move || {
        use commonware_glue::stateful::db::DatabaseSet;
        use commonware_runtime::{Runner as _, Supervisor as _, buffer::paged::CacheRef, tokio};
        use commonware_utils::{NZU16, NZUsize};
        use vera_backend::native::{self, NativeStateSet};

        let directory = tempfile::tempdir().unwrap();
        tokio::Runner::new(tokio::Config::new().with_storage_directory(directory.path())).start(
            |context| async move {
                let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
                let set = NativeStateSet::init(
                    context.child("proof"),
                    native::state_config("proof", cache),
                    None,
                )
                .await;
                let readers = set.readers();
                let _set = set
                    .apply(
                        native::prepare(
                            native::NativeStateSet::new_batches(&readers).await.unwrap(),
                            [vec![], vec![], changes, vec![]],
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
                let roots = [a.root().0, b.root().0, h.root().0, n.root().0];
                let root = vera_modules::module_state::combine_module_roots(&roots);
                let databases = [&*a, &*b, &*h, &*n];
                let administration =
                    native::record_proof_at(databases, root, ModuleId::Vera, STATE_KEY)
                        .await
                        .unwrap();
                let devices =
                    native::prefix_proof_at(databases, root, ModuleId::Vera, DEVICE_PREFIX)
                        .await
                        .unwrap();
                let records =
                    native::prefix_proof_at(databases, root, ModuleId::Vera, DEVICE_RECORDS_PREFIX)
                        .await
                        .unwrap();
                let device_lists = [devices, records];
                let mut records = Vec::with_capacity(targets.len());
                for key in targets {
                    records.push(
                        native::record_proof_at(databases, root, ModuleId::Vera, &key)
                            .await
                            .unwrap(),
                    );
                }
                (root, administration, device_lists, records)
            },
        )
    })
    .join()
    .unwrap()
}
