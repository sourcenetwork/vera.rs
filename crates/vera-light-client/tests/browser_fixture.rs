//! The native state the WebAssembly tests read: built here from QMDB, stored
//! in `tests/fixtures/browser-records.json`, and checked against a fresh build
//! so the file cannot drift from what the node's storage produces.
//!
//! The ACP partition holds one record; the Vera partition holds an ML-DSA-65
//! activation checkpoint for epoch 1 and its successor for epoch 2, the
//! committees of `memory_transport.rs`.
//!
//! `VERA_BLESS_BROWSER_FIXTURE=1` rewrites the file.

#![cfg(all(feature = "post-quantum", not(target_arch = "wasm32")))]

use std::path::PathBuf;

use commonware_cryptography::{Signer as _, ed25519};
use commonware_glue::stateful::db::DatabaseSet as _;
use commonware_runtime::{Runner as _, Supervisor as _, buffer::paged::CacheRef, tokio};
use commonware_utils::{NZU16, NZUsize};
use vera_backend::native::{self, NativeStateSet};
use vera_crypto::mldsa65::SigningKey;
use vera_light_client::ModuleId;
use vera_modules::vera::mldsa65::{
    CHECKPOINT_KEY, PublishedCheckpoint, ValidatorKey, successor_checkpoint_key,
};

const PRESENT: &[u8] = b"policy/objs/policy-1";
const ABSENT: &[u8] = b"policy/objs/policy-2";

/// The committee of `epoch`: one validator, whose ML-DSA-65 key is seeded by the epoch.
fn published(epoch: u64) -> Vec<u8> {
    let identity = ed25519::PrivateKey::from_seed(62).public_key();
    let seed = u8::try_from(epoch).unwrap();
    borsh::to_vec(&PublishedCheckpoint {
        genesis_id: [6; 32],
        epoch,
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        validators: vec![ValidatorKey {
            identity: identity.as_ref().try_into().unwrap(),
            public_key: SigningKey::from_seed(&[seed; 32]).public_key(),
        }],
    })
    .unwrap()
}

fn build() -> serde_json::Value {
    let directory = tempfile::tempdir().unwrap();
    tokio::Runner::new(tokio::Config::new().with_storage_directory(directory.path())).start(
        |context| async move {
            let set = NativeStateSet::init(
                context.child("browser"),
                native::state_config("browser", CacheRef::new(NZU16!(4084), NZUsize!(64))),
                None,
            )
            .await;
            let mut checkpoints = vec![
                (CHECKPOINT_KEY.to_vec(), Some(published(1))),
                (successor_checkpoint_key(2), Some(published(2))),
            ];
            checkpoints.sort_by(|a, b| a.0.cmp(&b.0));
            let entries = [
                vec![(PRESENT.to_vec(), Some(b"allowed".to_vec()))],
                vec![],
                checkpoints,
                vec![],
            ];
            let readers = set.readers();
            let _set = set
                .apply(
                    native::prepare(
                        native::NativeStateSet::new_batches(&readers).await.unwrap(),
                        entries,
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
            let partitions = [&*states.0, &*states.1, &*states.2, &*states.3];
            let root = vera_modules::module_state::combine_module_roots(&[
                states.0.root().0,
                states.1.root().0,
                states.2.root().0,
                states.3.root().0,
            ]);
            let mut records = Vec::new();
            let successor = successor_checkpoint_key(2);
            for (module, key) in [
                (ModuleId::Acp, PRESENT),
                (ModuleId::Acp, ABSENT),
                (ModuleId::Vera, CHECKPOINT_KEY),
                (ModuleId::Vera, successor.as_slice()),
            ] {
                let proof = native::record_proof_at(partitions, root, module, key)
                    .await
                    .unwrap();
                proof
                    .verify(root, module, key, vera_permission::RECORD_PROOF_BYTES)
                    .unwrap();
                records.push(serde_json::json!({
                    "module": module,
                    "key": format!("0x{}", hex::encode(key)),
                    "proof": proof,
                }));
            }
            serde_json::json!({ "root": root, "records": records })
        },
    )
}

#[test]
fn the_browser_fixture_matches_native_storage() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/browser-records.json");
    let built = build();
    if std::env::var_os("VERA_BLESS_BROWSER_FIXTURE").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_string_pretty(&built).unwrap() + "\n").unwrap();
    }
    let stored: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(stored, built, "rebuild with VERA_BLESS_BROWSER_FIXTURE=1");
}
