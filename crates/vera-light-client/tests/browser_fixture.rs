//! The native state the WebAssembly tests read: built here from QMDB, stored
//! in `tests/fixtures/browser-records.json`, and checked against a fresh build
//! so the file cannot drift from what the node's storage produces.
//!
//! `VERA_BLESS_BROWSER_FIXTURE=1` rewrites the file.

#![cfg(not(target_arch = "wasm32"))]

use std::path::PathBuf;

use commonware_glue::stateful::db::DatabaseSet as _;
use commonware_runtime::{Runner as _, Supervisor as _, buffer::paged::CacheRef, tokio};
use commonware_utils::{NZU16, NZUsize};
use vera_backend::native::{self, NativeStateSet};
use vera_light_client::ModuleId;

const PRESENT: &[u8] = b"policy/objs/policy-1";
const ABSENT: &[u8] = b"policy/objs/policy-2";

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
            let entries = [
                vec![(PRESENT.to_vec(), Some(b"allowed".to_vec()))],
                vec![],
                vec![],
                vec![],
            ];
            set.apply(
                native::prepare(set.new_batches().await, entries)
                    .await
                    .unwrap(),
            )
            .await;
            let states = futures::join!(set.0.read(), set.1.read(), set.2.read(), set.3.read());
            let partitions = [&*states.0, &*states.1, &*states.2, &*states.3];
            let root = vera_modules::module_state::combine_module_roots(&[
                states.0.root().0,
                states.1.root().0,
                states.2.root().0,
                states.3.root().0,
            ]);
            let mut records = Vec::new();
            for key in [PRESENT, ABSENT] {
                let proof = native::record_proof_at(partitions, root, ModuleId::Acp, key)
                    .await
                    .unwrap();
                proof
                    .verify(
                        root,
                        ModuleId::Acp,
                        key,
                        vera_permission::RECORD_PROOF_BYTES,
                    )
                    .unwrap();
                records.push(serde_json::json!({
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
