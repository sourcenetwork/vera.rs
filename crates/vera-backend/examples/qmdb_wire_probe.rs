//! Compare terminal sync proofs and current-record evidence between QMDB versions.

use std::{env, fs, path::PathBuf};

use alloy_primitives::B256;
use commonware_codec::{Copying, DecodeExt as _, Encode as _};
use commonware_glue::stateful::db::DatabaseSet;

use commonware_runtime::{Runner as _, Supervisor as _, buffer::paged::CacheRef, tokio};
use commonware_utils::{NZU16, NZUsize};
use vera_backend::native::{self, NativeStateSet, SyncProof};
use vera_modules::module_state::combine_module_roots;
use vera_permission::{ModuleId, RECORD_PROOF_BYTES, RecordProof};

const KEY: &[u8] = b"key/0016";

fn main() -> Result<(), &'static str> {
    let mut args = env::args_os().skip(1);
    let mode = args.next().unwrap();
    let directory = PathBuf::from(args.next().unwrap());
    if mode == "capture" {
        capture(directory);
        return Ok(());
    }
    if mode == "reopen" {
        reopen(directory);
        return Ok(());
    }
    assert_eq!(mode, "verify");
    let root = B256::from_slice(&fs::read(directory.join("root.bin")).unwrap());
    let sync = fs::read(directory.join("sync.bin")).unwrap();
    let sync_status = SyncProof::decode(Copying(&sync))
        .map_err(|error| error.to_string())
        .and_then(|proof| proof.verify(root).map_err(|error| error.to_string()));
    let point: RecordProof =
        serde_json::from_slice(&fs::read(directory.join("point.json")).unwrap()).unwrap();
    let point_status = point.verify(root, ModuleId::Acp, KEY, RECORD_PROOF_BYTES);
    let compatible = sync_status.is_ok() && point_status.is_ok();
    println!(
        "sync: {}",
        sync_status
            .map(|_| "PASS".to_owned())
            .unwrap_or_else(|error| error)
    );
    println!(
        "record: {}",
        point_status
            .map(|_| "PASS".to_owned())
            .unwrap_or_else(|error| error.to_string())
    );
    if compatible {
        Ok(())
    } else {
        Err("incompatible QMDB proofs")
    }
}

fn capture(directory: PathBuf) {
    fs::create_dir_all(&directory).unwrap();
    let storage = directory.join("journals");
    fs::create_dir(&storage).unwrap();
    tokio::Runner::new(tokio::Config::new().with_storage_directory(&storage)).start(
        |context| async move {
            let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
            let set = NativeStateSet::init(
                context.child("source"),
                native::state_config("source", cache),
                None,
            )
            .await;
            for revision in 0..11 {
                let changes = std::array::from_fn(|module| {
                    (0..128)
                        .map(|key| {
                            (
                                format!("key/{key:04}").into_bytes(),
                                Some(vec![revision ^ module as u8; 64]),
                            )
                        })
                        .collect()
                });
                set.apply(
                    native::prepare(set.new_batches().await, changes)
                        .await
                        .unwrap(),
                )
                .await;
                assert!(set.finalize().await.durable().await);
            }
            let target = set.committed_targets().await;
            set.prune(&target).await;
            let (a, b, h, n) =
                futures::join!(set.0.read(), set.1.read(), set.2.read(), set.3.read());
            let roots = [a.root().0, b.root().0, h.root().0, n.root().0];
            let root = B256::from(combine_module_roots(&roots));
            let point = native::record_proof_at([&a, &b, &h, &n], root, ModuleId::Acp, KEY)
                .await
                .unwrap();
            drop((a, b, h, n));
            let sync = SyncProof::capture(&set, root).await.unwrap();
            assert_eq!(sync.verify(root).unwrap(), target);
            point
                .verify(root, ModuleId::Acp, KEY, RECORD_PROOF_BYTES)
                .unwrap();
            println!("root {root}");
            fs::write(directory.join("root.bin"), root.as_slice()).unwrap();
            fs::write(directory.join("sync.bin"), sync.encode()).unwrap();
            fs::write(
                directory.join("point.json"),
                serde_json::to_vec(&point).unwrap(),
            )
            .unwrap();
        },
    );
}

fn reopen(directory: PathBuf) {
    let root = B256::from_slice(&fs::read(directory.join("root.bin")).unwrap());
    let storage = directory.join("journals");
    tokio::Runner::new(tokio::Config::new().with_storage_directory(&storage)).start(
        |context| async move {
            let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
            let set = NativeStateSet::init(
                context.child("source"),
                native::state_config("source", cache),
                None,
            )
            .await;
            let (a, b, h, n) =
                futures::join!(set.0.read(), set.1.read(), set.2.read(), set.3.read());
            let actual = B256::from(combine_module_roots(&[
                a.root().0,
                b.root().0,
                h.root().0,
                n.root().0,
            ]));
            assert_eq!(actual, root);
            println!("reopened {root}");
        },
    );
}
