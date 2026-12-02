use super::*;

use std::{io::Write as _, panic::AssertUnwindSafe, path::Path, process::Command};

use commonware_codec::{DecodeExt as _, Encode as _};
use futures::FutureExt as _;
use vera_modules::{ModuleState, kv_store::InMemoryKvStore};

fn modules(version: u8) -> ModuleState {
    ModuleState::from_stores(std::array::from_fn(|module| {
        InMemoryKvStore::from_pairs(vec![(
            b"record".to_vec(),
            vec![version + u8::try_from(module).unwrap(); 128],
        )])
    }))
}

pub(super) async fn revision(set: &OrderedState, version: u8) -> OrderedSealed {
    let pending = set.new_batches().await;
    let modules = modules(version);
    let [acp, bulletin, vera, nonces] = modules.diff_from(&ModuleState::default());
    let (acp, bulletin, vera, nonces) = futures::try_join!(
        pending.databases.0.seal(acp),
        pending.databases.1.seal(bulletin),
        pending.databases.2.seal(vera),
        pending.databases.3.seal(nonces),
    )
    .unwrap();
    let snapshot = VeraExecutor::new(DEPLOYMENT);
    snapshot.set_base_modules(modules);
    let module_root = vera_modules::module_state::combine_module_roots(&[
        acp.root().0,
        bulletin.root().0,
        vera.root().0,
        nonces.root().0,
    ]);
    OrderedSealed {
        databases: (
            acp,
            bulletin,
            vera,
            nonces,
            commitment::Commitment(Some(Digest::from(module_root.0))),
        ),
        modules: snapshot.snapshot(),
        height: u64::from(version),
        receipts: None,
    }
}

pub(super) async fn assert_records(set: &OrderedState, version: u8) {
    assert_eq!(
        set.executor.modules().read().unwrap().serialize_stores(),
        modules(version).serialize_stores()
    );
}

fn runtime(directory: &Path) -> tokio::Runner {
    tokio::Runner::new(tokio::Config::new().with_storage_directory(directory.join("db")))
}

#[test]
fn startup_recovers_each_partial_apply_before_publication() {
    if let Ok(directory) = std::env::var("VERA_ORDERED_RECOVERY_DIR") {
        let directory = Path::new(&directory);
        let durable_mask: u8 = std::env::var("VERA_ORDERED_RECOVERY_MASK")
            .unwrap()
            .parse()
            .unwrap();
        runtime(directory).start(|context| {
            Box::pin(async move {
                let state = OrderedState::init(
                    context.child("create"),
                    config(&context, "recover", VeraExecutor::new(DEPLOYMENT)),
                    None,
                )
                .await;
                state.apply(revision(&state, 1).await).await;
                assert!(state.finalize().await.durable().await);
                let anchor = state.committed_targets().await;
                let mut file = std::fs::File::create(directory.join("anchor")).unwrap();
                file.write_all(&anchor.encode()).unwrap();
                file.sync_all().unwrap();
                let next = revision(&state, 2).await;
                macro_rules! advance {
                    ($index:tt) => {
                        if durable_mask & (1 << $index) != 0 {
                            next.databases.$index.apply(&state.databases.$index).await;
                            assert!(state.databases.$index.finalize().await.durable().await);
                        }
                    };
                }
                advance!(0);
                advance!(1);
                advance!(2);
                advance!(3);
                assert_eq!(
                    state.executor.modules().read().unwrap().serialize_stores(),
                    modules(1).serialize_stores()
                );
                std::process::exit(77);
            })
        });
        unreachable!();
    }

    // Concurrent finalization can leave any subset durable, not only a prefix.
    for durable_mask in 0..=0x0f_u8 {
        let directory = tempfile::tempdir().unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "ordered_state::tests::recovery::startup_recovers_each_partial_apply_before_publication", "--nocapture"])
            .env("VERA_ORDERED_RECOVERY_DIR", directory.path())
            .env("VERA_ORDERED_RECOVERY_MASK", durable_mask.to_string())
            .output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(77),
            "durable subset {durable_mask:#06b}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let bytes = std::fs::read(directory.path().join("anchor")).unwrap();
        let anchor = OrderedTargets::decode(commonware_codec::Copying(bytes.as_slice())).unwrap();
        let next_target = runtime(directory.path()).start(|context| {
            Box::pin(async move {
                let executor = VeraExecutor::new(DEPLOYMENT);
                executor
                    .modules()
                    .write()
                    .unwrap()
                    .nonces
                    .check_and_increment("unpublished", 0)
                    .unwrap();
                let unpublished = executor.modules().read().unwrap().serialize_stores();
                let raw = Box::pin(OrderedDatabases::init(
                    context.child("inspect"),
                    config(&context, "recover", executor.clone()).databases,
                    None,
                ))
                .await;
                let actual = raw.committed_targets().await;
                let actual = [actual.0, actual.1, actual.2, actual.3];
                let first = [
                    anchor.0.clone(),
                    anchor.1.clone(),
                    anchor.2.clone(),
                    anchor.3.clone(),
                ];
                for (index, (actual, expected)) in actual.iter().zip(&first).enumerate() {
                    assert_eq!(
                        actual != expected,
                        durable_mask & (1 << index) != 0,
                        "unexpected persisted partition {index}"
                    );
                }
                drop(raw);
                let unanchored = OrderedState::open(
                    context.child("unanchored"),
                    config(&context, "recover", executor.clone()),
                )
                .await;
                assert!(matches!(unanchored, Err(AppError::Execution(_))));
                assert_eq!(
                    executor.modules().read().unwrap().serialize_stores(),
                    unpublished
                );
                if durable_mask == 0x0f {
                    let mut wrong = anchor.clone();
                    wrong.0.root = Digest::from([0; 32]);
                    let failed = AssertUnwindSafe(OrderedState::open(
                        context.child("wrong"),
                        config(&context, "recover", executor.clone()).recover_to(wrong),
                    ))
                    .catch_unwind()
                    .await;
                    assert!(failed.is_err());
                    assert_eq!(
                        executor.modules().read().unwrap().serialize_stores(),
                        unpublished
                    );
                }
                let state = OrderedState::open(
                    context.child("recover"),
                    config(&context, "recover", executor).recover_to(anchor.clone()),
                )
                .await
                .unwrap();
                assert_eq!(state.committed_targets().await, anchor);
                assert_records(&state, 1).await;
                state.apply(revision(&state, 3).await).await;
                assert!(state.finalize().await.durable().await);
                assert_records(&state, 3).await;
                state.committed_targets().await
            })
        });
        runtime(directory.path()).start(|context| {
            Box::pin(async move {
                let state = OrderedState::init(
                    context.child("reopen"),
                    config(&context, "recover", VeraExecutor::new(DEPLOYMENT))
                        .recover_to(next_target.clone()),
                    None,
                )
                .await;
                assert_eq!(state.committed_targets().await, next_target);
                assert_records(&state, 3).await;
            })
        });
    }
}
