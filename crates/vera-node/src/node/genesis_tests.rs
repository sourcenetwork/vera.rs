use super::*;
use commonware_runtime::Runner as _;
use commonware_utils::{NZU16, NZUsize};
use vera_modules::vera::administration::OperatorPolicy;

fn configured_genesis() -> VeraGenesis {
    let mut genesis = VeraGenesis::devnet();
    genesis.operators = Some(OperatorPolicy {
        threshold: 1,
        keys: vec!["0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".into()],
    });
    genesis
}

#[test]
fn native_genesis_uses_the_configured_timestamp_after_restart() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let runtime = tokio::Config::new().with_storage_directory(path.join("commonware"));
    let mut genesis = configured_genesis();
    genesis.timestamp = 1_700_000_000;
    for _ in 0..2 {
        let block = tokio::Runner::new(runtime.clone()).start(|context| {
            let genesis = &genesis;
            async move {
                let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
                load_or_create(&context, path, genesis, &cache)
                    .await
                    .unwrap()
            }
        });
        assert_eq!(block.timestamp, genesis.timestamp);
    }
}

#[test]
fn native_genesis_rejects_a_persisted_timestamp_mismatch() {
    use commonware_codec::Encode as _;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let runtime = tokio::Config::new().with_storage_directory(path.join("commonware"));
    let mut genesis = configured_genesis();
    genesis.timestamp = 1_700_000_000;
    let mut block = tokio::Runner::new(runtime.clone()).start(|context| {
        let genesis = &genesis;
        async move {
            let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
            load_or_create(&context, path, genesis, &cache)
                .await
                .unwrap()
        }
    });
    block.timestamp = 0;
    let record_path = path.join("native-genesis.bin");
    let record = std::fs::read(&record_path).unwrap();
    let mut corrupted = record[..33].to_vec();
    corrupted.extend_from_slice(&block.encode());
    std::fs::write(record_path, corrupted).unwrap();
    let error = tokio::Runner::new(runtime).start(|context| async move {
        let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
        load_or_create(&context, path, &genesis, &cache)
            .await
            .unwrap_err()
    });
    assert!(
        error
            .to_string()
            .contains("native genesis timestamp does not match")
    );
}

#[test]
fn native_genesis_recovers_partial_initialization_and_binds_configuration() {
    let mut expected = None;
    for stage in 0..=2 {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let runtime = tokio::Config::new().with_storage_directory(directory.join("commonware"));
        let genesis = configured_genesis();
        let genesis = &genesis;
        if stage > 0 {
            tokio::Runner::new(runtime.clone()).start(|context| async move {
                vera_cli::write_durable(
                    directory.join("native-genesis.intent"),
                    &layout_identity(&fingerprint(genesis).unwrap()),
                )
                .unwrap();
                let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
                if stage == 2 {
                    let modules = NativeStateSet::init(
                        context.child("partial_modules"),
                        native::state_config(crate::node::PARTITION_PREFIX, cache),
                        None,
                    )
                    .await;
                    let changes = [
                        vec![(b"partial".to_vec(), Some(vec![9]))],
                        vec![],
                        vec![],
                        vec![],
                    ];
                    let readers = modules.readers();
                    let modules = modules
                        .apply(
                            native::prepare(
                                native::NativeStateSet::new_batches(&readers).await.unwrap(),
                                changes,
                            )
                            .await
                            .unwrap(),
                        )
                        .await;
                    assert!(modules.finalize().await.2.durable().await);
                }
            });
        }
        let block = tokio::Runner::new(runtime.clone()).start(|context| async move {
            let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
            let block = load_or_create(&context, directory, genesis, &cache)
                .await
                .unwrap();
            assert_eq!(block.parent.0, fingerprint(genesis).unwrap());
            assert!(!directory.join("native-genesis.intent").exists());
            let modules = NativeStateSet::init(
                context.child("check_modules"),
                native::state_config(crate::node::PARTITION_PREFIX, cache.clone()),
                None,
            )
            .await;
            let state = native::load_modules(&modules.readers()).await.unwrap();
            assert_eq!(
                Some(state.vera.administration().unwrap().unwrap().policy),
                genesis.operators
            );
            assert!(state.acp.store().is_empty());
            assert!(
                native::SyncProof::capture(&modules.readers(), block.module_state_root)
                    .await
                    .is_ok()
            );
            block
        });
        if let Some(expected) = &expected {
            assert_eq!(&block, expected);
        } else {
            expected = Some(block.clone());
        }
        tokio::Runner::new(runtime).start(|context| async move {
            let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
            assert_eq!(
                load_or_create(&context, directory, genesis, &cache)
                    .await
                    .unwrap(),
                block
            );
            let mut changed = (*genesis).clone();
            changed.operators = None;
            assert!(
                load_or_create(&context, directory, &changed, &cache)
                    .await
                    .is_err()
            );
            changed = (*genesis).clone();
            changed.blocks_per_epoch += 1;
            assert!(
                load_or_create(&context, directory, &changed, &cache)
                    .await
                    .is_err()
            );
            let mut legacy = layout_identity(&keccak256(serde_json::to_vec(genesis).unwrap()));
            legacy.extend_from_slice(&block.encode());
            vera_cli::write_durable(directory.join("native-genesis.bin"), &legacy).unwrap();
            assert!(
                load_or_create(&context, directory, genesis, &cache)
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("does not match this node")
            );
            assert_eq!(
                fs::read(directory.join("native-genesis.bin")).unwrap(),
                legacy
            );
            let mut old = block;
            old.receipt_commitment.0[0] ^= 1;
            let mut record = layout_identity(&fingerprint(genesis).unwrap());
            record.extend_from_slice(&old.encode());
            vera_cli::write_durable(directory.join("native-genesis.bin"), &record).unwrap();
            assert!(
                load_or_create(&context, directory, genesis, &cache)
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("receipt commitment is invalid")
            );
            assert_eq!(
                fs::read(directory.join("native-genesis.bin")).unwrap(),
                record
            );
        });
    }
}

#[test]
fn journals_without_initialization_intent_are_preserved() {
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    let runtime = tokio::Config::new().with_storage_directory(directory.join("commonware"));
    let expected = tokio::Runner::new(runtime.clone()).start(|context| async move {
        let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
        let modules = NativeStateSet::init(
            context.child("existing"),
            native::state_config(crate::node::PARTITION_PREFIX, cache),
            None,
        )
        .await;
        let readers = modules.readers();
        let modules = modules
            .apply(
                native::prepare(
                    native::NativeStateSet::new_batches(&readers).await.unwrap(),
                    [
                        vec![(b"existing".to_vec(), Some(vec![1]))],
                        vec![],
                        vec![],
                        vec![],
                    ],
                )
                .await
                .unwrap(),
            )
            .await;
        let (modules, _, barrier) = modules.finalize().await;
        assert!(barrier.durable().await);
        modules.committed_targets().await
    });
    tokio::Runner::new(runtime).start(|context| async move {
        let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
        assert!(
            load_or_create(&context, directory, &configured_genesis(), &cache)
                .await
                .is_err()
        );
        let modules = NativeStateSet::init(
            context.child("check_existing"),
            native::state_config(crate::node::PARTITION_PREFIX, cache),
            None,
        )
        .await;
        assert_eq!(modules.committed_targets().await, expected);
        assert!(!directory.join("native-genesis.bin").exists());
    });
}

#[test]
fn missing_genesis_with_history_requires_recovery() {
    {
        let marker = "history";
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        fs::create_dir(directory.join(marker)).unwrap();
        let genesis = configured_genesis();
        let genesis = &genesis;
        vera_cli::write_durable(
            directory.join("native-genesis.intent"),
            &layout_identity(&fingerprint(genesis).unwrap()),
        )
        .unwrap();
        tokio::Runner::new(
            tokio::Config::new().with_storage_directory(directory.join("commonware")),
        )
        .start(|context| async move {
            let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
            assert!(
                load_or_create(&context, directory, genesis, &cache)
                    .await
                    .is_err()
            );
            assert!(directory.join(marker).exists());
            assert!(!directory.join("native-genesis.bin").exists());
        });
    }
}

#[cfg(unix)]
#[test]
fn inaccessible_genesis_markers_fail_before_initializing_journals() {
    for marker in ["native-genesis.bin", "native-genesis.intent", "history"] {
        for target in [marker, "missing-target"] {
            let directory = tempfile::tempdir().unwrap();
            let directory = directory.path();
            let path = directory.join(marker);
            std::os::unix::fs::symlink(target, &path).unwrap();
            let storage = directory.join("commonware");
            tokio::Runner::new(tokio::Config::new().with_storage_directory(&storage)).start(
                |context| async move {
                    let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
                    let entries = || {
                        let mut names: Vec<_> = fs::read_dir(&storage)
                            .unwrap()
                            .map(|entry| entry.unwrap().file_name())
                            .collect();
                        names.sort();
                        names
                    };
                    let before = entries();
                    assert!(
                        load_or_create(&context, directory, &configured_genesis(), &cache)
                            .await
                            .is_err()
                    );
                    assert_eq!(
                        fs::read_link(&path).unwrap(),
                        std::path::PathBuf::from(target)
                    );
                    assert_eq!(
                        entries(),
                        before,
                        "failed initialization created journal entries"
                    );
                    for other in ["native-genesis.bin", "native-genesis.intent"] {
                        if other != marker {
                            assert!(!directory.join(other).exists());
                        }
                    }
                },
            );
        }
    }
}

#[test]
fn pipeline_parameters_bind_the_genesis_identity_and_restart() {
    let mut identities = Vec::new();
    for term_length in [8, 16] {
        let directory = tempfile::tempdir().unwrap();
        let mut genesis = configured_genesis();
        genesis.simplex = vera_domain::SimplexParameters {
            term_length,
            ..Default::default()
        };
        let runtime =
            tokio::Config::new().with_storage_directory(directory.path().join("commonware"));
        let path = directory.path();
        let configured = &genesis;
        let block = tokio::Runner::new(runtime.clone()).start(|context| async move {
            let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
            load_or_create(&context, path, configured, &cache)
                .await
                .unwrap()
        });
        assert_eq!(block.parent.0, fingerprint(&genesis).unwrap());
        identities.push(block.id());
        genesis.simplex.term_length += 1;
        let configured = &genesis;
        tokio::Runner::new(runtime).start(|context| async move {
            let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
            assert!(
                load_or_create(&context, path, configured, &cache)
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("does not match this node")
            );
        });
    }
    assert_ne!(identities[0], identities[1]);
}

#[test]
fn incompatible_genesis_markers_are_rejected_unchanged() {
    let genesis = configured_genesis();
    let mut incompatible_fingerprint = fingerprint(&genesis).unwrap();
    incompatible_fingerprint[0] ^= 1;
    for (marker, expected_error) in [
        (
            "native-genesis.bin",
            "native genesis configuration does not match this node",
        ),
        (
            "native-genesis.intent",
            "interrupted genesis has different configuration",
        ),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        let incompatible = layout_identity(&incompatible_fingerprint);
        vera_cli::write_durable(path.join(marker), &incompatible).unwrap();
        let runtime = tokio::Config::new().with_storage_directory(path.join("commonware"));
        let genesis = &genesis;
        tokio::Runner::new(runtime).start(|context| async move {
            let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
            let error = load_or_create(&context, path, genesis, &cache)
                .await
                .unwrap_err();
            assert_eq!(error.to_string(), expected_error);
        });
        assert_eq!(fs::read(path.join(marker)).unwrap(), incompatible);
    }
}

#[test]
fn the_genesis_record_leads_with_the_state_layout_and_restarts_under_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let runtime = tokio::Config::new().with_storage_directory(path.join("commonware"));
    let genesis = configured_genesis();
    let genesis = &genesis;
    let load = || {
        tokio::Runner::new(runtime.clone()).start(|context| async move {
            let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
            load_or_create(&context, path, genesis, &cache)
                .await
                .unwrap()
        })
    };
    let block = load();
    let mut expected = vec![STATE_LAYOUT_VERSION];
    expected.extend_from_slice(fingerprint(genesis).unwrap().as_slice());
    expected.extend_from_slice(&block.encode());
    assert_eq!(fs::read(path.join("native-genesis.bin")).unwrap(), expected);
    assert_eq!(block.parent.0, fingerprint(genesis).unwrap());
    assert_eq!(load(), block);
}

#[test]
fn markers_of_another_state_layout_are_refused_unchanged_with_a_typed_error() {
    let genesis = configured_genesis();
    let genesis = &genesis;
    let record = {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        let runtime = tokio::Config::new().with_storage_directory(path.join("commonware"));
        tokio::Runner::new(runtime).start(|context| async move {
            let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
            load_or_create(&context, path, genesis, &cache)
                .await
                .unwrap();
        });
        fs::read(path.join("native-genesis.bin")).unwrap()
    };
    for (marker, contents) in [
        ("native-genesis.bin", record.clone()),
        ("native-genesis.intent", record[..33].to_vec()),
    ] {
        for found in [0, STATE_LAYOUT_VERSION + 1, u8::MAX] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path();
            let mut other = contents.clone();
            other[0] = found;
            vera_cli::write_durable(path.join(marker), &other).unwrap();
            let runtime = tokio::Config::new().with_storage_directory(path.join("commonware"));
            let error = tokio::Runner::new(runtime).start(|context| async move {
                let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
                load_or_create(&context, path, genesis, &cache)
                    .await
                    .unwrap_err()
            });
            assert_eq!(
                error.downcast_ref::<UnsupportedVersion>(),
                Some(&UnsupportedVersion {
                    format: "state layout",
                    found,
                    supported: STATE_LAYOUT_VERSION,
                })
            );
            assert_eq!(fs::read(path.join(marker)).unwrap(), other);
        }
    }
}

/// A directory written on Commonware 2026.10 carries state layout 2 and QMDB
/// journals this build cannot decode. It is refused by its marker before any
/// journal is opened, and nothing in it changes.
#[test]
fn a_directory_of_the_commonware_2026_10_layout_is_refused_before_its_journals_are_read() {
    fn files(root: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
        let mut found = Vec::new();
        let mut pending = vec![root.to_owned()];
        while let Some(directory) = pending.pop() {
            for entry in fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else {
                    let bytes = fs::read(&path).unwrap();
                    found.push((path, bytes));
                }
            }
        }
        found.sort();
        found
    }

    let genesis = configured_genesis();
    let genesis = &genesis;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let runtime = tokio::Config::new().with_storage_directory(path.join("commonware"));
    tokio::Runner::new(runtime.clone()).start(|context| async move {
        let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
        load_or_create(&context, path, genesis, &cache)
            .await
            .unwrap();
    });
    let marker = path.join("native-genesis.bin");
    let mut record = fs::read(&marker).unwrap();
    record[0] = 2;
    vera_cli::write_durable(&marker, &record).unwrap();
    let journals = files(&path.join("commonware"));
    assert!(!journals.is_empty());
    for (journal, bytes) in &journals {
        fs::write(journal, vec![0xa5; bytes.len().max(1)]).unwrap();
    }
    let before = files(path);

    let error = tokio::Runner::new(runtime).start(|context| async move {
        let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
        load_or_create(&context, path, genesis, &cache)
            .await
            .unwrap_err()
    });
    assert_eq!(
        error.downcast_ref::<UnsupportedVersion>(),
        Some(&UnsupportedVersion {
            format: "state layout",
            found: 2,
            supported: 3,
        })
    );
    assert_eq!(files(path), before);
}
