//! Opening an existing deployment with key material the host holds.

mod support;

use std::path::Path;

use serde_json::json;
use support::{block_on, config, finalize_a_write};
use vera_client::BlsSigner;
use vera_domain::ReceiptResponse;
use vera_node::{EmbedError, EmbeddedConfig, EmbeddedNode, SoloDeployment, SoloError, SoloKeys};

fn adopt(directory: &Path, deployment: SoloDeployment) -> EmbeddedConfig {
    let shared = config(directory, 0);
    let mut config = EmbeddedConfig::adopt(directory, deployment, shared.p2p_listen).unwrap();
    config.worker_threads = shared.worker_threads;
    config.max_blocking_threads = shared.max_blocking_threads;
    config.verification_threads = shared.verification_threads;
    config
}

fn files(directory: &Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found
}

/// Fails if the directory names a key file or any file holds a secret, raw or in hexadecimal.
fn assert_no_key_material(directory: &Path, keys: &SoloKeys) {
    assert!(!directory.join("validator.key").exists());
    assert!(!directory.join("secrets.json").exists());
    let secrets = [keys.validator_key(), keys.share()];
    // The share's encoding starts with its index; the scalar alone is searched for too.
    let scalar = &secrets[1][secrets[1].len() - 32..];
    let needles: Vec<Vec<u8>> = secrets
        .iter()
        .map(|secret| secret.as_slice())
        .chain([scalar])
        .flat_map(|secret| [secret.to_vec(), hex::encode(secret).into_bytes()])
        .collect();
    let files = files(directory);
    assert!(files.len() > 1, "the node stored nothing but its genesis");
    for file in files {
        let content = std::fs::read(&file).unwrap();
        for needle in &needles {
            assert!(
                !content
                    .windows(needle.len())
                    .any(|window| window == needle.as_slice()),
                "{} holds key material",
                file.display()
            );
        }
    }
}

#[test]
fn custody_checks_the_validator_identity_and_share_before_adoption() {
    let directory = tempfile::tempdir().unwrap();
    let settings = config(directory.path(), 9_420);
    let original = SoloDeployment::create(&settings.genesis, settings.p2p_listen).unwrap();
    let other = SoloDeployment::create(&settings.genesis, settings.p2p_listen).unwrap();
    original.verify_custody().unwrap();

    let wrong_identity =
        SoloKeys::decode(&other.keys().validator_key(), &original.keys().share()).unwrap();
    assert!(matches!(
        SoloDeployment::new(original.record(), wrong_identity).verify_custody(),
        Err(SoloError::Mismatch("validator key"))
    ));

    let wrong_share =
        SoloKeys::decode(&original.keys().validator_key(), &other.keys().share()).unwrap();
    assert!(matches!(
        SoloDeployment::new(original.record(), wrong_share).verify_custody(),
        Err(SoloError::ShareMismatch)
    ));
}

#[test]
fn a_second_directory_opens_the_exported_deployment_from_its_genesis() {
    let first = tempfile::tempdir().unwrap();
    let chain_id = 9_421;
    let original = block_on(EmbeddedNode::start(config(first.path(), chain_id))).unwrap();
    let written = finalize_a_write(&original, &BlsSigner::new(60u64.into(), chain_id).unwrap());
    let exported = original.export().unwrap();
    let genesis = original.genesis().clone();
    let consensus_key = *original.consensus_key();
    block_on(original.stop()).unwrap();
    assert_eq!(
        exported.record(),
        std::fs::read(first.path().join("solo-genesis.json")).unwrap()
    );
    assert_eq!(
        *exported.keys().validator_key(),
        std::fs::read(first.path().join("validator.key")).unwrap()
    );

    let second = tempfile::tempdir().unwrap();
    let settings = adopt(second.path(), exported.clone());
    let adopted = block_on(EmbeddedNode::start(settings.clone())).unwrap();

    assert_eq!(adopted.genesis().chain_id, chain_id);
    assert_eq!(*adopted.consensus_key(), consensus_key);
    assert_eq!(
        adopted.genesis().validators[0].consensus_pubkey,
        genesis.validators[0].consensus_pubkey
    );
    assert_eq!(
        adopted.genesis().validators[0].address,
        genesis.validators[0].address
    );
    assert_eq!(adopted.genesis().epoch_info, genesis.epoch_info);
    // No state travels with the export: the first device's write is unknown here.
    let receipt: Option<ReceiptResponse> = block_on(
        adopted
            .rpc()
            .request("vera_getReceiptProof", vec![json!(written)]),
    )
    .unwrap();
    assert!(receipt.is_none());
    finalize_a_write(&adopted, &BlsSigner::new(61u64.into(), chain_id).unwrap());
    let again = adopted.export().unwrap();
    assert_eq!(again.record(), exported.record());
    assert_eq!(*again.keys().share(), *exported.keys().share());
    block_on(adopted.stop()).unwrap();
    assert_no_key_material(second.path(), exported.keys());

    let record = std::fs::read(second.path().join("solo-genesis.json")).unwrap();
    let restarted = block_on(EmbeddedNode::start(settings)).unwrap();
    finalize_a_write(&restarted, &BlsSigner::new(62u64.into(), chain_id).unwrap());
    block_on(restarted.stop()).unwrap();
    assert_eq!(
        std::fs::read(second.path().join("solo-genesis.json")).unwrap(),
        record
    );
    assert_no_key_material(second.path(), exported.keys());
}

#[test]
fn legacy_custody_moves_only_verified_keys_and_reopens_after_partial_removal() {
    use alloy_primitives::B256;
    use std::fs;
    use vera_node::{has_migrated_legacy_solo_custody, migrate_legacy_solo_custody};
    use zeroize::Zeroizing;

    let home = tempfile::tempdir().unwrap();
    let custody = tempfile::tempdir().unwrap();
    assert!(!has_migrated_legacy_solo_custody(home.path(), B256::ZERO).unwrap());
    assert_eq!(fs::read_dir(home.path()).unwrap().count(), 0);
    let chain_id = 9_431;
    let settings = config(home.path(), chain_id);
    let original = block_on(EmbeddedNode::start(settings.clone())).unwrap();
    let genesis = original.genesis_id();
    assert!(!has_migrated_legacy_solo_custody(home.path(), genesis).unwrap());
    let submission = finalize_a_write(&original, &BlsSigner::new(60u64.into(), chain_id).unwrap());
    assert!(matches!(
        migrate_legacy_solo_custody(home.path(), genesis, |_, _| panic!("live custody")),
        Err(EmbedError::DirectoryInUse(_))
    ));
    block_on(original.stop()).unwrap();

    let validator = home.path().join("validator.key");
    let secrets = home.path().join("secrets.json");
    let marker = home.path().join("solo-custody-migration.json");
    let legacy_validator = Zeroizing::new(fs::read(&validator).unwrap());
    let legacy_secrets = Zeroizing::new(fs::read(&secrets).unwrap());
    let storage = fs::OpenOptions::new()
        .write(true)
        .open(home.path().join("commonware/.hold"))
        .unwrap();
    storage.try_lock().unwrap();
    assert!(matches!(
        migrate_legacy_solo_custody(home.path(), genesis, |_, _| panic!(
            "live Commonware storage"
        )),
        Err(EmbedError::DirectoryInUse(_))
    ));
    drop(storage);
    #[cfg(feature = "post-quantum")]
    {
        let pin = vera_node::Mldsa65ActivationPin {
            epoch: u64::MAX.try_into().unwrap(),
            scheme: vera_domain::CommitteeScheme::MlDsa65,
            commitment: B256::repeat_byte(1),
            archive: None,
        };
        let error = vera_node::migrate_legacy_mldsa65_solo_custody(
            home.path(),
            genesis,
            pin,
            &vera_node::TransportSeed::generate().unwrap(),
            |_, _| panic!("custody ran before validating the current ML-DSA voter"),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            EmbedError::CustodyPreflight(source) if source.to_string() == "ML-DSA finality is not yet active"
        ));
        assert_eq!(fs::read(&validator).unwrap(), *legacy_validator);
        assert_eq!(fs::read(&secrets).unwrap(), *legacy_secrets);
        assert!(!marker.exists());
    }
    let expected = SoloDeployment::create(&settings.genesis, settings.p2p_listen).unwrap();
    assert!(
        migrate_legacy_solo_custody(home.path(), B256::ZERO, |_, _| panic!("foreign genesis"))
            .is_err()
    );
    assert!(
        migrate_legacy_solo_custody(home.path(), genesis, |_, legacy| {
            assert!(legacy.is_some());
            anyhow::bail!("protected write failed");
        })
        .is_err()
    );
    assert!(
        migrate_legacy_solo_custody(home.path(), genesis, |_, _| Ok(expected.keys().clone()))
            .is_err()
    );
    assert!(
        migrate_legacy_solo_custody(home.path(), genesis, |_, legacy| {
            Ok(SoloKeys::decode(
                legacy.unwrap().validator_key().as_slice(),
                expected.keys().share().as_slice(),
            )?)
        })
        .is_err()
    );
    assert!(validator.exists() && secrets.exists());
    assert!(!marker.exists());

    let protected = custody.path().join("custody-fixture");
    let load = || -> anyhow::Result<SoloKeys> {
        let raw = Zeroizing::new(fs::read(&protected)?);
        let (private, share) = raw.split_at(32);
        Ok(SoloKeys::decode(private, share)?)
    };
    assert!(
        migrate_legacy_solo_custody(home.path(), genesis, |scope, legacy| {
            assert_eq!(scope, genesis);
            let keys = legacy.expect("first attempt exports only validated keys");
            let mut record = keys.validator_key();
            record.extend_from_slice(keys.share().as_slice());
            vera_cli::write_private(&protected, record.as_slice())?;
            anyhow::bail!("interrupted before returning the protected read-back");
        })
        .is_err()
    );
    assert!(validator.exists() && secrets.exists());
    assert!(!marker.exists());
    let deployment = migrate_legacy_solo_custody(home.path(), genesis, |scope, legacy| {
        assert_eq!(scope, genesis);
        assert!(legacy.is_some());
        load()
    })
    .unwrap();
    assert!(marker.is_file());
    assert!(!validator.exists() && !secrets.exists());
    assert!(has_migrated_legacy_solo_custody(home.path(), genesis).unwrap());
    assert!(has_migrated_legacy_solo_custody(home.path(), B256::ZERO).is_err());

    // A crash immediately after the marker leaves both files in place.
    vera_cli::write_private(&validator, legacy_validator.as_slice()).unwrap();
    vera_cli::write_private(&secrets, legacy_secrets.as_slice()).unwrap();
    assert!(has_migrated_legacy_solo_custody(home.path(), genesis).is_err());
    let fenced = block_on(EmbeddedNode::start(settings.clone())).unwrap_err();
    assert!(
        fenced.to_string().contains("protected host custody"),
        "{fenced}"
    );
    assert!(validator.exists() && secrets.exists());

    // A crash after the first unlink leaves just the verified share file.
    // An unexpected file at that name must be left untouched.
    fs::remove_file(&validator).unwrap();
    fs::remove_file(&secrets).unwrap();
    vera_cli::write_private(&secrets, b"replacement").unwrap();
    assert!(
        migrate_legacy_solo_custody(home.path(), genesis, |_, _| panic!(
            "changed legacy share file"
        ))
        .is_err()
    );
    assert_eq!(fs::read(&secrets).unwrap(), b"replacement");
    fs::remove_file(&secrets).unwrap();
    vera_cli::write_private(&secrets, legacy_secrets.as_slice()).unwrap();
    let saved_marker = fs::read(&marker).unwrap();
    assert!(
        migrate_legacy_solo_custody(home.path(), genesis, |_, legacy| {
            assert!(legacy.is_none());
            anyhow::bail!("protected read failed");
        })
        .is_err()
    );
    assert!(secrets.exists());
    assert!(has_migrated_legacy_solo_custody(home.path(), genesis).is_err());
    assert!(block_on(EmbeddedNode::start(settings.clone())).is_err());
    assert!(
        !validator.exists(),
        "an interrupted migration also fences file-backed startup"
    );
    let reopened = migrate_legacy_solo_custody(home.path(), genesis, |_, legacy| {
        assert!(legacy.is_none());
        load()
    })
    .unwrap();
    assert_eq!(reopened.keys().public_key(), deployment.keys().public_key());
    assert_eq!(fs::read(&marker).unwrap(), saved_marker);
    assert!(has_migrated_legacy_solo_custody(home.path(), genesis).unwrap());
    assert!(!validator.exists() && !secrets.exists());
    assert!(
        block_on(EmbeddedNode::start(settings)).is_err(),
        "file-backed start cannot regenerate the old identity"
    );
    assert!(!validator.exists());

    let held = block_on(EmbeddedNode::start(adopt(home.path(), reopened))).unwrap();
    assert_eq!(held.genesis_id(), genesis);
    let receipt: Option<ReceiptResponse> = block_on(
        held.rpc()
            .request("vera_getReceiptProof", vec![json!(submission)]),
    )
    .unwrap();
    assert!(
        receipt
            .expect("the migrated validator retains legacy history")
            .verify(submission, held.consensus_key())
            .unwrap()
            .success()
    );
    finalize_a_write(&held, &BlsSigner::new(61u64.into(), chain_id).unwrap());
    block_on(held.stop()).unwrap();
    assert_no_key_material(home.path(), deployment.keys());
}

#[test]
fn a_deployment_dealt_in_memory_runs_without_key_files() {
    let directory = tempfile::tempdir().unwrap();
    let chain_id = 9_422;
    let template = config(directory.path(), chain_id);
    let dealt = SoloDeployment::create(&template.genesis, template.p2p_listen).unwrap();
    let settings = adopt(directory.path(), dealt.clone());

    for seed in [63u64, 64] {
        let node = block_on(EmbeddedNode::start(settings.clone())).unwrap();
        finalize_a_write(&node, &BlsSigner::new(seed.into(), chain_id).unwrap());
        block_on(node.stop()).unwrap();
        assert_no_key_material(directory.path(), dealt.keys());
    }
}

#[test]
fn a_share_of_another_deployment_is_refused_before_anything_is_stored() {
    let parent = tempfile::tempdir().unwrap();
    let directory = parent.path().join("node");
    let template = config(&directory, 9_423);
    let dealt = SoloDeployment::create(&template.genesis, template.p2p_listen).unwrap();
    let other = SoloDeployment::create(&template.genesis, template.p2p_listen).unwrap();
    let mixed = SoloDeployment::new(
        dealt.record(),
        SoloKeys::decode(&dealt.keys().validator_key(), &other.keys().share()).unwrap(),
    );

    let refused = block_on(EmbeddedNode::start(adopt(&directory, mixed)));

    assert!(matches!(
        refused,
        Err(EmbedError::Deployment(SoloError::ShareMismatch))
    ));
    // The start claims the directory before it checks the deployment; the claim's lock is
    // the only entry.
    let entries: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(entries, [std::ffi::OsString::from(".node-hold")]);
}

#[test]
fn a_directory_holding_another_deployment_is_refused_and_kept() {
    let directory = tempfile::tempdir().unwrap();
    let held = config(directory.path(), 9_424);
    let node = block_on(EmbeddedNode::start(held.clone())).unwrap();
    let exported = node.export().unwrap();
    block_on(node.stop()).unwrap();
    let before = std::fs::read(directory.path().join("solo-genesis.json")).unwrap();

    let mut elsewhere = held.genesis.clone();
    elsewhere.chain_id = 9_425;
    let other_chain = SoloDeployment::create(&elsewhere, held.p2p_listen).unwrap();
    let other_validator = SoloDeployment::create(&held.genesis, held.p2p_listen).unwrap();
    for (foreign, difference) in [
        (other_chain, "chain identifier"),
        (other_validator, "validator key"),
    ] {
        let refused = block_on(EmbeddedNode::start(adopt(directory.path(), foreign)));
        let Err(EmbedError::Deployment(SoloError::Mismatch(found))) = refused else {
            panic!("a foreign deployment was opened");
        };
        assert_eq!(found, difference);
    }
    assert_eq!(
        std::fs::read(directory.path().join("solo-genesis.json")).unwrap(),
        before
    );

    let node = block_on(EmbeddedNode::start(adopt(directory.path(), exported))).unwrap();
    block_on(node.stop()).unwrap();
}
