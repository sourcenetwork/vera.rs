use commonware_cryptography::bls12381::dkg::feldman_desmedt::deal;
use commonware_cryptography::bls12381::primitives::sharing::Mode;
use commonware_cryptography::{Signer as _, ed25519};
use commonware_glue::dkg::types::{EpochInfo, EpochOutcome};
use commonware_utils::{N3f1, TestRng, sequence::Unit};

use super::*;

fn epoch_info(epoch: u64) -> EpochInfo<DkgVariant, ed25519::PublicKey, Unit> {
    let players =
        Set::from_iter_dedup((0..4).map(|seed| ed25519::PrivateKey::from_seed(seed).public_key()));
    let (output, _) =
        deal::<DkgVariant, _, N3f1>(TestRng::new(7), Mode::NonZeroCounter, players.clone())
            .expect("trusted deal");
    EpochInfo {
        outcome: EpochOutcome::Success,
        epoch: Epoch::new(epoch),
        output,
        players: players.clone(),
        next_players: players,
        directory: Unit,
    }
}

fn record(epoch_info: &str, extra: &str) -> Vec<u8> {
    format!(r#"{{"chain_id":9001,"epoch_info":"{epoch_info}","timestamp":5{extra}}}"#).into_bytes()
}

#[test]
fn genesis_record_yields_the_key_glue_encoded() {
    let info = epoch_info(0);
    let expected = *info.output.public().public();
    let encoded = hex::encode(info.encode());

    let trust = GenesisTrust::from_json(&record(&encoded, "")).unwrap();
    assert_eq!(trust.chain_id, 9001);
    assert_eq!(trust.consensus_key, expected);
    assert_eq!(trust.epoch_length.get(), DEFAULT_BLOCKS_PER_EPOCH);

    let prefixed = format!("0x{encoded}");
    let trust = GenesisTrust::from_json(&record(&prefixed, r#","blocks_per_epoch":25"#)).unwrap();
    assert_eq!(trust.consensus_key, expected);
    assert_eq!(trust.epoch_length.get(), 25);
    let key: ConsensusPublicKey = trust.into();
    assert_eq!(key, expected);
}

#[test]
fn malformed_records_are_refused_by_kind() {
    let encoded = hex::encode(epoch_info(0).encode());
    assert!(matches!(
        GenesisTrust::from_json(br#"{"chain_id":1}"#),
        Err(GenesisTrustError::MissingEpochInfo)
    ));
    assert!(matches!(
        GenesisTrust::from_json(&record(&encoded, r#","blocks_per_epoch":0"#)),
        Err(GenesisTrustError::ZeroEpochLength)
    ));
    assert!(matches!(
        GenesisTrust::from_json(b"{}"),
        Err(GenesisTrustError::Json(_))
    ));
    assert!(matches!(
        GenesisTrust::from_json(&record("zz", "")),
        Err(GenesisTrustError::Hex {
            field: "epoch_info",
            ..
        })
    ));
    assert!(matches!(
        GenesisTrust::from_json(&record(&encoded[..encoded.len() - 2], "")),
        Err(GenesisTrustError::EpochInfo(_))
    ));
    assert!(matches!(
        GenesisTrust::from_json(&record(&format!("{encoded}00"), "")),
        Err(GenesisTrustError::EpochInfo(_))
    ));
    let later = hex::encode(epoch_info(3).encode());
    assert!(matches!(
        GenesisTrust::from_json(&record(&later, "")),
        Err(GenesisTrustError::NotGenesisEpoch(3))
    ));
}

#[test]
fn genesis_trust_verifies_its_deployments_light_blocks_only() {
    let deployment = crate::testing::TestDeployment::new(11);
    let block = deployment.block(
        5,
        alloy_primitives::B256::ZERO,
        0,
        alloy_primitives::B256::ZERO,
    );
    let light = deployment.light_block(&block);
    let trust = GenesisTrust {
        chain_id: 1,
        consensus_key: deployment.key(),
        epoch_length: NonZeroU64::new(192).unwrap(),
    };
    assert_eq!(trust.finalized_block(&light).unwrap(), block);
    let other = GenesisTrust {
        consensus_key: crate::testing::TestDeployment::new(12).key(),
        ..trust
    };
    assert!(other.finalized_block(&light).is_err());
}

#[test]
fn consensus_key_hex_round_trips() {
    let key = *epoch_info(0).output.public().public();
    let encoded = encode_consensus_key(&key);
    assert_eq!(decode_consensus_key(&encoded).unwrap(), key);
    assert_eq!(decode_consensus_key(&format!("0x{encoded}")).unwrap(), key);
    assert!(matches!(
        decode_consensus_key(&encoded[2..]),
        Err(GenesisTrustError::ConsensusKey(_))
    ));
    assert!(matches!(
        decode_consensus_key("0xnothex"),
        Err(GenesisTrustError::Hex { .. })
    ));
}

#[test]
fn reads_a_record_from_disk() {
    let directory = std::env::temp_dir().join(format!("vera-genesis-trust-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("genesis.json");
    std::fs::write(&path, record(&hex::encode(epoch_info(0).encode()), "")).unwrap();
    assert_eq!(GenesisTrust::read(&path).unwrap().chain_id, 9001);
    assert!(matches!(
        GenesisTrust::read(&directory.join("absent.json")),
        Err(GenesisTrustError::Io(_))
    ));
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn a_matching_key_does_not_accept_another_blocks_signature() {
    let deployment = crate::testing::TestDeployment::new(11);
    let block = deployment.block(
        5,
        alloy_primitives::B256::ZERO,
        0,
        alloy_primitives::B256::ZERO,
    );
    let other = deployment.block(
        6,
        alloy_primitives::B256::ZERO,
        0,
        alloy_primitives::B256::ZERO,
    );
    let forged = deployment.light_block_signed_for(&block, &other);
    let trust = GenesisTrust {
        chain_id: 1,
        consensus_key: deployment.key(),
        epoch_length: NonZeroU64::new(192).unwrap(),
    };
    assert_eq!(
        trust.finalized_block(&forged),
        Err(crate::LightBlockError::InvalidCertificate)
    );
}
