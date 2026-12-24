//! Finality evidence captured at Vera 12f2616d2f with Commonware 2026.10.0.
//! The fixture uses a deterministic four-validator deal (seed 42), with three
//! finalize votes per certificate and a retained group key across both epochs.

use alloy_primitives::B256;
use commonware_codec::{Copying, DecodeExt as _};
use commonware_consensus::{
    simplex::types::Finalization,
    types::{Epoch, View},
};
use commonware_parallel::Sequential;
use serde::Deserialize;
use vera_domain::{
    ConsensusDigest, ConsensusPublicKey, LIGHT_BLOCK_NAMESPACE, LightBlock, LightBlockError,
    verify_finalized_artifacts, verify_finalized_block, verify_light_block,
};

#[derive(Deserialize)]
struct Fixture {
    trusted_key: String,
    last_epoch_block: LightBlock,
    next_epoch_block: String,
    next_epoch_finalization: String,
    wrong_epoch_finalization: String,
}

fn hex_bytes(encoded: &str) -> Vec<u8> {
    hex::decode(encoded.strip_prefix("0x").unwrap()).unwrap()
}

#[test]
fn historical_bls_proofs_bind_finality_to_the_certified_epoch() {
    let fixture: Fixture =
        serde_json::from_str(include_str!("fixtures/historical_bls_finality.json")).unwrap();
    let key = ConsensusPublicKey::decode(Copying(&hex_bytes(&fixture.trusted_key))).unwrap();
    let direct = fixture.last_epoch_block;
    let mut indirect = direct.clone();
    indirect.descendants = vec![fixture.next_epoch_block];
    indirect.finalization = fixture.next_epoch_finalization;

    let decode_certificate = |bytes: &[u8]| {
        Finalization::<HistoricalVerifier, ConsensusDigest>::decode(Copying(bytes)).unwrap()
    };
    let historical = verify_finalized_block(&direct, &key).unwrap();
    assert_eq!(historical.context.round.epoch(), Epoch::new(3));
    assert_eq!(historical.height, 100);
    assert_eq!(historical.module_state_root, B256::repeat_byte(2));
    let reproposal = decode_certificate(&hex_bytes(&direct.finalization)).proposal;
    assert_eq!(reproposal.round.view(), View::new(18));
    assert!(reproposal.round.view() > historical.context.round.view());
    let successor = decode_certificate(&hex_bytes(&indirect.finalization)).proposal;
    assert_eq!(successor.round.epoch(), Epoch::new(4));
    assert_eq!(verify_finalized_block(&indirect, &key).unwrap(), historical);
    for light in [&direct, &indirect] {
        let (block, hash) = verify_finalized_artifacts(&light.artifacts().unwrap(), &key).unwrap();
        assert_eq!(block, historical);
        assert_eq!(hash, historical.id().0);
    }

    // Even a quorum signature over the descendant digest in the requested
    // block's epoch must fail when the certified block belongs to epoch 4.
    indirect.finalization = fixture.wrong_epoch_finalization;
    let artifacts = indirect.artifacts().unwrap();
    let certificate = decode_certificate(&artifacts.finalization);
    assert_eq!(certificate.proposal.round.epoch(), Epoch::new(3));
    assert_eq!(certificate.proposal.payload, successor.payload);
    let verifier = HistoricalVerifier::new(LIGHT_BLOCK_NAMESPACE, key);
    assert!(certificate.verify(&mut commonware_utils::sys_rng(), &verifier, &Sequential));
    assert_eq!(
        verify_light_block(&indirect, &key),
        Err(LightBlockError::ProposalMismatch)
    );
    assert_eq!(
        verify_finalized_artifacts(&artifacts, &key),
        Err(LightBlockError::ProposalMismatch)
    );
}

type HistoricalVerifier =
    commonware_consensus::simplex::scheme::bls12381_threshold::vrf::CertificateVerifier<
        commonware_cryptography::bls12381::primitives::variant::MinSig,
    >;
