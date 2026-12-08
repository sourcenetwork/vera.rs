use alloy_primitives::B256;
use commonware_cryptography::{Signer as _, certificate::Scheme as _, ed25519};
use vera_crypto::mldsa65::SigningKey;
use vera_domain::{BlockId, CommitteeScheme, Mldsa65Checkpoint, Mldsa65EpochTrust, TermCut};

use super::*;

const EPOCH: u64 = 4;

fn installed() -> RuntimeSchedule {
    let identity = ed25519::PrivateKey::from_seed(90).public_key();
    let key = SigningKey::from_seed(&[9; 32]);
    let checkpoint = Mldsa65Checkpoint {
        genesis: BlockId(B256::repeat_byte(0x71)),
        epoch: EPOCH,
        scheme: CommitteeScheme::HomeMlDsa65,
        validators: vec![(identity, key.public_key())],
    };
    let trust = Mldsa65TransitionTrust::post_quantum_only(
        Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint).unwrap(),
        commonware_utils::NZU64!(32),
    );
    let runtime = RuntimeSchedule::new(Some(Epoch::new(EPOCH)), None);
    runtime.install(&trust).unwrap();
    runtime
}

#[test]
fn a_fenced_retirement_leaves_the_engine_a_verifier_and_marshal_nothing() {
    let runtime = installed();
    let epoch = Epoch::new(EPOCH);
    assert!(runtime.scheme(epoch).is_some());
    let cut = TermCut {
        height: EPOCH * 32 - 1,
        block: B256::repeat_byte(0x72),
    };
    runtime.fence_retirement(epoch, cut, 0);
    assert!(runtime.scheme(epoch).is_none());
    let engine = runtime.for_engine();
    let scheme = engine
        .scheme(epoch)
        .expect("an engine entering a retired epoch still gets a scheme");
    assert!(
        scheme.me().is_none(),
        "the retired voter must not sign past its cut"
    );
}
