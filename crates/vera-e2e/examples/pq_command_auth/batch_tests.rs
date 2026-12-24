use rand10::SeedableRng as _;
use vera_client::ACP_ADDRESS;

use super::*;

const CHAIN: u64 = 42;
const GENESIS: Hash = [9; 32];

struct Keys {
    bls: ark_bls12_381::Fr,
    pubkey: [u8; 48],
    mldsa: mldsa65::SigningKey,
    public: [u8; mldsa65::PUBLIC_KEY_BYTES],
}

fn keys(seed: u8) -> Keys {
    let bls = ark_bls12_381::Fr::from(u64::from(seed) + 1);
    let pubkey = vera_client::BlsSigner::new(bls, CHAIN)
        .unwrap()
        .pubkey_bytes()
        .0;
    let mldsa = mldsa65::SigningKey::from_seed(&[seed; 32]);
    let public = mldsa.public_key();
    Keys {
        bls,
        pubkey,
        mldsa,
        public,
    }
}

fn commands(keys: &Keys, count: usize) -> Vec<NativeTx> {
    (0..count)
        .map(|index| NativeTx {
            chain_id: CHAIN,
            nonce: index as u64,
            bls_pubkey: keys.pubkey.into(),
            target: ACP_ADDRESS,
            calldata: vec![index as u8; 64].into(),
            signature: Default::default(),
        })
        .collect()
}

fn signer(keys: &Keys) -> Signer<'_> {
    Signer {
        genesis_id: GENESIS,
        generation: 1,
        bls: &keys.bls,
        mldsa: &keys.mldsa,
    }
}

fn binding(keys: &Keys) -> Binding<'_> {
    Binding {
        genesis_id: GENESIS,
        generation: 1,
        mldsa: &keys.public,
    }
}

#[test]
fn verifies_every_inclusion_in_singleton_partial_and_full_batches() {
    let keys = keys(1);
    let mut rng = StdRng::seed_from_u64(1);
    for count in [1, 5, 8, 32] {
        let commands = commands(&keys, count);
        let refs: Vec<_> = commands.iter().collect();
        let (batch, tree) = Batch::sign(&signer(&keys), 100, &refs, &mut rng).unwrap();
        assert!(batch.verify(&binding(&keys), 99, &refs));
        for (index, command) in refs.iter().enumerate() {
            assert!(batch.verify_command(&binding(&keys), 99, command, index, &tree.proof(index)));
        }
    }
}

#[test]
fn rejects_changed_commands_order_count_signer_deployment_and_expiry() {
    let keys = keys(1);
    let other = super::tests::keys(2);
    let mut rng = StdRng::seed_from_u64(2);
    let original = commands(&keys, 3);
    let refs = [&original[0], &original[1], &original[2]];
    let (mut batch, _) = Batch::sign(&signer(&keys), 100, &refs, &mut rng).unwrap();
    for invalid in [
        [&original[1], &original[0], &original[2]],
        [&original[0], &original[0], &original[2]],
    ] {
        assert!(Batch::sign(&signer(&keys), 100, &invalid, &mut rng).is_none());
        assert!(!batch.verify(&binding(&keys), 99, &invalid));
    }
    for change_calldata in [false, true] {
        let mut changed = commands(&keys, 3);
        if change_calldata {
            changed[2].calldata = vec![0xff; 64].into();
        } else {
            changed[2].nonce += 1;
        }
        assert!(!batch.verify(
            &binding(&keys),
            99,
            &[&changed[0], &changed[1], &changed[2]]
        ));
    }
    let foreign = commands(&other, 3);
    assert!(Batch::sign(&signer(&keys), 100, &[&original[0], &foreign[1]], &mut rng).is_none());
    assert!(!batch.verify(&binding(&keys), 99, &refs[..2]));
    assert!(!batch.verify(&binding(&other), 99, &refs));
    assert!(!batch.verify(
        &Binding {
            genesis_id: [8; 32],
            ..binding(&keys)
        },
        99,
        &refs
    ));
    assert!(!batch.verify(
        &Binding {
            generation: 2,
            ..binding(&keys)
        },
        99,
        &refs
    ));
    assert!(!batch.verify(&binding(&keys), 100, &refs));
    batch.corrupt_mldsa();
    assert!(!batch.verify(&binding(&keys), 99, &refs));
}

#[test]
fn rejects_malformed_proofs_and_wrong_positions() {
    let keys = keys(1);
    let mut rng = StdRng::seed_from_u64(3);
    let commands = commands(&keys, 3);
    let refs: Vec<_> = commands.iter().collect();
    let (batch, tree) = Batch::sign(&signer(&keys), 100, &refs, &mut rng).unwrap();
    let mut proof = tree.proof(2);
    assert!(!batch.verify_command(&binding(&keys), 99, refs[2], 2, &proof[..1]));
    assert!(!batch.verify_command(&binding(&keys), 99, refs[2], 1, &proof));
    assert!(!batch.verify_command(&binding(&keys), 99, refs[2], 3, &proof));
    proof[0][0] ^= 1;
    assert!(!batch.verify_command(&binding(&keys), 99, refs[2], 2, &proof));
}
