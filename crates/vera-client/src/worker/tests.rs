use std::{cell::RefCell, collections::BTreeMap};

#[derive(Default)]
struct Keys(RefCell<BTreeMap<String, Vec<u8>>>);
impl Keys {
    fn open(&self, directory: &Path, deployment: u64) -> Result<NativeWorker, ClientError> {
        NativeWorker::open(
            directory,
            deployment,
            |name| {
                self.0
                    .borrow()
                    .get(name)
                    .cloned()
                    .map(Zeroizing::new)
                    .ok_or("missing key")
            },
            |name, bytes| {
                self.0.borrow_mut().insert(name.into(), bytes.to_vec());
                Ok::<_, String>(())
            },
        )
    }
}

use super::*;
use vera_domain::NativeTx;

#[test]
fn pending_request_and_identity_survive_reopen() {
    let root = tempfile::tempdir().unwrap();
    let keyring = Keys::default();
    let directory = root.path().join("worker");
    let mut worker = keyring.open(&directory, 9001).unwrap();
    let did = worker.did().to_owned();
    assert!(keyring.open(&directory, 9001).is_err());
    let payload = Bytes::from(vec![255; 128 << 10]);
    let wire = worker
        .prepare(Address::ZERO, payload.clone())
        .unwrap()
        .to_vec();
    assert_eq!(
        worker.prepare(Address::ZERO, payload.clone()).unwrap(),
        wire
    );
    assert!(
        worker
            .prepare(Address::ZERO, Bytes::from_static(b"another"))
            .is_err()
    );
    assert_eq!(worker.next_sequence(), 0);
    drop(worker);

    let mut worker = keyring.open(&directory, 9001).unwrap();
    assert_eq!(worker.did(), did);
    assert_eq!(worker.pending().unwrap(), wire);
    assert_eq!(worker.prepare(Address::ZERO, payload).unwrap(), wire);
    assert_eq!(keyring.0.borrow().len(), 1);
    let other = keyring.open(&root.path().join("other"), 9001).unwrap();
    assert_ne!(other.did(), worker.did());
    assert_eq!(keyring.0.borrow().len(), 2);
}

#[test]
fn corrupted_or_incomplete_state_never_rotates_the_identity() {
    let root = tempfile::tempdir().unwrap();
    let keyring = Keys::default();
    let directory = root.path().join("worker");
    let mut worker = keyring.open(&directory, 9001).unwrap();
    worker.prepare(Address::ZERO, Bytes::new()).unwrap();
    let original = fs::read(directory.join("state.json")).unwrap();
    let mut altered = worker.journal.clone();
    altered.next_sequence = 1;
    drop(worker);
    NativeWorker::persist(&directory.join("state.json"), &altered).unwrap();
    assert!(keyring.open(&directory, 9001).is_err());
    fs::write(directory.join("state.json"), &original).unwrap();
    assert!(keyring.open(&directory, 9002).is_err());
    keyring.0.borrow_mut().remove(&altered.key_name).unwrap();
    assert!(keyring.open(&directory, 9001).is_err());
    assert!(keyring.0.borrow().is_empty());
    assert_eq!(fs::read(directory.join("state.json")).unwrap(), original);
    fs::write(directory.join("state.json"), b"{").unwrap();
    assert!(keyring.open(&directory, 9001).is_err());
    assert!(keyring.0.borrow().is_empty());
}

#[test]
fn failed_publication_does_not_allocate_a_sequence_or_return_signed_bytes() {
    let root = tempfile::tempdir().unwrap();
    let keyring = Keys::default();
    let directory = root.path().join("worker");
    let mut worker = keyring.open(&directory, 9001).unwrap();
    let path = directory.join("state.json");
    fs::rename(&path, directory.join("saved.json")).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(worker.prepare(Address::ZERO, Bytes::new()).is_err());
    assert!(worker.pending().is_none());
    assert_eq!(worker.next_sequence(), 0);
    fs::remove_dir(&path).unwrap();
    fs::rename(directory.join("saved.json"), &path).unwrap();
    let wire = worker.prepare(Address::ZERO, Bytes::new()).unwrap();
    assert_eq!(NativeTx::decode_wire(wire).unwrap().nonce, 0);
}

#[cfg(feature = "post-quantum")]
mod hybrid {
    use rand10::{SeedableRng, rngs::StdRng};
    use vera_crypto::mldsa65::SigningKey;
    use vera_domain::HybridNativeTx;
    use vera_modules::vera::command_keys::CommandKeyRecord;

    use super::*;

    const GENESIS: [u8; 32] = [4; 32];

    fn key(generation: u64, byte: u8) -> (SigningKey, CommandKeyRecord) {
        let signer = SigningKey::from_seed(&[byte; 32]);
        let public_key = signer.public_key();
        (
            signer,
            CommandKeyRecord {
                public_key,
                generation,
                changed_at: 1,
            },
        )
    }

    #[test]
    fn enrollment_and_rotation_keep_the_exact_pending_command_across_reopen() {
        let root = tempfile::tempdir().unwrap();
        let keyring = Keys::default();
        let mut worker = keyring.open(root.path(), 9001).unwrap();
        let target = Address::repeat_byte(9);
        let payload = Bytes::from_static(b"pending before enrollment");
        let legacy =
            NativeTx::decode_wire(worker.prepare(target, payload.clone()).unwrap()).unwrap();
        let (key1, first) = key(1, 2);
        let (key2, second) = key(2, 3);
        let mut rng = StdRng::from_seed([4; 32]);
        let enrolled = worker
            .prepare_hybrid(target, payload.clone(), GENESIS, &first, &key1, &mut rng)
            .unwrap()
            .to_vec();
        assert_eq!(
            HybridNativeTx::decode_wire(&enrolled)
                .unwrap()
                .native()
                .tx_id(),
            legacy.tx_id()
        );
        assert_eq!(
            worker
                .prepare_hybrid(target, payload.clone(), GENESIS, &first, &key1, &mut rng)
                .unwrap(),
            enrolled
        );
        assert!(worker.prepare(target, payload.clone()).is_err());
        assert!(
            worker
                .prepare_hybrid(target, Bytes::new(), GENESIS, &second, &key2, &mut rng)
                .is_err()
        );
        assert!(
            worker
                .prepare_hybrid(target, payload.clone(), [1; 32], &second, &key2, &mut rng)
                .is_err()
        );

        let rotated = worker
            .prepare_hybrid(target, payload.clone(), GENESIS, &second, &key2, &mut rng)
            .unwrap()
            .to_vec();
        let tx = HybridNativeTx::decode_wire(&rotated).unwrap();
        assert_eq!(tx.native().tx_id(), legacy.tx_id());
        assert_eq!(tx.generation(), 2);
        assert!(
            worker
                .prepare_hybrid(target, payload, GENESIS, &first, &key1, &mut rng)
                .is_err()
        );
        drop(worker);

        let worker = keyring.open(root.path(), 9001).unwrap();
        assert_eq!(worker.pending().unwrap(), rotated);
        assert_eq!(worker.next_sequence(), 0);
        assert_eq!(keyring.0.borrow().len(), 1);
    }

    #[test]
    fn reopen_rejects_a_corrupted_hybrid_signature_or_a_missing_binding() {
        let root = tempfile::tempdir().unwrap();
        let keyring = Keys::default();
        let mut worker = keyring.open(root.path(), 9001).unwrap();
        let (key, record) = key(1, 8);
        let mut rng = StdRng::from_seed([4; 32]);
        worker
            .prepare_hybrid(
                Address::ZERO,
                Bytes::new(),
                GENESIS,
                &record,
                &key,
                &mut rng,
            )
            .unwrap();
        let original = worker.journal.clone();
        drop(worker);
        let mut corrupted = original.clone();
        let mut wire = corrupted.pending.take().unwrap().to_vec();
        wire[9] ^= 1;
        corrupted.pending = Some(wire.into());
        let path = root.path().join("state.json");
        NativeWorker::persist(&path, &corrupted).unwrap();
        assert!(keyring.open(root.path(), 9001).is_err());

        let mut missing = original;
        missing.hybrid = None;
        NativeWorker::persist(&path, &missing).unwrap();
        assert!(keyring.open(root.path(), 9001).is_err());
        assert_eq!(keyring.0.borrow().len(), 1);
    }
}
