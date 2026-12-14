
#[test]
fn request_race() {
    use std::time::Instant;
    let root = tempfile::tempdir().unwrap();
    let keys = FileKeyring::open(root.path().join("keys"), b"local-demo").unwrap();
    let directory = root.path().join("worker");
    let mut worker = NativeWorker::open(&directory, &keys, 9001).unwrap();
    let did = worker.did().to_owned();
    // ENROLL
    let payload = Bytes::from(vec![42; 256]);
    println!("READY");
    let mut input = String::new();
    std::io::stdin().read_line(&mut input).unwrap();
    let start = Instant::now();
    let wire = worker.prepare(Address::ZERO, payload.clone()).unwrap().to_vec();
    let signed = start.elapsed().as_nanos();
    drop(worker);
    let recovered = NativeWorker::open(&directory, &keys, 9001).unwrap();
    assert_eq!(recovered.pending().unwrap(), wire.as_slice());
    let replayed = start.elapsed().as_nanos();
    // VERIFY
    assert_eq!(verified, did);
    println!("RESULT {} {} {} {}", signed, replayed, start.elapsed().as_nanos(), wire.len());
}
