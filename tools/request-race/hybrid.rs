    let tx = vera_domain::HybridNativeTx::decode_wire(&wire).unwrap();
    let verified = tx.verify(&[4; 32], &public_key).unwrap();
