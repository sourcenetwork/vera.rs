    let tx = vera_domain::NativeTx::decode_wire(&wire).unwrap();
    let verified = vera_crypto::bls::verify_and_identify(
        tx.bls_pubkey.as_slice(), &tx.signing_data(), tx.signature.as_slice(),
    ).unwrap();
