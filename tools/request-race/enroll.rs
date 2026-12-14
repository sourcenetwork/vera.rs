    let key = vera_crypto::mldsa65::SigningKey::from_seed(&[3; 32]);
    let public_key = key.public_key();
    let binding = vera_client::administration::CommandKeyRecord {
        public_key, generation: 1, changed_at: 5,
    };
    worker.configure_hybrid_signing([4; 32], binding, key).unwrap();
