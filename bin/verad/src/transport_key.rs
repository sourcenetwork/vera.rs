use std::{fs, io};

use commonware_codec::{Copying, DecodeExt as _, Encode as _};
use commonware_cryptography::{Hasher as _, Sha256, Signer as _};
use commonware_cryptography_ml_dsa as ml_dsa;
use rand::{TryRng as _, rngs::SysRng};
use vera_config::NodeConfig;
use vera_genesis::GenesisTransportKey;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub(crate) enum TransportKeyError {
    #[error(transparent)]
    Config(#[from] vera_config::ConfigError),
    #[error("cannot obtain randomness for the transport key: {0}")]
    Random(#[from] rand::rngs::SysError),
    #[error("cannot derive the ML-DSA-65 transport key: {0}")]
    Derive(#[from] commonware_codec::Error),
    #[error("cannot store the transport key: {0}")]
    Store(#[from] io::Error),
    #[error("cannot write the public transport binding: {0}")]
    Output(#[from] serde_json::Error),
}

pub(crate) fn generate(config: &NodeConfig) -> Result<(), TransportKeyError> {
    let name = config.validator_key()?.public_key();
    let mut seed = Zeroizing::new([0u8; 32]);
    SysRng.try_fill_bytes(seed.as_mut())?;
    let private = ml_dsa::PrivateKey::<ml_dsa::MlDsa65>::decode(Copying(seed.as_ref()))?;
    let public = private.public_key();
    let id = hex::encode(Sha256::hash(&[public.as_ref()]).0);
    let directory = config.data_dir.join("mldsa65-transport");
    fs::create_dir_all(&directory)?;
    vera_cli::write_private(directory.join(format!("{id}.seed")), seed.as_ref())?;
    #[cfg(unix)]
    fs::File::open(&config.data_dir)?.sync_all()?;

    let entry = GenesisTransportKey {
        consensus_pubkey: hex::encode(name.encode()),
        mldsa65_public_key: hex::encode(public.encode()),
    };
    serde_json::to_writer(io::stdout().lock(), &entry)?;
    Ok(())
}
