use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use vera_crypto::{bls, mldsa65::PUBLIC_KEY_BYTES};

use crate::{VeraGenesis, VeraGenesisError};

use vera_modules::vera::command_keys::MAX_HYBRID_COMMAND_KEYS;

/// A genesis binding authorizing one ML-DSA-65 key for an existing BLS signer.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridCommandKey {
    /// Raw compressed BLS12-381 G1 public key in hexadecimal.
    pub bls_public_key: String,
    /// Raw ML-DSA-65 verification key in hexadecimal.
    pub mldsa65_public_key: String,
}

impl VeraGenesis {
    /// Validate enrolled signers and decode their keys before the node starts.
    pub fn hybrid_command_keys(
        &self,
    ) -> Result<BTreeMap<[u8; 48], [u8; PUBLIC_KEY_BYTES]>, VeraGenesisError> {
        let invalid = |reason: &str| VeraGenesisError::Parse(reason.into());
        if self.hybrid_command_keys.len() > MAX_HYBRID_COMMAND_KEYS {
            return Err(invalid("too many hybrid command keys"));
        }
        let mut keys = BTreeMap::new();
        for entry in &self.hybrid_command_keys {
            let mut bls_key = [0; 48];
            let mut mldsa_key = [0; PUBLIC_KEY_BYTES];
            hex::decode_to_slice(&entry.bls_public_key, &mut bls_key)
                .map_err(|_| invalid("invalid hybrid command BLS key"))?;
            bls::did_from_compressed_pubkey(&bls_key)
                .map_err(|_| invalid("invalid hybrid command BLS key"))?;
            hex::decode_to_slice(&entry.mldsa65_public_key, &mut mldsa_key)
                .map_err(|_| invalid("invalid hybrid command ML-DSA-65 key"))?;
            if mldsa_key == [0; PUBLIC_KEY_BYTES] {
                return Err(invalid("zero hybrid command ML-DSA-65 key"));
            }
            if keys.insert(bls_key, mldsa_key).is_some() {
                return Err(invalid("duplicate hybrid command BLS key"));
            }
        }
        Ok(keys)
    }
}
