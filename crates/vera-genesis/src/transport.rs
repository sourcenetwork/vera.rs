use std::collections::{BTreeMap, BTreeSet};

use commonware_codec::{Copying, DecodeExt as _};
use commonware_cryptography::ml_dsa::{MlDsa65, PublicKey as TransportKey};
use serde::{Deserialize, Serialize};
use vera_crypto::mldsa65::PUBLIC_KEY_BYTES;
use vera_domain::PublicKey;

use crate::{VeraGenesis, VeraGenesisError};

/// Public transport credentials for one genesis validator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisTransportKey {
    /// The validator's existing Ed25519 peer name in hexadecimal.
    pub consensus_pubkey: String,
    /// The validator's dedicated ML-DSA-65 transport key in hexadecimal.
    pub mldsa65_public_key: String,
}

impl VeraGenesis {
    /// Decode the epoch-zero directory and require one distinct key per validator.
    pub fn validator_transport_keys(
        &self,
    ) -> Result<Option<BTreeMap<PublicKey, TransportKey<MlDsa65>>>, VeraGenesisError> {
        let Some(entries) = &self.validator_transport else {
            return Ok(None);
        };
        let invalid = |reason: &str| VeraGenesisError::Parse(reason.to_owned());
        let mut members: BTreeSet<_> = self
            .registry_members()?
            .into_iter()
            .map(|(_, name, _)| name)
            .collect();
        if entries.is_empty() || entries.len() != members.len() {
            return Err(invalid("genesis transport keys must cover every validator"));
        }
        let command_keys: BTreeSet<_> = self.hybrid_command_keys()?.into_values().collect();
        let mut used = BTreeSet::new();
        let mut directory = BTreeMap::new();
        for entry in entries {
            let mut name = [0; 32];
            hex::decode_to_slice(&entry.consensus_pubkey, &mut name)
                .map_err(|_| invalid("invalid genesis transport peer name"))?;
            if !members.remove(&name) {
                return Err(invalid("unknown or duplicate genesis transport peer"));
            }
            let peer = PublicKey::decode(Copying(name.as_slice()))
                .map_err(|_| invalid("invalid genesis transport peer name"))?;
            let mut key = [0; PUBLIC_KEY_BYTES];
            hex::decode_to_slice(&entry.mldsa65_public_key, &mut key)
                .map_err(|_| invalid("invalid genesis ML-DSA-65 transport key"))?;
            if key == [0; PUBLIC_KEY_BYTES] || command_keys.contains(&key) || !used.insert(key) {
                return Err(invalid("zero or reused genesis ML-DSA-65 transport key"));
            }
            let key = TransportKey::decode(Copying(key.as_slice()))
                .map_err(|_| invalid("invalid genesis ML-DSA-65 transport key"))?;
            directory.insert(peer, key);
        }
        Ok(Some(directory))
    }
}
