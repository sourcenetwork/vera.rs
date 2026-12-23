//! Voter keys of a home's genesis devices.
//!
//! A home is a single-validator deployment that finalizes with one signature
//! by any device key its epoch's committee lists. The committee of epoch 0 is
//! the list in the genesis record: every verifier that pins the record holds
//! it, so the deployment's first epoch needs no certified record.

use std::collections::BTreeSet;

use commonware_codec::Encode;
use serde::{Deserialize, Serialize};
use vera_crypto::mldsa65::PUBLIC_KEY_BYTES;

use crate::{VeraGenesis, VeraGenesisError};

/// A genesis device and the ML-DSA-65 voter key it generated itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomeVoter {
    /// The device's Ed25519 key, as listed in `devices`.
    pub device: String,
    /// Raw ML-DSA-65 verification key in hexadecimal.
    pub mldsa65_public_key: String,
}

/// A genesis device's identity and voter key, decoded.
pub type HomeVoterKey = ([u8; 32], [u8; PUBLIC_KEY_BYTES]);

impl VeraGenesis {
    /// Whether the deployment is a home: its genesis lists device voter keys.
    #[must_use]
    pub const fn is_home(&self) -> bool {
        !self.home_voters.is_empty()
    }

    /// The genesis voter keys in device-key order, validated: each device is
    /// a genesis device and has one dedicated key, distinct across roles.
    pub fn home_voter_keys(&self) -> Result<Vec<HomeVoterKey>, VeraGenesisError> {
        let invalid = |reason: &str| VeraGenesisError::Parse(reason.into());
        let devices = self.device_keys()?;
        let mut voters = Vec::with_capacity(self.home_voters.len());
        let mut keys = BTreeSet::new();
        for voter in &self.home_voters {
            let mut device = [0; 32];
            hex::decode_to_slice(&voter.device, &mut device)
                .map_err(|_| invalid("invalid home voter device key"))?;
            if !devices.contains(&device) {
                return Err(invalid("a home voter must be a genesis device"));
            }
            let mut key = [0; PUBLIC_KEY_BYTES];
            hex::decode_to_slice(&voter.mldsa65_public_key, &mut key)
                .map_err(|_| invalid("invalid home voter ML-DSA-65 key"))?;
            if key == [0; PUBLIC_KEY_BYTES] || !keys.insert(key) {
                return Err(invalid("home voter keys must be distinct and nonzero"));
            }
            voters.push((device, key));
        }
        if !keys.is_empty() {
            if self
                .hybrid_command_keys()?
                .values()
                .any(|key| keys.contains(key))
            {
                return Err(invalid("a home voter cannot reuse a command key"));
            }
            if let Some(transport) = self.validator_transport_keys()?
                && transport
                    .values()
                    .any(|key| keys.contains(&key.encode()[..]))
            {
                return Err(invalid("a home voter cannot reuse a transport key"));
            }
        }
        voters.sort_unstable_by_key(|(device, _)| *device);
        if voters.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(invalid("a genesis device has one home voter key"));
        }
        Ok(voters)
    }
}

#[cfg(test)]
mod tests {
    use commonware_cryptography::Signer as _;

    use super::*;

    fn device(seed: u64) -> String {
        hex::encode(
            commonware_cryptography::ed25519::PrivateKey::from_seed(seed)
                .public_key()
                .encode(),
        )
    }

    fn voter(seed: u64, key: u8) -> HomeVoter {
        HomeVoter {
            device: device(seed),
            mldsa65_public_key: hex::encode([key; PUBLIC_KEY_BYTES]),
        }
    }

    #[test]
    fn home_voters_cannot_reuse_command_or_transport_keys() {
        let mut genesis = VeraGenesis {
            devices: vec![device(1)],
            home_voters: vec![voter(1, 7)],
            ..VeraGenesis::devnet()
        };
        let shared = genesis.home_voters[0].mldsa65_public_key.clone();
        genesis.hybrid_command_keys.push(crate::HybridCommandKey {
            bls_public_key: hex::encode(
                vera_crypto::bls::pubkey_from_secret_bytes(&[1; 32]).unwrap(),
            ),
            mldsa65_public_key: shared.clone(),
        });
        genesis.hybrid_command_keys().unwrap();
        assert!(genesis.home_voter_keys().is_err());

        genesis.hybrid_command_keys.clear();
        genesis.validators.push(crate::ValidatorConfig {
            address: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266".into(),
            consensus_pubkey: device(1),
            p2p_address: "127.0.0.1:30300".into(),
        });
        genesis.validator_transport = Some(vec![crate::GenesisTransportKey {
            consensus_pubkey: device(1),
            mldsa65_public_key: shared,
        }]);
        genesis.validator_transport_keys().unwrap().unwrap();
        assert!(genesis.home_voter_keys().is_err());
        genesis.home_voters = vec![voter(1, 8)];
        genesis.home_voter_keys().unwrap();
    }

    #[test]
    fn home_voters_are_genesis_devices_with_one_distinct_key_each() {
        let mut genesis = VeraGenesis {
            devices: vec![device(1), device(2)],
            home_voters: vec![voter(2, 7), voter(1, 8)],
            ..VeraGenesis::devnet()
        };
        let voters = genesis.home_voter_keys().unwrap();
        assert_eq!(voters.len(), 2);
        assert!(voters[0].0 < voters[1].0);
        assert!(genesis.is_home());

        genesis.home_voters = vec![voter(3, 7)];
        assert!(genesis.home_voter_keys().is_err());
        genesis.home_voters = vec![voter(1, 7), voter(2, 7)];
        assert!(genesis.home_voter_keys().is_err());
        genesis.home_voters = vec![voter(1, 7), voter(1, 8)];
        assert!(genesis.home_voter_keys().is_err());
        genesis.home_voters = vec![voter(1, 0)];
        assert!(genesis.home_voter_keys().is_err());
        genesis.home_voters.clear();
        assert!(!genesis.is_home());
    }
}
