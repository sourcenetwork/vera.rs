//! Genesis devices of the deployment's account.

use std::collections::HashSet;

use vera_modules::vera::devices::{MAX_DEVICES, valid_device_key};

use crate::VeraGenesisError;

/// The transport keys of the genesis devices, in listed order: lowercase
/// hexadecimal Ed25519 keys, distinct, at most [`MAX_DEVICES`].
pub(crate) fn device_keys(devices: &[String]) -> Result<Vec<[u8; 32]>, VeraGenesisError> {
    if devices.len() > MAX_DEVICES {
        return Err(VeraGenesisError::Parse(format!(
            "at most {MAX_DEVICES} genesis devices are listed"
        )));
    }
    let mut seen = HashSet::new();
    devices
        .iter()
        .map(|device| {
            let key = hex::decode(device)
                .ok()
                .filter(|bytes| hex::encode(bytes) == *device)
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .filter(valid_device_key)
                .ok_or_else(|| {
                    VeraGenesisError::Parse(format!(
                        "invalid device key '{device}': expected an Ed25519 key in 64 lowercase hexadecimal characters"
                    ))
                })?;
            if !seen.insert(key) {
                return Err(VeraGenesisError::Parse(format!(
                    "duplicate device key: {device}"
                )));
            }
            Ok(key)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use commonware_codec::Encode as _;
    use commonware_cryptography::Signer as _;

    use crate::VeraGenesis;

    fn device(seed: u64) -> String {
        hex::encode(
            commonware_cryptography::ed25519::PrivateKey::from_seed(seed)
                .public_key()
                .encode(),
        )
    }

    fn genesis(devices: Vec<String>) -> VeraGenesis {
        VeraGenesis {
            devices,
            ..VeraGenesis::devnet()
        }
    }

    #[test]
    fn genesis_devices_are_read_in_listed_order() {
        let genesis = genesis(vec![device(2), device(1)]);
        genesis.validate().unwrap();
        let keys = genesis.device_keys().unwrap();
        assert_eq!(
            keys.iter().map(hex::encode).collect::<Vec<_>>(),
            genesis.devices
        );
        let decoded: VeraGenesis =
            serde_json::from_str(&serde_json::to_string(&genesis).unwrap()).unwrap();
        assert_eq!(decoded.devices, genesis.devices);
    }

    #[test]
    fn a_genesis_without_devices_omits_the_member() {
        let encoded = serde_json::to_value(VeraGenesis::devnet()).unwrap();
        assert!(encoded.get("devices").is_none());
        assert!(
            serde_json::from_value::<VeraGenesis>(encoded)
                .unwrap()
                .devices
                .is_empty()
        );
    }

    #[test]
    fn duplicate_invalid_and_too_many_devices_are_refused() {
        for (devices, reason) in [
            (vec![device(1), device(1)], "duplicate device key"),
            (vec!["00".repeat(32)], "invalid device key"),
            (vec!["dd".repeat(32)], "invalid device key"),
            (vec![device(1).to_uppercase()], "invalid device key"),
            (vec![format!("0x{}", device(1))], "invalid device key"),
            (vec![device(1)[2..].to_owned()], "invalid device key"),
            ((0..17).map(device).collect(), "at most 16 genesis devices"),
        ] {
            let error = genesis(devices).validate().unwrap_err().to_string();
            assert!(error.contains(reason), "{error}");
        }
        genesis((0..16).map(device).collect()).validate().unwrap();
    }
}
