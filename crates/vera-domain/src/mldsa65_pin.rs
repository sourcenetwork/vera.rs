//! The independently provisioned pin of a deployment's first ML-DSA-65 committee.

use std::num::NonZeroU64;

use alloy_primitives::B256;

use crate::CommitteeScheme;

/// Largest encoded activation pin accepted, in bytes.
pub const MAX_ACTIVATION_PIN_BYTES: usize = 4096;

/// Trust pin for the first ML-DSA finality committee of a deployment, as
/// `mldsa65-activation.json` carries it.
///
/// Together with the deployment's genesis record it is all a verifier needs
/// to establish ML-DSA-65 finality; the committee itself is fetched and
/// checked against `commitment`.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mldsa65ActivationPin {
    /// Epoch whose first block requires ML-DSA finality.
    pub epoch: NonZeroU64,
    /// Signature scheme of the activation committee, which its commitment
    /// also binds.
    pub scheme: CommitteeScheme,
    /// Independently provisioned commitment to the activation checkpoint.
    pub commitment: B256,
    /// Optional network source of checkpoint evidence for a joining node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive: Option<Mldsa65EvidenceArchive>,
}

/// Source and minimum coverage of checkpoint evidence needed at startup.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mldsa65EvidenceArchive {
    /// Vera JSON-RPC endpoint serving checkpoint evidence.
    pub url: String,
    /// Last epoch whose committee must be verified before startup completes.
    pub through_epoch: NonZeroU64,
}

/// An activation pin did not decode.
#[derive(Debug, thiserror::Error)]
pub enum Mldsa65PinError {
    /// The encoding exceeds [`MAX_ACTIVATION_PIN_BYTES`].
    #[error("ML-DSA activation pin exceeds {MAX_ACTIVATION_PIN_BYTES} bytes")]
    TooLarge,
    /// The encoding is not a pin.
    #[error("invalid ML-DSA activation pin: {0}")]
    Json(#[from] serde_json::Error),
}

impl Mldsa65ActivationPin {
    /// Decode a pin from its JSON encoding.
    pub fn from_json(bytes: &[u8]) -> Result<Self, Mldsa65PinError> {
        if bytes.len() > MAX_ACTIVATION_PIN_BYTES {
            return Err(Mldsa65PinError::TooLarge);
        }
        Ok(serde_json::from_slice(bytes)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_decodes_its_file_form_and_refuses_unknown_schemes_and_fields() {
        let commitment = B256::repeat_byte(3);
        let pin = Mldsa65ActivationPin::from_json(
            format!(r#"{{"epoch":2,"scheme":"ml-dsa-65","commitment":"{commitment}"}}"#).as_bytes(),
        )
        .unwrap();
        assert_eq!(pin.epoch.get(), 2);
        assert_eq!(pin.scheme, CommitteeScheme::MlDsa65);
        assert_eq!(pin.commitment, commitment);
        assert_eq!(pin.archive, None);
        let encoded = serde_json::to_vec(&pin).unwrap();
        assert_eq!(Mldsa65ActivationPin::from_json(&encoded).unwrap(), pin);

        for refused in [
            format!(r#"{{"epoch":2,"scheme":"falcon-512","commitment":"{commitment}"}}"#),
            format!(r#"{{"epoch":0,"scheme":"ml-dsa-65","commitment":"{commitment}"}}"#),
            format!(r#"{{"epoch":2,"commitment":"{commitment}"}}"#),
            format!(r#"{{"epoch":2,"scheme":"ml-dsa-65","commitment":"{commitment}","x":1}}"#),
        ] {
            assert!(matches!(
                Mldsa65ActivationPin::from_json(refused.as_bytes()),
                Err(Mldsa65PinError::Json(_))
            ));
        }
        assert!(matches!(
            Mldsa65ActivationPin::from_json(&vec![b' '; MAX_ACTIVATION_PIN_BYTES + 1]),
            Err(Mldsa65PinError::TooLarge)
        ));
    }
}
