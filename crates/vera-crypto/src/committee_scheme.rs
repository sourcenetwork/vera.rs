//! The signature scheme a post-quantum committee signs with.

#[cfg(feature = "borsh")]
use std::io;

#[cfg(feature = "borsh")]
use borsh::{BorshDeserialize, BorshSerialize};

/// Signature scheme of a committee's keys, chosen per epoch by its checkpoint.
///
/// The scheme travels as one byte in every checkpoint record, activation pin
/// and committee commitment, so a later scheme is a new value of this byte
/// rather than a new format. A byte this build does not know is refused with
/// [`UnknownCommitteeScheme`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum CommitteeScheme {
    /// ML-DSA-65 (FIPS 204), one signature per voter.
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
    /// ML-DSA-65 keys of one home's devices: the home is one voter, and one
    /// signature by any listed key finalizes. The signature names its key by
    /// the key's index in the committee.
    #[serde(rename = "home-ml-dsa-65")]
    HomeMlDsa65,
}

impl CommitteeScheme {
    /// The byte that names this scheme in records and commitments.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::MlDsa65 => 1,
            Self::HomeMlDsa65 => 2,
        }
    }
}

impl TryFrom<u8> for CommitteeScheme {
    type Error = UnknownCommitteeScheme;

    fn try_from(byte: u8) -> Result<Self, Self::Error> {
        match byte {
            1 => Ok(Self::MlDsa65),
            2 => Ok(Self::HomeMlDsa65),
            other => Err(UnknownCommitteeScheme(other)),
        }
    }
}

/// A committee names a signature scheme this build does not verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unknown committee signature scheme {0}")]
pub struct UnknownCommitteeScheme(pub u8);

#[cfg(feature = "borsh")]
impl BorshSerialize for CommitteeScheme {
    fn serialize<W: io::Write>(&self, writer: &mut W) -> io::Result<()> {
        writer.write_all(&[self.byte()])
    }
}

#[cfg(feature = "borsh")]
impl BorshDeserialize for CommitteeScheme {
    fn deserialize_reader<R: io::Read>(reader: &mut R) -> io::Result<Self> {
        let mut byte = [0];
        reader.read_exact(&mut byte)?;
        Self::try_from(byte[0]).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_bytes_name_a_scheme() {
        assert_eq!(CommitteeScheme::try_from(1), Ok(CommitteeScheme::MlDsa65));
        assert_eq!(
            CommitteeScheme::try_from(2),
            Ok(CommitteeScheme::HomeMlDsa65)
        );
        for byte in [0, 3, u8::MAX] {
            assert_eq!(
                CommitteeScheme::try_from(byte),
                Err(UnknownCommitteeScheme(byte))
            );
            let refused = borsh::from_slice::<CommitteeScheme>(&[byte]).unwrap_err();
            assert_eq!(
                refused
                    .get_ref()
                    .and_then(|error| error.downcast_ref::<UnknownCommitteeScheme>()),
                Some(&UnknownCommitteeScheme(byte))
            );
        }
        assert_eq!(borsh::to_vec(&CommitteeScheme::MlDsa65).unwrap(), [1]);
        assert_eq!(
            serde_json::to_string(&CommitteeScheme::MlDsa65).unwrap(),
            "\"ml-dsa-65\""
        );
        assert_eq!(
            serde_json::to_string(&CommitteeScheme::HomeMlDsa65).unwrap(),
            "\"home-ml-dsa-65\""
        );
        assert!(serde_json::from_str::<CommitteeScheme>("\"falcon-512\"").is_err());
    }
}
