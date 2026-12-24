//! Certificates of a home: one voter, signed by any device key its committee lists.
//!
//! A home's finalization is the proposal, the index of the signing key in the
//! epoch's committee (one byte) and that key's ML-DSA-65 signature over the
//! finalize message. The index names the device, so every signature is
//! attributable to one device key.

use bytes::Buf as _;
use commonware_codec::{Copying, Encode as _, ReadExt as _};
use commonware_consensus::simplex::types::Proposal;
use commonware_utils::union_unique;
use vera_crypto::mldsa65::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES, verify};

use super::{CertificationTarget, FinalizedArtifacts, LightBlockError};
use crate::{ConsensusDigest, PublicKey};

/// Encoded size of a home signature: the key index and the ML-DSA-65 signature.
pub const HOME_SIGNATURE_BYTES: usize = 1 + SIGNATURE_BYTES;

/// Most device keys a home committee lists.
pub const MAX_HOME_VOTERS: usize = 16;

/// Verify a home certificate and return the index of the key that signed it.
pub(super) fn verify_home_certificate(
    validators: &[(PublicKey, [u8; PUBLIC_KEY_BYTES])],
    finalize_namespace: &[u8],
    target: &CertificationTarget,
    artifacts: &FinalizedArtifacts,
) -> Result<usize, LightBlockError> {
    let mut input = Copying(&artifacts.finalization);
    let proposal = Proposal::<ConsensusDigest>::read(&mut input)?;
    target.bind_proposal(&proposal)?;
    if input.remaining() != HOME_SIGNATURE_BYTES {
        return Err(LightBlockError::InvalidCertificate);
    }
    let index = usize::from(input.get_u8());
    let mut signature = [0; SIGNATURE_BYTES];
    input.copy_to_slice(&mut signature);
    let (_, key) = validators
        .get(index)
        .ok_or(LightBlockError::InvalidCertificate)?;
    let message = union_unique(finalize_namespace, &proposal.encode());
    verify(key, &message, &signature).map_err(|_| LightBlockError::InvalidCertificate)?;
    Ok(index)
}
