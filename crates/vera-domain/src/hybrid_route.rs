//! A fresh RPC endpoint statement from the holder of a hybrid term.

use std::net::{Ipv4Addr, SocketAddr};

use alloy_primitives::{B256, FixedBytes};
use commonware_cryptography::{Hasher as _, Sha256};
use serde::{Deserialize, Serialize};
use vera_crypto::{actor, mldsa65};

use crate::{HybridTermDevice, TermChange};

const DOMAIN: &[u8] = b"vera/term/rpc-route/v1\0";
const MLDSA_DOMAIN: &[u8] = b"vera/term/rpc-route/mldsa65/v1\0";

/// A route challenge authenticated by an enrolled device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridRpcRequest {
    /// The term and holder the requester wants to contact.
    pub term: TermChange,
    /// The requester’s Ed25519 identity.
    pub device: B256,
    /// The receiver’s one-use challenge.
    pub challenge: B256,
    ed25519: FixedBytes<64>,
    mldsa65: FixedBytes<{ mldsa65::SIGNATURE_BYTES }>,
}

impl HybridRpcRequest {
    /// Sign a route challenge under the device’s current admission.
    pub fn sign(
        term: TermChange,
        challenge: B256,
        admission: u64,
        seed: &[u8; 32],
        key: &mldsa65::SigningKey,
        rng: &mut (impl mldsa65::TryCryptoRng + ?Sized),
    ) -> Result<Self, HybridRpcRouteError> {
        let digest = request_digest(&term, &challenge, admission)?;
        let (device, ed25519) = actor::ed25519_sign_digest(seed, &digest);
        let signature = key.sign(&mldsa_digest(&digest, &ed25519), rng)?;
        Ok(Self {
            term,
            device: device.into(),
            challenge,
            ed25519: ed25519.into(),
            mldsa65: signature.into(),
        })
    }

    /// Verify the request under the requester’s currently enrolled credential.
    pub fn verify(&self, enrolled: HybridTermDevice<'_>) -> Result<(), HybridRpcRouteError> {
        let digest = request_digest(&self.term, &self.challenge, enrolled.admission)?;
        verify_request(
            &self.device,
            &digest,
            &self.ed25519,
            &self.mldsa65,
            enrolled,
        )
    }
}

/// Request the current certified holder without already knowing its term cut.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridTermQuery {
    /// The pinned deployment the requester belongs to.
    pub genesis_id: B256,
    /// Return a certificate only for a term strictly newer than this.
    pub after_term: u64,
    /// The requester’s enrolled Ed25519 identity.
    pub device: B256,
    /// The receiver’s one-use route challenge.
    pub challenge: B256,
    ed25519: FixedBytes<64>,
    mldsa65: FixedBytes<{ mldsa65::SIGNATURE_BYTES }>,
}

impl HybridTermQuery {
    /// Sign a discovery request with both keys of the current admission.
    pub fn sign(
        genesis_id: B256,
        after_term: u64,
        challenge: B256,
        admission: u64,
        seed: &[u8; 32],
        key: &mldsa65::SigningKey,
        rng: &mut (impl mldsa65::TryCryptoRng + ?Sized),
    ) -> Result<Self, HybridRpcRouteError> {
        let digest = term_query_digest(&genesis_id, after_term, &challenge, admission)?;
        let (device, ed25519) = actor::ed25519_sign_digest(seed, &digest);
        let signature = key.sign(&mldsa_digest(&digest, &ed25519), rng)?;
        Ok(Self {
            genesis_id,
            after_term,
            device: device.into(),
            challenge,
            ed25519: ed25519.into(),
            mldsa65: signature.into(),
        })
    }

    /// Authenticate the query under the requester’s current admission.
    pub fn verify(&self, enrolled: HybridTermDevice<'_>) -> Result<(), HybridRpcRouteError> {
        let digest = term_query_digest(
            &self.genesis_id,
            self.after_term,
            &self.challenge,
            enrolled.admission,
        )?;
        verify_request(
            &self.device,
            &digest,
            &self.ed25519,
            &self.mldsa65,
            enrolled,
        )
    }
}

fn term_query_digest(
    genesis_id: &B256,
    after_term: u64,
    challenge: &B256,
    admission: u64,
) -> Result<[u8; 32], HybridRpcRouteError> {
    if challenge.is_zero() {
        return Err(HybridRpcRouteError::Challenge);
    }
    Ok(Sha256::hash(&[
        b"vera/term/discovery-request/v1\0",
        genesis_id.as_slice(),
        &after_term.to_be_bytes(),
        &admission.to_be_bytes(),
        challenge.as_slice(),
    ])
    .0)
}

fn verify_request(
    device: &B256,
    digest: &[u8; 32],
    ed25519: &FixedBytes<64>,
    mldsa65: &FixedBytes<{ mldsa65::SIGNATURE_BYTES }>,
    enrolled: HybridTermDevice<'_>,
) -> Result<(), HybridRpcRouteError> {
    let did = actor::ed25519_did(&device.0).map_err(|_| HybridRpcRouteError::Ed25519)?;
    actor::verify_digest(&did, digest, ed25519.as_slice())
        .map_err(|_| HybridRpcRouteError::Ed25519)?;
    mldsa65::verify(
        enrolled.public_key,
        &mldsa_digest(digest, &ed25519.0),
        &mldsa65.0,
    )?;
    Ok(())
}

fn request_digest(
    term: &TermChange,
    challenge: &B256,
    admission: u64,
) -> Result<[u8; 32], HybridRpcRouteError> {
    if challenge.is_zero() {
        return Err(HybridRpcRouteError::Challenge);
    }
    Ok(Sha256::hash(&[
        b"vera/term/rpc-route-request/v1\0",
        &term.device_digest(),
        &admission.to_be_bytes(),
        challenge.as_slice(),
    ])
    .0)
}

/// An authenticated RPC endpoint. The receiver supplies the expected term,
/// the holder's certified credential and a fresh challenge to verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridRpcRoute {
    address: SocketAddr,
    ed25519: FixedBytes<64>,
    mldsa65: FixedBytes<{ mldsa65::SIGNATURE_BYTES }>,
}

/// The endpoint was invalid or the holder did not authenticate it.
#[derive(Debug, thiserror::Error)]
pub enum HybridRpcRouteError {
    /// The endpoint is not a dialable unicast socket address.
    #[error("invalid RPC route address")]
    Address,
    /// A route challenge must be fresh and nonzero.
    #[error("invalid RPC route challenge")]
    Challenge,
    /// The device key does not match the certified holder.
    #[error("RPC route signer does not hold the term")]
    Holder,
    /// A signature is invalid or could not be created.
    #[error(transparent)]
    Signature(#[from] mldsa65::SignatureError),
    /// The classical signature failed verification.
    #[error("invalid Ed25519 RPC route signature")]
    Ed25519,
}

impl HybridRpcRoute {
    /// Sign the listener address for one challenge and one certified term.
    pub fn sign(
        change: &TermChange,
        address: SocketAddr,
        challenge: &B256,
        admission: u64,
        seed: &[u8; 32],
        key: &mldsa65::SigningKey,
        rng: &mut (impl mldsa65::TryCryptoRng + ?Sized),
    ) -> Result<Self, HybridRpcRouteError> {
        let digest = digest(change, address, challenge, admission)?;
        let (signer, ed25519) = actor::ed25519_sign_digest(seed, &digest);
        if signer != change.holder.0 {
            return Err(HybridRpcRouteError::Holder);
        }
        let mldsa65 = key.sign(&mldsa_digest(&digest, &ed25519), rng)?;
        Ok(Self {
            address,
            ed25519: FixedBytes::from(ed25519),
            mldsa65: FixedBytes::from(mldsa65),
        })
    }

    /// Return the verified endpoint. The caller must supply the current term,
    /// its holder credential and the challenge issued for this request.
    pub fn verify(
        &self,
        change: &TermChange,
        challenge: &B256,
        holder: HybridTermDevice<'_>,
    ) -> Result<SocketAddr, HybridRpcRouteError> {
        let digest = digest(change, self.address, challenge, holder.admission)?;
        let did = actor::ed25519_did(&change.holder.0).map_err(|_| HybridRpcRouteError::Ed25519)?;
        actor::verify_digest(&did, &digest, self.ed25519.as_slice())
            .map_err(|_| HybridRpcRouteError::Ed25519)?;
        mldsa65::verify(
            holder.public_key,
            &mldsa_digest(&digest, &self.ed25519.0),
            &self.mldsa65.0,
        )?;
        Ok(self.address)
    }
}

fn digest(
    change: &TermChange,
    address: SocketAddr,
    challenge: &B256,
    admission: u64,
) -> Result<[u8; 32], HybridRpcRouteError> {
    if challenge.is_zero() {
        return Err(HybridRpcRouteError::Challenge);
    }
    let ip = address.ip();
    if ip.is_unspecified()
        || ip.is_multicast()
        || ip == Ipv4Addr::BROADCAST
        || address.port() == 0
        || matches!(address, SocketAddr::V6(ip) if ip.scope_id() != 0 || ip.flowinfo() != 0)
    {
        return Err(HybridRpcRouteError::Address);
    }
    Ok(Sha256::hash(&[
        DOMAIN,
        &change.device_digest(),
        &admission.to_be_bytes(),
        challenge.as_slice(),
        address.to_string().as_bytes(),
    ])
    .0)
}

fn mldsa_digest(digest: &[u8; 32], ed25519: &[u8; 64]) -> [u8; 32] {
    Sha256::hash(&[MLDSA_DOMAIN, digest, ed25519]).0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TermCut;

    #[test]
    fn a_route_proof_binds_challenge_admission_endpoint_and_term() {
        let seed = [17; 32];
        let sk = mldsa65::SigningKey::from_seed(&[29; 32]);
        let change = TermChange {
            genesis_id: B256::repeat_byte(3),
            holder: actor::ed25519_sign_digest(&seed, &[0; 32]).0.into(),
            term: 4,
            cut: TermCut {
                height: 12,
                block: B256::repeat_byte(7),
            },
        };
        let challenge = B256::repeat_byte(31);
        let address = "127.0.0.1:13942".parse().unwrap();
        let route = HybridRpcRoute::sign(
            &change,
            address,
            &challenge,
            2,
            &seed,
            &sk,
            &mut commonware_utils::sys_rng(),
        )
        .unwrap();
        let public_key = sk.public_key();
        let holder = HybridTermDevice {
            admission: 2,
            public_key: &public_key,
        };
        assert_eq!(route.verify(&change, &challenge, holder).unwrap(), address);
        assert!(
            route
                .verify(&change, &B256::repeat_byte(32), holder)
                .is_err()
        );
        assert!(
            route
                .verify(&TermChange { term: 5, ..change }, &challenge, holder)
                .is_err()
        );
        assert!(
            route
                .verify(
                    &change,
                    &challenge,
                    HybridTermDevice {
                        admission: 3,
                        ..holder
                    }
                )
                .is_err()
        );
        let mut changed = route.clone();
        changed.address.set_port(13943);
        assert!(changed.verify(&change, &challenge, holder).is_err());
        changed = route;
        changed.mldsa65.0[0] ^= 1;
        assert!(changed.verify(&change, &challenge, holder).is_err());
    }
}
