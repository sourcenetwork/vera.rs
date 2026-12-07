//! One verified endpoint shared by submission and evidence clients.

use std::sync::Arc;

use alloy_primitives::B256;
use parking_lot::RwLock;
use rand::RngCore as _;
use vera_domain::{
    FinalityTrust, HybridRpcRoute, HybridTermCertificate, HybridTermDevice, TermChange,
};
use vera_permission::HybridTermEvidence;

use crate::ClientError;

/// An RPC endpoint whose replacement requires proof from the certified term holder.
#[derive(Clone, Debug)]
pub struct HybridRpcEndpoint(Arc<RwLock<State>>);

#[derive(Debug)]
struct State {
    genesis: B256,
    url: reqwest::Url,
    term: Option<TermChange>,
    challenge: Option<B256>,
}

impl HybridRpcEndpoint {
    /// Use the endpoint selected by the host when it opened the deployment.
    pub fn new(url: &str, genesis: B256) -> Result<Self, ClientError> {
        let url = reqwest::Url::parse(url)
            .ok()
            .filter(|url| {
                matches!(url.scheme(), "http" | "https")
                    && url.has_host()
                    && url.username().is_empty()
                    && url.password().is_none()
            })
            .ok_or(ClientError::InvalidResponse("invalid initial RPC endpoint"))?;
        Ok(Self(Arc::new(RwLock::new(State {
            genesis,
            url,
            term: None,
            challenge: None,
        }))))
    }

    /// Resolve a request to the currently installed URL.
    #[must_use]
    pub fn url(&self) -> reqwest::Url {
        self.0.read().url.clone()
    }

    /// Create a one-use challenge. This supersedes any previous challenge.
    pub fn challenge(&self) -> Result<B256, ClientError> {
        let mut challenge = B256::ZERO;
        rand::rngs::OsRng
            .try_fill_bytes(challenge.as_mut_slice())
            .map_err(|error| ClientError::Signing(error.to_string()))?;
        if challenge.is_zero() {
            return Err(ClientError::Signing("invalid RPC route challenge".into()));
        }
        self.0.write().challenge = Some(challenge);
        Ok(challenge)
    }

    /// Verify and install an endpoint for the term the caller has accepted.
    /// The request keeps the previous scheme and URL path.
    pub fn install(
        &self,
        expected: &TermChange,
        certificate: &HybridTermCertificate,
        evidence: &HybridTermEvidence,
        route: &HybridRpcRoute,
        finality: &impl FinalityTrust,
    ) -> Result<(), ClientError> {
        if certificate.change != *expected {
            return Err(ClientError::InvalidResponse(
                "RPC route does not match the accepted term",
            ));
        }
        let current = self.0.read();
        if expected.genesis_id != current.genesis {
            return Err(ClientError::InvalidResponse(
                "RPC route names another deployment",
            ));
        }
        let challenge = current.challenge.ok_or(ClientError::InvalidResponse(
            "no outstanding RPC route challenge",
        ))?;
        drop(current);
        let holder = evidence
            .verify_holder(certificate, &expected.genesis_id, finality)
            .map_err(|error| match error {
                vera_permission::HybridTermProofError::Evidence(error) => {
                    ClientError::Permission(error)
                }
                vera_permission::HybridTermProofError::Certificate(error) => {
                    ClientError::Term(error)
                }
            })?;
        let address = route
            .verify(
                expected,
                &challenge,
                HybridTermDevice {
                    admission: holder.admission,
                    public_key: &holder.public_key,
                },
            )
            .map_err(|_| ClientError::InvalidResponse("RPC route signature did not verify"))?;
        let mut state = self.0.write();
        if state.challenge != Some(challenge) {
            return Err(ClientError::InvalidResponse(
                "RPC route challenge has been superseded",
            ));
        }
        if state.term.as_ref().is_some_and(|term| {
            expected.genesis_id != term.genesis_id
                || expected.term < term.term
                || (expected.term == term.term && expected != term)
        }) {
            return Err(ClientError::InvalidResponse(
                "RPC route would regress the accepted term",
            ));
        }
        state.url = hybrid_rpc_url(state.url.clone(), address)?;
        state.term = Some(*expected);
        state.challenge = None;
        Ok(())
    }
}

/// Replace the socket in a host-configured RPC URL while preserving its scheme and path.
pub fn hybrid_rpc_url(
    mut url: reqwest::Url,
    address: std::net::SocketAddr,
) -> Result<reqwest::Url, ClientError> {
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(ClientError::InvalidResponse(
            "unsupported certified RPC URL",
        ));
    }
    url.set_ip_host(address.ip())
        .map_err(|_| ClientError::InvalidResponse("invalid certified RPC host"))?;
    url.set_port(Some(address.port()))
        .map_err(|_| ClientError::InvalidResponse("invalid certified RPC port"))?;
    Ok(url)
}
