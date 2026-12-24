//! One verified endpoint shared by submission and evidence clients.

use std::sync::Arc;

use alloy_primitives::B256;
use parking_lot::RwLock;
use rand::TryRng as _;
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
    devices: Option<crate::devices::DeviceList>,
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
            devices: None,
            challenge: None,
        }))))
    }

    pub(crate) fn observe_devices(&self, devices: &crate::devices::DeviceList) {
        let mut state = self.0.write();
        if state.devices.as_ref().is_none_or(|previous| {
            (devices.term, devices.revision) >= (previous.term, previous.revision)
        }) {
            state.devices = Some(devices.clone());
        }
    }

    /// Resolve a request to the currently installed URL.
    #[must_use]
    pub fn url(&self) -> reqwest::Url {
        self.0.read().url.clone()
    }

    /// Create a one-use challenge. This supersedes any previous challenge.
    pub fn challenge(&self) -> Result<B256, ClientError> {
        let mut challenge = B256::ZERO;
        rand::rngs::SysRng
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
    pub async fn install(
        &self,
        expected: &TermChange,
        certificate: &HybridTermCertificate,
        evidence: &HybridTermEvidence,
        route: &HybridRpcRoute,
        finality: &(impl FinalityTrust + Sync),
    ) -> Result<(), ClientError> {
        if certificate.change != *expected {
            return Err(ClientError::InvalidResponse(
                "RPC route does not match the accepted term",
            ));
        }
        let (challenge, url, minimum) = {
            let current = self.0.read();
            current.verify_term(expected)?;
            let challenge = current.challenge.ok_or(ClientError::InvalidResponse(
                "no outstanding RPC route challenge",
            ))?;
            let mut minimum = expected.cut.height;
            if let Some(devices) = current
                .devices
                .as_ref()
                .filter(|devices| devices.revision >= expected.cut.height)
            {
                vera_permission::judge_hybrid_term_devices(
                    certificate,
                    &devices.devices,
                    devices.term,
                )?;
                minimum = minimum.max(devices.revision);
            }
            (challenge, current.url.clone(), minimum)
        };
        let address = route_address(expected, certificate, evidence, route, &challenge, finality)?;
        let url = hybrid_rpc_url(url, address)?;
        let devices = crate::VeraClient::new_direct(url.as_str())?
            .read_devices_with_trust(minimum, finality)
            .await?;
        vera_permission::judge_hybrid_term_devices(certificate, &devices.devices, devices.term)?;
        let mut state = self.0.write();
        if state.challenge != Some(challenge) {
            return Err(ClientError::InvalidResponse(
                "RPC route challenge has been superseded",
            ));
        }
        if let Some(current) = state
            .devices
            .as_ref()
            .filter(|current| current.revision >= expected.cut.height)
        {
            vera_permission::judge_hybrid_term_devices(
                certificate,
                &current.devices,
                current.term,
            )?;
        }
        state.replace(expected, address)?;
        if state.devices.as_ref().is_none_or(|previous| {
            (devices.term, devices.revision) >= (previous.term, previous.revision)
        }) {
            state.devices = Some(devices);
        }
        state.challenge = None;
        Ok(())
    }

    /// Consume the outstanding challenge before handing a route to the term switch.
    pub fn claim(&self, challenge: &B256) -> Result<(), ClientError> {
        let mut state = self.0.write();
        if state.challenge.as_ref() != Some(challenge) {
            return Err(ClientError::InvalidResponse(
                "RPC route challenge is not outstanding",
            ));
        }
        state.challenge = None;
        Ok(())
    }

    /// Claim a challenge while checking the deployment and accepted term floor.
    /// The endpoint URL is left as it was until the caller durably accepts the route.
    pub fn claim_for(&self, expected: &TermChange, challenge: &B256) -> Result<(), ClientError> {
        let mut state = self.0.write();
        state.verify_term(expected)?;
        if state.challenge.as_ref() != Some(challenge) {
            return Err(ClientError::InvalidResponse(
                "RPC route challenge is not outstanding",
            ));
        }
        state.challenge = None;
        Ok(())
    }

    /// Check a locally accepted term before switching without an RPC route.
    pub fn check_term(&self, expected: &TermChange) -> Result<(), ClientError> {
        self.0.read().verify_term(expected)
    }

    /// Advance the term floor from the local term journal, leaving the URL
    /// in place until a route for this term is authenticated.
    pub fn hold_term(&self, expected: &TermChange) -> Result<(), ClientError> {
        let mut state = self.0.write();
        state.verify_term(expected)?;
        state.term = Some(*expected);
        state.challenge = None;
        Ok(())
    }

    /// Restore a route already accepted by the local term journal.
    ///
    /// The caller supplies the locally accepted term and its persisted challenge.
    /// Use [Self::install] for an unsolicited network response.
    pub fn restore(
        &self,
        expected: &TermChange,
        certificate: &HybridTermCertificate,
        evidence: &HybridTermEvidence,
        route: &HybridRpcRoute,
        challenge: &B256,
        finality: &impl FinalityTrust,
    ) -> Result<(), ClientError> {
        let address = route_address(expected, certificate, evidence, route, challenge, finality)?;
        self.0.write().replace(expected, address)
    }
}

impl State {
    fn replace(
        &mut self,
        expected: &TermChange,
        address: std::net::SocketAddr,
    ) -> Result<(), ClientError> {
        self.verify_term(expected)?;
        self.url = hybrid_rpc_url(self.url.clone(), address)?;
        self.term = Some(*expected);
        Ok(())
    }

    fn verify_term(&self, expected: &TermChange) -> Result<(), ClientError> {
        if expected.genesis_id != self.genesis {
            return Err(ClientError::InvalidResponse(
                "RPC route names another deployment",
            ));
        }
        if self.term.as_ref().is_some_and(|term| {
            expected.genesis_id != term.genesis_id
                || !expected.cut.is_at_or_after(&term.cut)
                || expected.term < term.term
                || (expected.term == term.term && expected != term)
        }) {
            return Err(ClientError::InvalidResponse(
                "RPC route would regress the accepted term",
            ));
        }
        Ok(())
    }
}

fn route_address(
    expected: &TermChange,
    certificate: &HybridTermCertificate,
    evidence: &HybridTermEvidence,
    route: &HybridRpcRoute,
    challenge: &B256,
    finality: &impl FinalityTrust,
) -> Result<std::net::SocketAddr, ClientError> {
    if certificate.change != *expected {
        return Err(ClientError::InvalidResponse(
            "RPC route does not match the accepted term",
        ));
    }
    let holder = evidence
        .verify_holder(certificate, &expected.genesis_id, finality)
        .map_err(|error| match error {
            vera_permission::HybridTermProofError::Evidence(error) => {
                ClientError::Permission(error)
            }
            vera_permission::HybridTermProofError::Certificate(error) => ClientError::Term(error),
        })?;
    route
        .verify(
            expected,
            challenge,
            HybridTermDevice {
                admission: holder.admission,
                public_key: &holder.public_key,
            },
        )
        .map_err(|_| ClientError::InvalidResponse("RPC route signature did not verify"))
}

/// HTTPS names retain their TLS identity and use the certified port. Literal
/// HTTPS addresses require a certificate covering the new IP address.
pub fn hybrid_rpc_url(
    mut url: reqwest::Url,
    address: std::net::SocketAddr,
) -> Result<reqwest::Url, ClientError> {
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || address.port() == 0
        || address.ip().is_unspecified()
        || address.ip().is_multicast()
    {
        return Err(ClientError::InvalidResponse(
            "unsupported certified RPC URL",
        ));
    }
    if url.scheme() != "https" || url.domain().is_none() {
        url.set_ip_host(address.ip())
            .map_err(|_| ClientError::InvalidResponse("invalid certified RPC host"))?;
    }
    url.set_port(Some(address.port()))
        .map_err(|_| ClientError::InvalidResponse("invalid certified RPC port"))?;
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_preserves_tls_name_and_replaces_literal_sockets() {
        let address = "192.0.2.2:8443".parse().unwrap();
        for (host, expected) in [("node.example", "node.example"), ("192.0.2.1", "192.0.2.2")] {
            let url = reqwest::Url::parse(&format!("https://{host}/rpc")).unwrap();
            assert_eq!(
                hybrid_rpc_url(url, address).unwrap().as_str(),
                format!("https://{expected}:8443/rpc")
            );
        }
    }

    #[test]
    fn following_without_a_route_advances_the_term_floor() {
        let genesis = B256::repeat_byte(1);
        let endpoint = HybridRpcEndpoint::new("http://127.0.0.1:1234", genesis).unwrap();
        let change = TermChange {
            genesis_id: genesis,
            term: 2,
            holder: B256::repeat_byte(2),
            cut: vera_domain::TermCut {
                height: 10,
                block: B256::repeat_byte(3),
            },
        };
        let previous_url = endpoint.url();
        let challenge = endpoint.challenge().unwrap();
        endpoint.check_term(&change).unwrap();
        endpoint.hold_term(&change).unwrap();
        assert_eq!(endpoint.url(), previous_url);
        assert!(endpoint.claim_for(&change, &challenge).is_err());
        assert!(
            endpoint
                .check_term(&TermChange { term: 1, ..change })
                .is_err()
        );
    }
}
