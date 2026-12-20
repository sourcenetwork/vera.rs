//! Authenticated RPC routes between devices under a device-approved term.

use crate::{DiscardedSubmission, TermRefusal};

use super::{EmbedError, EmbeddedNode};

/// The RPC endpoint a switch rebinds to the new holder's listener.
#[cfg(feature = "post-quantum")]
pub(super) type Route = vera_client::HybridRpcEndpoint;

/// No route exists without the `post-quantum` feature.
#[cfg(not(feature = "post-quantum"))]
pub(super) type Route = std::convert::Infallible;

#[cfg(feature = "post-quantum")]
impl EmbeddedNode {
    /// As [`Self::take_over`], then authenticate this device's listener to
    /// the host's shared clients through `endpoint`.
    pub async fn take_over_routed(
        &mut self,
        authorization: crate::HybridTermAuthorization,
        endpoint: vera_client::HybridRpcEndpoint,
    ) -> Result<(), EmbedError> {
        self.running()?;
        if self.rpc_addr().is_none() {
            return Err(
                TermRefusal::Policy("the active device needs an RPC listener".into()).into(),
            );
        }
        self.take_over_to(authorization.into(), Some(endpoint))
            .await
    }

    /// As [`Self::follow`], then move the host's shared clients to the
    /// holder's listener if `authorization` carries a signed route. A
    /// missing route must not prevent following an accepted term.
    pub async fn follow_routed(
        &mut self,
        authorization: crate::HybridTermAuthorization,
        endpoint: vera_client::HybridRpcEndpoint,
    ) -> Result<Vec<DiscardedSubmission>, EmbedError> {
        self.running()?;
        let change = &authorization.certificate.change;
        authorization
            .rpc
            .as_ref()
            .map_or_else(
                || endpoint.check_term(change),
                |rpc| endpoint.claim_for(change, &rpc.challenge),
            )
            .map_err(|error| TermRefusal::Policy(error.to_string()))?;
        self.follow_to(authorization.into(), Some(endpoint)).await
    }

    /// Rebind host clients to the authenticated route for the local term.
    pub async fn restore_hybrid_rpc(
        &self,
        endpoint: vera_client::HybridRpcEndpoint,
    ) -> Result<(), EmbedError> {
        self.running()?;
        Ok(self
            .node
            .term
            .restore_rpc_route(endpoint, self.rpc_addr())
            .await?)
    }

    /// Authenticate the current listener for another device's fresh challenge.
    pub async fn announce_hybrid_rpc(
        &self,
        challenge: alloy_primitives::B256,
    ) -> Result<vera_domain::HybridRpcRoute, EmbedError> {
        self.running()?;
        let address = self.listener()?;
        Ok(self.node.term.rpc_route(address, challenge, None).await?)
    }

    /// Answer a route request only from a device with an active hybrid credential.
    pub async fn answer_hybrid_rpc(
        &self,
        request: vera_domain::HybridRpcRequest,
    ) -> Result<vera_domain::HybridRpcRoute, EmbedError> {
        self.running()?;
        let address = self.listener()?;
        Ok(self
            .node
            .term
            .rpc_route(address, request.challenge, Some(Box::new(request)))
            .await?)
    }

    /// Answer an enrolled device with a newer term and a challenge-bound listener.
    pub async fn discover_hybrid_term(
        &self,
        query: vera_domain::HybridTermQuery,
    ) -> Result<crate::HybridTermAuthorization, EmbedError> {
        self.running()?;
        let address = self.listener()?;
        Ok(self.node.term.discover_hybrid_term(address, query).await?)
    }

    /// The newest accepted hybrid term and the evidence retained with it.
    #[must_use]
    pub fn hybrid_term_authorization(&self) -> Option<crate::HybridTermAuthorization> {
        self.node.term.hybrid_authorization()
    }

    fn listener(&self) -> Result<std::net::SocketAddr, TermRefusal> {
        self.rpc_addr()
            .ok_or_else(|| TermRefusal::Policy("the active device has no RPC listener".into()))
    }
}
