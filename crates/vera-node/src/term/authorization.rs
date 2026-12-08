use serde::{Deserialize, Serialize};
use vera_domain::{TermCertificate, TermChange};

use super::TermRefusal;

/// The hybrid approvals and the finalized state evidence retained with them.
#[cfg(feature = "post-quantum")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridTermAuthorization {
    /// The hybrid approvals for the change.
    pub certificate: vera_domain::HybridTermCertificate,
    /// Certified credentials at the exact cut.
    pub evidence: vera_permission::HybridTermEvidence,
    /// The holder's authenticated RPC endpoint when following remotely.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc: Option<HybridFollowRoute>,
}

#[cfg(feature = "post-quantum")]
impl HybridTermAuthorization {
    /// JSON response budget for the cut evidence, device approvals and signed route.
    pub const RPC_RESPONSE_BYTES: usize = vera_permission::HYBRID_TERM_AUTHORIZATION_RESPONSE_BYTES;

    pub(crate) fn verified_recovery_rpc(
        &self,
        genesis: &alloy_primitives::B256,
        finality: &impl vera_domain::FinalityTrust,
    ) -> Result<Option<std::net::SocketAddr>, TermRefusal> {
        let holder = self
            .evidence
            .verify_holder(&self.certificate, genesis, finality)
            .map_err(|error| TermRefusal::Policy(error.to_string()))?;
        let Some(rpc) = &self.rpc else {
            return Ok(None);
        };
        rpc.statement
            .verify(
                &self.certificate.change,
                &rpc.challenge,
                vera_domain::HybridTermDevice {
                    admission: holder.admission,
                    public_key: &holder.public_key,
                },
            )
            .map(Some)
            .map_err(|error| TermRefusal::Policy(error.to_string()))
    }

    /// Verify the holder’s RPC route for the caller’s independently accepted term.
    pub fn verify_rpc_route(
        &self,
        expected: &TermChange,
        challenge: &alloy_primitives::B256,
        route: &vera_domain::HybridRpcRoute,
        finality: &impl vera_domain::FinalityTrust,
    ) -> Result<std::net::SocketAddr, TermRefusal> {
        if self.certificate.change != *expected {
            return Err(TermRefusal::Policy(
                "RPC route does not name the current term".into(),
            ));
        }
        let holder = self
            .evidence
            .verify_holder(&self.certificate, &expected.genesis_id, finality)
            .map_err(|error| TermRefusal::Policy(error.to_string()))?;
        route
            .verify(
                expected,
                challenge,
                vera_domain::HybridTermDevice {
                    admission: holder.admission,
                    public_key: &holder.public_key,
                },
            )
            .map_err(|error| TermRefusal::Policy(error.to_string()))
    }
}

/// The challenge and signed route accepted for a particular hybrid term.
#[cfg(feature = "post-quantum")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridFollowRoute {
    /// The receiver’s challenge when it selected the route.
    pub challenge: alloy_primitives::B256,
    /// The holder’s signed response.
    pub statement: vera_domain::HybridRpcRoute,
}

/// A term change and what approved it: the operator policy, or a majority
/// of the account's listed devices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Authorization {
    /// Approved by the operator policy (the account key).
    Classical(TermCertificate),
    /// Approved by a majority of the listed devices' credentials.
    #[cfg(feature = "post-quantum")]
    Hybrid(Box<HybridTermAuthorization>),
}

impl From<TermCertificate> for Authorization {
    fn from(certificate: TermCertificate) -> Self {
        Self::Classical(certificate)
    }
}

#[cfg(feature = "post-quantum")]
impl From<HybridTermAuthorization> for Authorization {
    fn from(authorization: HybridTermAuthorization) -> Self {
        Self::Hybrid(Box::new(authorization))
    }
}

impl Authorization {
    pub(crate) fn replaces_route_of(&self, previous: Option<&Self>) -> bool {
        #[cfg(feature = "post-quantum")]
        if let (Self::Hybrid(new), Some(Self::Hybrid(old))) = (self, previous) {
            return new.rpc.is_some() && new.certificate.change == old.certificate.change;
        }
        #[cfg(not(feature = "post-quantum"))]
        let _ = previous;
        false
    }

    pub(crate) fn change(&self) -> &TermChange {
        match self {
            Self::Classical(certificate) => &certificate.change,
            #[cfg(feature = "post-quantum")]
            Self::Hybrid(authorization) => &authorization.certificate.change,
        }
    }

    pub(crate) const fn classical(&self) -> Option<&TermCertificate> {
        match self {
            Self::Classical(certificate) => Some(certificate),
            #[cfg(feature = "post-quantum")]
            Self::Hybrid(_) => None,
        }
    }

    pub(crate) fn publish_term_certificate(&self, status: &vera_jsonrpc::NodeState) {
        match self {
            Self::Classical(certificate) => status.set_term_certificate(certificate.clone()),
            #[cfg(feature = "post-quantum")]
            Self::Hybrid(authorization) => {
                status.replace_hybrid_term_certificate(vera_permission::CertifiedHybridTerm {
                    certificate: authorization.certificate.clone(),
                    evidence: authorization.evidence.clone(),
                });
            }
        }
    }

    pub(crate) fn superseded(&self) -> TermRefusal {
        match self {
            Self::Classical(certificate) => TermRefusal::Superseded(Box::new(certificate.clone())),
            #[cfg(feature = "post-quantum")]
            Self::Hybrid(authorization) => {
                TermRefusal::SupersededHybrid(authorization.certificate.change.term)
            }
        }
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn verify_recovered(
        &self,
        genesis: &alloy_primitives::B256,
        finality: &impl vera_domain::FinalityTrust,
    ) -> Result<(), TermRefusal> {
        if let Self::Hybrid(authorization) = self {
            authorization.verified_recovery_rpc(genesis, finality)?;
        }
        Ok(())
    }
}
