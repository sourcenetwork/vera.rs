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

    pub(crate) fn verified_holder_transport(
        &self,
        genesis: &alloy_primitives::B256,
        finality: &impl vera_domain::FinalityTrust,
    ) -> Result<vera_client::devices::DeviceTransportKey, TermRefusal> {
        self.evidence
            .verify_holder(&self.certificate, genesis, finality)
            .map_err(|error| TermRefusal::Policy(error.to_string()))
    }

    pub(crate) fn verified_recovery_rpc(
        &self,
        genesis: &alloy_primitives::B256,
        finality: &impl vera_domain::FinalityTrust,
    ) -> Result<Option<std::net::SocketAddr>, TermRefusal> {
        let holder = self.verified_holder_transport(genesis, finality)?;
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
        let holder = self.verified_holder_transport(&expected.genesis_id, finality)?;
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

/// An account-approved term with the successor's transport proof at its cut.
#[cfg(feature = "post-quantum")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountTermAuthorization {
    /// The term change signed by the account's operators.
    pub certificate: TermCertificate,
    /// The successor's authenticated transport admission.
    pub evidence: vera_permission::HybridTermEvidence,
}

/// A term change and what approved it: the operator policy, or a majority
/// of the account's listed devices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Authorization {
    /// Approved by the operator policy (the account key).
    Classical(TermCertificate),
    /// Approved by the account, with a certified successor transport key.
    #[cfg(feature = "post-quantum")]
    Account(Box<AccountTermAuthorization>),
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

#[cfg(feature = "post-quantum")]
impl From<AccountTermAuthorization> for Authorization {
    fn from(authorization: AccountTermAuthorization) -> Self {
        Self::Account(Box::new(authorization))
    }
}

impl Authorization {
    /// A peer status carries the certificate and cut evidence. The RPC route
    /// was issued for a particular follower's challenge and is kept locally.
    pub(crate) fn for_peer(&self) -> Self {
        #[cfg(feature = "post-quantum")]
        if let Self::Hybrid(hybrid) = self {
            let mut hybrid = hybrid.clone();
            hybrid.rpc = None;
            return Self::Hybrid(hybrid);
        }
        self.clone()
    }

    pub(crate) fn replaces_route_of(&self, previous: Option<&Self>) -> bool {
        #[cfg(feature = "post-quantum")]
        if let (Self::Hybrid(new), Some(Self::Hybrid(old))) = (self, previous) {
            return new.rpc.is_some() && new.certificate.change == old.certificate.change;
        }
        #[cfg(not(feature = "post-quantum"))]
        let _ = previous;
        false
    }

    /// The deployment, successor and certified cut this authorization names.
    pub fn change(&self) -> &TermChange {
        match self {
            Self::Classical(certificate) => &certificate.change,
            #[cfg(feature = "post-quantum")]
            Self::Account(account) => &account.certificate.change,
            #[cfg(feature = "post-quantum")]
            Self::Hybrid(authorization) => &authorization.certificate.change,
        }
    }

    pub(crate) const fn classical(&self) -> Option<&TermCertificate> {
        match self {
            Self::Classical(certificate) => Some(certificate),
            #[cfg(feature = "post-quantum")]
            Self::Account(account) => Some(&account.certificate),
            #[cfg(feature = "post-quantum")]
            Self::Hybrid(_) => None,
        }
    }

    pub(crate) fn publish_term_certificate(&self, status: &vera_jsonrpc::NodeState) {
        match self {
            Self::Classical(certificate) => status.set_term_certificate(certificate.clone()),
            #[cfg(feature = "post-quantum")]
            Self::Account(account) => status.set_term_certificate(account.certificate.clone()),
            #[cfg(feature = "post-quantum")]
            Self::Hybrid(authorization) => {
                status.replace_hybrid_term_certificate(vera_permission::CertifiedHybridTerm {
                    certificate: authorization.certificate.clone(),
                    evidence: authorization.evidence.clone(),
                });
            }
        }
    }

    /// Report the accepted successor when a host is displaced during startup.
    /// Pass the complete authorization to a running node's follow operation.
    #[must_use]
    pub fn superseded(&self) -> TermRefusal {
        match self {
            Self::Classical(certificate) => TermRefusal::Superseded(Box::new(certificate.clone())),
            #[cfg(feature = "post-quantum")]
            Self::Account(account) => {
                TermRefusal::Superseded(Box::new(account.certificate.clone()))
            }
            #[cfg(feature = "post-quantum")]
            Self::Hybrid(authorization) => {
                TermRefusal::SupersededHybrid(Box::new(authorization.certificate.change))
            }
        }
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn verify_recovered(
        &self,
        genesis: &alloy_primitives::B256,
        finality: &impl vera_domain::FinalityTrust,
    ) -> Result<(), TermRefusal> {
        match self {
            Self::Classical(_) => {}
            Self::Account(_) => {
                self.verified_holder_transport(genesis, finality)?;
            }
            Self::Hybrid(authorization) => {
                authorization.verified_recovery_rpc(genesis, finality)?;
            }
        }
        Ok(())
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn verified_holder_transport(
        &self,
        genesis: &alloy_primitives::B256,
        finality: &impl vera_domain::FinalityTrust,
    ) -> Result<Option<vera_client::devices::DeviceTransportKey>, TermRefusal> {
        match self {
            Self::Classical(_) => Ok(None),
            Self::Account(account) => {
                if account.certificate.approvals.is_empty()
                    || !account.certificate.devices.is_empty()
                {
                    return Err(TermRefusal::Policy(
                        "transport proof requires an account-authorized term".into(),
                    ));
                }
                account
                    .evidence
                    .verify_account_holder_transport(&account.certificate.change, genesis, finality)
                    .map(Some)
                    .map_err(|error| TermRefusal::Policy(error.to_string()))
            }
            Self::Hybrid(authorization) => authorization
                .verified_holder_transport(genesis, finality)
                .map(Some),
        }
    }
}

/// A wire-only fixture; its signatures and proofs are deliberately empty.
#[cfg(all(test, feature = "post-quantum"))]
pub(super) fn hybrid_fixture(change: TermChange) -> Authorization {
    use alloy_primitives::{B256, Bytes};
    HybridTermAuthorization {
        certificate: vera_domain::HybridTermCertificate {
            change,
            devices: vec![vera_domain::HybridDeviceApproval {
                device: change.holder,
                admission: 1,
                ed25519: alloy_primitives::FixedBytes::ZERO,
                mldsa65: alloy_primitives::FixedBytes::ZERO,
            }],
        },
        evidence: vera_permission::HybridTermEvidence {
            revision: vera_domain::LightBlock {
                block_hash: String::new(),
                parent_hash: String::new(),
                height: change.cut.height,
                timestamp: 0,
                module_state_root: String::new(),
                epoch: 0,
                view: 0,
                parent_view: 0,
                block: String::new(),
                descendants: Vec::new(),
                finalization: String::new(),
                epoch_material: String::new(),
            },
            credentials: Vec::new(),
            devices: vera_permission::PrefixProof {
                module: vera_domain::ModuleId::Vera,
                prefix: Bytes::new(),
                roots: [B256::ZERO; 4],
                proof: Bytes::new(),
            },
        },
        rpc: None,
    }
    .into()
}
