//! Policy creation by native request, returning the created policy's id.

use std::time::Duration;

use alloy_primitives::{B256, Log, keccak256};
use alloy_sol_types::{SolCall, SolEvent};
use vera_domain::FinalityTrust;
use vera_modules::acp::abi::IAcp;

use crate::bls_signer::BlsSigner;
use crate::client::{ACP_ADDRESS, VeraClient, parse_policy_id};
use crate::error::ClientError;
use crate::types::TransactionReceipt;
use crate::{CertifiedReceipt, PolicyMarshalingType, PolicyNonce, predict_policy_id};

/// A created policy and the receipt of the request that created it.
#[derive(Clone, Debug)]
pub struct CreatedPolicy {
    /// The policy's id, as the receipt's `PolicyCreated` event reports it.
    pub policy_id: B256,
    /// The node's unproven execution result.
    pub receipt: TransactionReceipt,
}

/// A created policy and the certified receipt of the request that created it.
#[derive(Clone, Debug)]
pub struct CertifiedPolicy {
    /// The policy's id, as the certified `PolicyCreated` event reports it.
    pub policy_id: B256,
    /// The certified receipt.
    pub receipt: CertifiedReceipt,
}

/// A request creating `policy` and the id it must create, when the policy
/// compiles here: one that does not is still submitted, so the node's refusal
/// names why.
struct Creation {
    calldata: Vec<u8>,
    expected: Option<(B256, B256)>,
}

impl Creation {
    fn new(
        signer: &BlsSigner,
        policy: &str,
        marshal_type: PolicyMarshalingType,
        nonce: PolicyNonce,
    ) -> Result<Self, ClientError> {
        let expected = match predict_policy_id(policy, marshal_type, &nonce, signer.did()) {
            Ok(id) => Some((parse_policy_id(&id)?, keccak256(id.as_bytes()))),
            Err(_) => None,
        };
        let calldata = IAcp::createPolicyCall {
            policy: policy.as_bytes().to_vec().into(),
            marshalType: marshal_type.code(),
            nonce: nonce.0.into(),
        }
        .abi_encode();
        Ok(Self { calldata, expected })
    }

    /// The policy id, once `logs` report its creation.
    fn reported<'a>(
        &self,
        mut logs: impl Iterator<Item = (&'a alloy_primitives::Address, &'a [B256])>,
    ) -> Result<B256, ClientError> {
        let (policy_id, event_topic) = self.expected.ok_or(ClientError::InvalidResponse(
            "node created a policy that does not compile here",
        ))?;
        let expected = [IAcp::PolicyCreated::SIGNATURE_HASH, event_topic];
        logs.any(|(address, topics)| *address == ACP_ADDRESS && topics == expected)
            .then_some(policy_id)
            .ok_or(ClientError::PolicyIdMismatch(policy_id))
    }
}

impl VeraClient {
    /// Create an ACP policy by native request and return its id.
    ///
    /// The id is computed from the policy, `nonce` and the signer before the
    /// request is signed, and returned only once the receipt's
    /// `PolicyCreated` event reports it. A policy that does not compile is
    /// still submitted, so its refusal is the node's
    /// ([`ClientError::Refused`]). The receipt is the node's unproven
    /// answer; [`Self::native_create_policy_certified`] verifies it.
    pub async fn native_create_policy(
        &self,
        signer: &BlsSigner,
        policy: &str,
        marshal_type: PolicyMarshalingType,
        nonce: PolicyNonce,
    ) -> Result<CreatedPolicy, ClientError> {
        let creation = Creation::new(signer, policy, marshal_type, nonce)?;
        let receipt = self
            .send_native_precompile_tx(signer, ACP_ADDRESS, creation.calldata.clone().into())
            .await?;
        let policy_id = creation.reported(
            receipt
                .logs
                .iter()
                .map(|log| (&log.address, log.topics.as_slice())),
        )?;
        Ok(CreatedPolicy { policy_id, receipt })
    }

    /// Create an ACP policy as [`Self::native_create_policy`] does and return
    /// once its receipt is certified under `trusted`, within `budget`.
    ///
    /// Errors are those of [`Self::wait_for_certified_receipt`]; the id is
    /// returned only once the certified `PolicyCreated` event reports it.
    pub async fn native_create_policy_certified(
        &self,
        signer: &BlsSigner,
        policy: &str,
        marshal_type: PolicyMarshalingType,
        nonce: PolicyNonce,
        trusted: &(impl FinalityTrust + Sync),
        budget: Duration,
    ) -> Result<CertifiedPolicy, ClientError> {
        let creation = Creation::new(signer, policy, marshal_type, nonce)?;
        let receipt = self
            .send_native_certified(
                signer,
                ACP_ADDRESS,
                creation.calldata.clone().into(),
                trusted,
                budget,
            )
            .await?;
        let policy_id = creation.reported(
            receipt
                .receipt
                .logs
                .iter()
                .map(|log: &Log| (&log.address, log.topics())),
        )?;
        Ok(CertifiedPolicy { policy_id, receipt })
    }
}
