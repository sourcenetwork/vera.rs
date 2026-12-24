//! Durable command encoding and certified reads for the ZK ticket-authorization side-record.

use alloy_primitives::Bytes;
use alloy_sol_types::SolCall as _;
use vera_domain::ConsensusPublicKey;
use vera_modules::vera::abi::IVera;
use vera_modules::vera::objects::{MAX_OBJECT_RECORD_BYTES, MAX_OBJECT_REQUEST_BYTES};
pub use vera_modules::vera::objects::{
    RetireZkTicketAuthRequest, SetZkTicketAuthRequest, ZkTicketAuthPayload, ZkTicketAuthRecord,
};

use crate::{ClientError, ModuleId, RECORD_PROOF_BYTES, VeraClient};

/// Encode a delegated install-or-update for durable worker submission.
pub fn encode_set_zk_ticket_auth(
    request: &SetZkTicketAuthRequest,
    token: &str,
) -> Result<Bytes, ClientError> {
    Ok(IVera::setZkTicketAuthCall {
        request: request_bytes(request)?,
        bearerToken: token.into(),
    }
    .abi_encode()
    .into())
}

/// Encode a delegated delete for durable worker submission.
pub fn encode_retire_zk_ticket_auth(
    request: &RetireZkTicketAuthRequest,
    token: &str,
) -> Result<Bytes, ClientError> {
    Ok(IVera::retireZkTicketAuthCall {
        request: request_bytes(request)?,
        bearerToken: token.into(),
    }
    .abi_encode()
    .into())
}

fn request_bytes(request: &impl serde::Serialize) -> Result<Bytes, ClientError> {
    let bytes = serde_json::to_vec(request)?;
    if bytes.len() > MAX_OBJECT_REQUEST_BYTES {
        return Err(ClientError::Signing(
            "zk ticket auth request exceeds byte limit".into(),
        ));
    }
    Ok(bytes.into())
}

/// A certified ZK ticket-authorization side-record, or certified absence.
#[derive(Clone, Debug)]
pub struct ZkTicketAuthRead {
    /// Finalized revision covering this read.
    pub revision: u64,
    /// Finalized revision's Unix timestamp.
    pub timestamp: u64,
    /// Authenticated record, when present.
    pub record: Option<ZkTicketAuthRecord>,
}

impl VeraClient {
    /// Read the ZK ticket-authorization side-record for `object_id` against
    /// caller-provisioned consensus trust.
    pub async fn read_zk_ticket_auth(
        &self,
        object_id: &str,
        minimum: u64,
        trusted: &ConsensusPublicKey,
    ) -> Result<ZkTicketAuthRead, ClientError> {
        self.read_zk_ticket_auth_with_trust(object_id, minimum, &self.established(trusted))
            .await
    }

    /// Verify this record under the caller's deployment finality policy.
    pub async fn read_zk_ticket_auth_with_trust(
        &self,
        object_id: &str,
        minimum: u64,
        trusted: &(impl vera_domain::FinalityTrust + Sync),
    ) -> Result<ZkTicketAuthRead, ClientError> {
        let key = vera_modules::vera::objects::zk_ticket_auth_key(object_id);
        let response = self
            .read_current_record_with_trust(
                ModuleId::Vera,
                &key,
                minimum,
                trusted,
                RECORD_PROOF_BYTES,
            )
            .await?;
        let record = response
            .record
            .value
            .map(|bytes| {
                if bytes.len() > MAX_OBJECT_RECORD_BYTES {
                    return Err(ClientError::InvalidResponse(
                        "zk ticket auth record exceeds byte limit",
                    ));
                }
                let record: ZkTicketAuthRecord = serde_json::from_slice(&bytes)?;
                if record.object_id != object_id {
                    return Err(ClientError::InvalidResponse(
                        "invalid zk ticket auth record",
                    ));
                }
                Ok::<_, ClientError>(record)
            })
            .transpose()?;
        Ok(ZkTicketAuthRead {
            revision: response.revision.height,
            timestamp: response.revision.timestamp,
            record,
        })
    }
}
