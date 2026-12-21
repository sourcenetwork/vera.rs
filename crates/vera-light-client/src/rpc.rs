//! Bounded JSON-RPC transport for proof and finalized-revision responses.

use alloy_primitives::B256;
use eyre::WrapErr;
use serde::de::DeserializeOwned;

#[cfg(not(target_arch = "wasm32"))]
use crate::transport::HttpWsTransport;
use crate::transport::{AcpTransport, TransportError};
use crate::types::{LightBlock, ModuleId, ReceiptResponse};

/// Maximum light-block response, including hex-encoded block and consensus material.
pub use vera_domain::LIGHT_BLOCK_RESPONSE_BYTES;
/// Maximum receipt response, including finalization and every receipt of the revision.
pub use vera_domain::RECEIPT_RESPONSE_BYTES;
/// Maximum current permission response, including finalization and the RPC envelope.
pub use vera_permission::PERMISSION_RESPONSE_BYTES;
/// Maximum native record response, including finalization and the RPC envelope.
pub use vera_permission::RECORD_RESPONSE_BYTES;

/// Fetch current record evidence paired with its finalized revision.
#[cfg(not(target_arch = "wasm32"))]
pub async fn get_current_record_proof(
    client: &reqwest::Client,
    rpc_url: &str,
    module: ModuleId,
    key: &[u8],
    minimum_height: u64,
) -> eyre::Result<vera_permission::RecordResponse> {
    record_proof(&http(client, rpc_url), module, key, minimum_height).await
}

/// Fetch complete current prefix evidence paired with its finalized revision.
#[cfg(not(target_arch = "wasm32"))]
pub async fn get_current_prefix_proof(
    client: &reqwest::Client,
    rpc_url: &str,
    module: ModuleId,
    prefix: &[u8],
    minimum_height: u64,
) -> eyre::Result<vera_permission::PrefixResponse> {
    prefix_proof(&http(client, rpc_url), module, prefix, minimum_height).await
}

/// Fetch policy liveness and complete relationship evidence at the same finalized revision.
#[cfg(not(target_arch = "wasm32"))]
pub async fn get_current_policy_prefix_proof(
    client: &reqwest::Client,
    rpc_url: &str,
    policy: &str,
    prefix: &[u8],
    minimum_height: u64,
) -> eyre::Result<vera_permission::PolicyPrefixResponse> {
    policy_prefix_proof(&http(client, rpc_url), policy, prefix, minimum_height).await
}

/// Fetch a finalized block and its certificate.
#[cfg(not(target_arch = "wasm32"))]
pub async fn get_light_block(
    client: &reqwest::Client,
    rpc_url: &str,
    height: u64,
) -> eyre::Result<LightBlock> {
    light_block(&http(client, rpc_url), height).await
}

/// Fetch current permission evidence paired with its finalized revision.
#[cfg(not(target_arch = "wasm32"))]
pub async fn get_current_permission_proof(
    client: &reqwest::Client,
    rpc_url: &str,
    policy: &str,
    access: &vera_permission::AccessRequest,
    minimum_height: u64,
) -> eyre::Result<vera_permission::PermissionResponse> {
    permission_proof(&http(client, rpc_url), policy, access, minimum_height).await
}

/// Fetch the finalized revision and complete receipts holding a submission, if the node has them.
#[cfg(not(target_arch = "wasm32"))]
pub async fn get_receipt_proof(
    client: &reqwest::Client,
    rpc_url: &str,
    submission: B256,
) -> eyre::Result<Option<ReceiptResponse>> {
    receipt_proof(&http(client, rpc_url), submission).await
}

/// Maximum term certificate response: one approval for each of the most operators a policy holds.
pub const TERM_CERTIFICATE_RESPONSE_BYTES: usize = 32 << 10;

pub(crate) async fn term_certificate(
    transport: &dyn AcpTransport,
) -> eyre::Result<Option<vera_domain::TermCertificate>> {
    fetch(
        transport,
        "vera_getTermCertificate",
        serde_json::json!([]),
        TERM_CERTIFICATE_RESPONSE_BYTES,
    )
    .await
}

#[cfg(feature = "post-quantum")]
pub(crate) async fn hybrid_term_certificate(
    transport: &dyn AcpTransport,
) -> eyre::Result<Option<vera_permission::CertifiedHybridTerm>> {
    fetch(
        transport,
        "vera_getHybridTermCertificate",
        serde_json::json!([]),
        vera_permission::HYBRID_TERM_CERTIFICATE_RESPONSE_BYTES,
    )
    .await
}

pub(crate) fn is_method_not_found(error: &eyre::Report) -> bool {
    matches!(
        error.downcast_ref::<TransportError>(),
        Some(TransportError::Rpc { code: -32601, .. })
    )
}

pub(crate) async fn receipt_proof(
    transport: &dyn AcpTransport,
    submission: B256,
) -> eyre::Result<Option<ReceiptResponse>> {
    fetch(
        transport,
        "vera_getReceiptProof",
        serde_json::json!([submission]),
        RECEIPT_RESPONSE_BYTES,
    )
    .await
}

pub(crate) async fn record_proof(
    transport: &dyn AcpTransport,
    module: ModuleId,
    key: &[u8],
    minimum_height: u64,
) -> eyre::Result<vera_permission::RecordResponse> {
    fetch(
        transport,
        "vera_getCurrentRecordProof",
        serde_json::json!([module, format!("0x{}", hex::encode(key)), minimum_height]),
        RECORD_RESPONSE_BYTES,
    )
    .await
}

pub(crate) async fn term_evidence(
    transport: &dyn AcpTransport,
    cut: vera_domain::TermCut,
) -> eyre::Result<(
    vera_permission::RecordResponse,
    vera_permission::PrefixResponse,
)> {
    fetch(
        transport,
        "vera_getTermEvidence",
        serde_json::json!([cut]),
        vera_permission::TERM_EVIDENCE_RESPONSE_BYTES,
    )
    .await
    .map(vera_permission::TermEvidence::into_responses)
}

pub(crate) async fn prefix_proof(
    transport: &dyn AcpTransport,
    module: ModuleId,
    prefix: &[u8],
    minimum_height: u64,
) -> eyre::Result<vera_permission::PrefixResponse> {
    fetch(
        transport,
        "vera_getCurrentPrefixProof",
        serde_json::json!([module, format!("0x{}", hex::encode(prefix)), minimum_height]),
        RECORD_RESPONSE_BYTES,
    )
    .await
}

pub(crate) async fn policy_prefix_proof(
    transport: &dyn AcpTransport,
    policy: &str,
    prefix: &[u8],
    minimum_height: u64,
) -> eyre::Result<vera_permission::PolicyPrefixResponse> {
    vera_permission::validate_policy_prefix(policy, prefix)?;
    fetch(
        transport,
        "vera_getCurrentPolicyPrefixProof",
        serde_json::json!([policy, format!("0x{}", hex::encode(prefix)), minimum_height]),
        RECORD_RESPONSE_BYTES,
    )
    .await
}

pub(crate) async fn light_block(
    transport: &dyn AcpTransport,
    height: u64,
) -> eyre::Result<LightBlock> {
    fetch(
        transport,
        "vera_getLightBlock",
        serde_json::json!([height]),
        LIGHT_BLOCK_RESPONSE_BYTES,
    )
    .await
}

pub(crate) async fn permission_proof(
    transport: &dyn AcpTransport,
    policy: &str,
    access: &vera_permission::AccessRequest,
    minimum_height: u64,
) -> eyre::Result<vera_permission::PermissionResponse> {
    fetch(
        transport,
        "vera_getCurrentPermissionProof",
        serde_json::json!([policy, access, minimum_height]),
        PERMISSION_RESPONSE_BYTES,
    )
    .await
}

#[cfg(not(target_arch = "wasm32"))]
fn http(client: &reqwest::Client, rpc_url: &str) -> HttpWsTransport {
    HttpWsTransport::from_client(client.clone(), rpc_url)
}

async fn fetch<T: DeserializeOwned>(
    transport: &dyn AcpTransport,
    method: &'static str,
    params: serde_json::Value,
    maximum: usize,
) -> eyre::Result<T> {
    let result = transport
        .call(method, params, maximum)
        .await
        .map_err(TransportError::into_report)?;
    serde_json::from_value(result).wrap_err_with(|| format!("deserializing {method} result"))
}

/// The JSON-RPC request every transport sends for `method`.
pub(crate) fn request_body(method: &'static str, params: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn http_call(
    client: &reqwest::Client,
    rpc_url: &str,
    method: &'static str,
    params: serde_json::Value,
    maximum: usize,
) -> Result<serde_json::Value, TransportError> {
    let mut response = client
        .post(rpc_url)
        .timeout(crate::transport::TRANSPORT_DEADLINE)
        .json(&request_body(method, params))
        .send()
        .await
        .map_err(|error| TransportError::context(format!("{method} request"), error))?
        .error_for_status()
        .map_err(TransportError::other)?;
    if response
        .content_length()
        .is_some_and(|n| n > maximum as u64)
    {
        return Err(TransportError::ResponseTooLarge { method });
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(TransportError::other)? {
        if chunk.len() > maximum - bytes.len() {
            return Err(TransportError::ResponseTooLarge { method });
        }
        bytes.extend_from_slice(&chunk);
    }
    decode_response(method, &bytes)
}

/// The `result` of a JSON-RPC response to the request [`request_body`] built,
/// after checking its protocol version, request ID and that it carries exactly
/// one of a result and an error.
pub(crate) fn decode_response(
    method: &'static str,
    bytes: &[u8],
) -> Result<serde_json::Value, TransportError> {
    let mut value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(TransportError::other)?;
    if value["id"] != 1 || value["jsonrpc"] != "2.0" {
        return Err(TransportError::other(format!(
            "{method} RPC response metadata mismatch"
        )));
    }
    if value.get("result").is_some() && value.get("error").is_some() {
        return Err(TransportError::other(format!(
            "{method} RPC response has both result and error"
        )));
    }
    if let Some(error) = value.get("error") {
        return Err(TransportError::Rpc {
            method,
            code: error.get("code").and_then(|c| c.as_i64()).unwrap_or(0),
            message: error
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("unknown")
                .to_string(),
        });
    }
    value
        .get_mut("result")
        .map(serde_json::Value::take)
        .ok_or_else(|| TransportError::other(format!("{method} RPC response has no result")))
}
