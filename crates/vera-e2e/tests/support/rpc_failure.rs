//! Closed failure classes accepted by the recovery evidence collector.
use vera_client::ClientError;
use vera_domain::LightBlockError;
use vera_permission::PermissionError;

pub(super) fn rpc_failure_kind(error: &ClientError) -> &'static str {
    match error {
        ClientError::ClientCapacityExhausted => "client-capacity",
        ClientError::ResourceBusy(_) => "server-capacity",
        ClientError::FinalityPending(_) => "finality-unavailable",
        ClientError::Permission(PermissionError::Limit) => "proof-limit",
        ClientError::Permission(PermissionError::Finalization(
            LightBlockError::UntrustedFinalityEpoch(_),
        ))
        | ClientError::Finalization(LightBlockError::UntrustedFinalityEpoch(_)) => {
            "untrusted-epoch"
        }
        ClientError::Permission(PermissionError::Finalization(_))
        | ClientError::Finalization(_) => "finality-invalid",
        ClientError::Permission(_) => "proof-invalid",
        ClientError::Rpc { code: -32603, .. } => "rpc-internal",
        ClientError::Rpc { .. } => "rpc-rejected",
        ClientError::Transport(error) if error.is_timeout() => "transport-timeout",
        ClientError::Transport(_) => "transport",
        ClientError::Json(_) => "json",
        ClientError::MissingResult | ClientError::InvalidResponse(_) => "response",
        ClientError::ResponseTooLarge(_) => "response-limit",
        _ => "other",
    }
}
