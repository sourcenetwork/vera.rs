//! How the light client reaches a Vera node.
//!
//! The transport only moves bytes. Every response and header it delivers is
//! verified against the configured consensus key before use.
//!
//! [`DefaultTransport`] is HTTP and a WebSocket natively ([`HttpWsTransport`])
//! and the host's `fetch` and `WebSocket` in WebAssembly
//! ([`crate::browser::BrowserTransport`]). Both enforce the same response
//! limits, JSON-RPC envelope checks and deadlines.

use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
use futures::FutureExt as _;

use crate::platform::{PlatformFuture, PlatformStream};
use crate::types::GossipHeader;

/// How long a call may take, from sending the request to its last byte, and
/// how long a header subscription may take to connect and to be acknowledged.
pub const TRANSPORT_DEADLINE: Duration = Duration::from_secs(10);

/// The transport [`crate::AcpLightClient::new`] uses on this platform.
#[cfg(not(target_arch = "wasm32"))]
pub type DefaultTransport = HttpWsTransport;
/// The transport [`crate::AcpLightClient::new`] uses on this platform.
#[cfg(target_arch = "wasm32")]
pub type DefaultTransport = crate::browser::BrowserTransport;

/// Why a transport could not deliver a response or a header.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TransportError {
    /// The node answered `method` with a JSON-RPC error.
    #[error("{method} RPC error ({code}): {message}")]
    Rpc {
        /// The JSON-RPC method called.
        method: &'static str,
        /// The JSON-RPC error code.
        code: i64,
        /// The node's error message.
        message: String,
    },

    /// The response to `method` is larger than the caller allows.
    #[error("{method} response exceeds byte limit")]
    ResponseTooLarge {
        /// The JSON-RPC method called.
        method: &'static str,
    },

    /// Any other failure, reported in the words of its cause.
    #[error(transparent)]
    Other(Box<dyn std::error::Error + Send + Sync>),
}

impl TransportError {
    /// A failure described by a message or by another error.
    pub fn other(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::Other(error.into())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn context<E>(message: impl Into<String>, source: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::other(Context {
            message: message.into(),
            source,
        })
    }

    /// Reports an HTTP or JSON failure as that error itself, with any message
    /// as context, because callers downcast reports to those types.
    pub(crate) fn into_report(self) -> eyre::Report {
        let Self::Other(source) = self else {
            return self.into();
        };
        #[cfg(not(target_arch = "wasm32"))]
        let source = match source.downcast::<reqwest::Error>() {
            Ok(error) => return eyre::Report::new(*error),
            Err(source) => source,
        };
        let source = match source.downcast::<serde_json::Error>() {
            Ok(error) => return eyre::Report::new(*error),
            Err(source) => source,
        };
        #[cfg(not(target_arch = "wasm32"))]
        let source = match source.downcast::<Context<reqwest::Error>>() {
            Ok(context) => return eyre::Report::new(context.source).wrap_err(context.message),
            Err(source) => source,
        };
        Self::Other(source).into()
    }
}

/// A cause with a message that says what was being attempted.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
struct Context<E> {
    message: String,
    source: E,
}

/// Finalized-header notifications. The stream ends when the connection does.
///
/// `Send` natively; WebAssembly streams hold JavaScript values and are not.
pub type HeaderStream = PlatformStream<'static, Result<GossipHeader, TransportError>>;

/// A JSON-RPC channel to a Vera node.
///
/// Its futures are `Send` natively and local to their thread in WebAssembly;
/// see [`PlatformFuture`].
pub trait AcpTransport: Send + Sync + 'static {
    /// Call `method` with positional `params` and return its `result` value.
    ///
    /// A JSON-RPC error from the node is [`TransportError::Rpc`]. Implementations
    /// reject a response larger than `max_bytes` with
    /// [`TransportError::ResponseTooLarge`].
    fn call(
        &self,
        method: &'static str,
        params: serde_json::Value,
        max_bytes: usize,
    ) -> PlatformFuture<'_, Result<serde_json::Value, TransportError>>;

    /// Subscribe to finalized headers (`vera_subscribeHeaders`).
    fn subscribe_headers(&self) -> PlatformFuture<'_, Result<HeaderStream, TransportError>>;
}

/// HTTP JSON-RPC for calls and a WebSocket for headers.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug)]
pub struct HttpWsTransport {
    client: reqwest::Client,
    rpc_url: String,
    ws_url: Option<String>,
    header_roots: Option<std::sync::Arc<rustls::RootCertStore>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl HttpWsTransport {
    /// Connect calls to `rpc_url` and headers to `ws_url`.
    pub fn new(rpc_url: &str, ws_url: &str) -> eyre::Result<Self> {
        Ok(Self {
            ws_url: Some(ws_url.to_string()),
            ..Self::calls_only(rpc_url)?
        })
    }

    /// Replace platform trust roots for secure header subscriptions only.
    /// HTTPS calls continue to use the platform verifier.
    pub fn with_header_roots(mut self, roots: rustls::RootCertStore) -> Self {
        self.header_roots = Some(std::sync::Arc::new(roots));
        self
    }

    /// A transport for calls alone; subscribing to headers fails.
    pub fn calls_only(rpc_url: &str) -> eyre::Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(TRANSPORT_DEADLINE)
            .build()?;
        Ok(Self::from_client(client, rpc_url))
    }

    pub(crate) fn from_client(client: reqwest::Client, rpc_url: &str) -> Self {
        Self {
            client,
            rpc_url: rpc_url.to_string(),
            ws_url: None,
            header_roots: None,
        }
    }

    pub(crate) fn headers_only(ws_url: &str) -> Self {
        Self {
            client: reqwest::Client::new(),
            rpc_url: String::new(),
            header_roots: None,
            ws_url: Some(ws_url.to_string()),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl AcpTransport for HttpWsTransport {
    fn call(
        &self,
        method: &'static str,
        params: serde_json::Value,
        max_bytes: usize,
    ) -> PlatformFuture<'_, Result<serde_json::Value, TransportError>> {
        crate::rpc::http_call(&self.client, &self.rpc_url, method, params, max_bytes).boxed()
    }

    fn subscribe_headers(&self) -> PlatformFuture<'_, Result<HeaderStream, TransportError>> {
        async move {
            let ws_url = self
                .ws_url
                .as_deref()
                .ok_or_else(|| TransportError::other("transport has no header endpoint"))?;
            crate::header_sync::websocket_headers(ws_url, self.header_roots.clone()).await
        }
        .boxed()
    }
}
