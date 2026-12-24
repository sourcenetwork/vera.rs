//! WebSocket header subscription and tracking.
//!
//! Subscribes to `vera_subscribeHeaders` and maintains a view of the
//! latest finalized revision after checking its certificate against a configured key.

use alloy_primitives::B256;
use futures::StreamExt;
use parking_lot::RwLock;
use std::{sync::Arc, time::Duration};
use tracing::{debug, warn};

use vera_domain::TermCertificate;

use crate::{
    FreshnessPolicy,
    clock::{self, Clock, SystemClock},
    platform::{self, Task},
    proof_client::ProofClient,
    term::{self, Tracked, Voided, observe_revision},
    transport::{AcpTransport, DefaultTransport, TransportError},
    types::GossipHeader,
};

/// How long header synchronization waits before subscribing again after its
/// stream ended or failed.
pub const RESUBSCRIBE_DELAY: Duration = Duration::from_secs(1);

/// Maximum frame and assembled-message bytes accepted from the header stream.
pub const HEADER_MESSAGE_BYTES: usize = 64 << 10;

/// Snapshot of the latest finalized state tracked by header sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncState {
    /// Height of the finalized revision.
    pub height: u64,
    /// Timestamp authenticated by the finalized revision certificate, in Unix seconds.
    pub timestamp: u64,
    /// Term of the device that proposed the revision; it never decreases along the chain.
    pub term: u64,
    /// Module state root the revision commits to.
    pub module_state_root: B256,
    /// Identifier of the finalized block.
    pub block_hash: B256,
}

/// Tracks the latest finalized header state from WebSocket subscription.
///
/// Spawns a background task that subscribes to `vera_subscribeHeaders`,
/// authenticates the requested light blocks, and updates the latest finalized
/// `(height, module_state_root)`. Natively the task runs on the current Tokio
/// runtime; in WebAssembly it runs on the JavaScript event loop. Dropping the
/// chain stops it.
pub struct HeaderChain {
    state: Arc<RwLock<Tracked>>,
    proof_client: ProofClient,
    freshness: FreshnessPolicy,
    clock: Arc<dyn Clock>,
    notify: Arc<tokio::sync::Notify>,
    _task: Task,
}

impl std::fmt::Debug for HeaderChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeaderChain")
            .field("freshness", &self.freshness)
            .finish_non_exhaustive()
    }
}

/// A header chain could not start with the supplied local settings.
#[derive(Debug, thiserror::Error)]
pub enum HeaderStartError {
    /// Revision freshness requires a positive maximum age.
    #[error("maximum revision age must be positive")]
    ZeroMaxAge,
    /// Header synchronization needs a Tokio runtime.
    #[cfg(not(target_arch = "wasm32"))]
    #[error("header synchronization requires a Tokio runtime")]
    MissingRuntime(#[from] tokio::runtime::TryCurrentError),
}

#[cfg(all(feature = "post-quantum", not(target_arch = "wasm32")))]
mod witness;

impl HeaderChain {
    /// Connect to a Vera node's WebSocket endpoint and start syncing headers.
    pub async fn connect(ws_url: &str, proof_client: ProofClient) -> eyre::Result<Self> {
        Self::connect_with_freshness(ws_url, proof_client, FreshnessPolicy::default()).await
    }

    /// Connect with explicit local age and clock-skew bounds.
    pub async fn connect_with_freshness(
        ws_url: &str,
        proof_client: ProofClient,
        freshness: FreshnessPolicy,
    ) -> eyre::Result<Self> {
        Self::start(
            Arc::new(DefaultTransport::headers_only(ws_url)),
            proof_client,
            freshness,
        )
    }

    /// Follow the headers `transport` delivers, resubscribing when its stream ends.
    pub fn start(
        transport: Arc<dyn AcpTransport>,
        proof_client: ProofClient,
        freshness: FreshnessPolicy,
    ) -> eyre::Result<Self> {
        Ok(Self::start_checked(
            transport,
            proof_client,
            freshness,
            Arc::new(SystemClock::default()),
        )?)
    }

    /// Follow the headers `transport` delivers, reading time from `clock`.
    ///
    /// Revision freshness, waits and the delay before resubscribing use `clock`;
    /// the transport's own deadlines use the platform's timers.
    pub fn start_with_clock(
        transport: Arc<dyn AcpTransport>,
        proof_client: ProofClient,
        freshness: FreshnessPolicy,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, HeaderStartError> {
        Self::start_checked(transport, proof_client, freshness, clock)
    }

    pub(crate) fn start_checked(
        transport: Arc<dyn AcpTransport>,
        proof_client: ProofClient,
        freshness: FreshnessPolicy,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, HeaderStartError> {
        if freshness.max_age.is_zero() {
            return Err(HeaderStartError::ZeroMaxAge);
        }
        let state = Arc::new(RwLock::new(Tracked::default()));
        let notify = Arc::new(tokio::sync::Notify::new());

        let state_clone = state.clone();
        let notify_clone = notify.clone();
        let header_client = proof_client.clone();
        let header_clock = clock.clone();

        let follow = async move {
            loop {
                if let Err(e) = run_header_loop(
                    transport.as_ref(),
                    &header_client,
                    &state_clone,
                    &notify_clone,
                    freshness,
                    header_clock.as_ref(),
                )
                .await
                {
                    warn!("header sync disconnected: {e}");
                }
                header_clock.sleep(RESUBSCRIBE_DELAY).await;
            }
        };
        #[cfg(not(target_arch = "wasm32"))]
        let task = platform::spawn(follow)?;
        #[cfg(target_arch = "wasm32")]
        let task = platform::spawn(follow);

        Ok(Self {
            state,
            proof_client,
            freshness,
            clock,
            notify,
            _task: task,
        })
    }

    /// Last authenticated state for diagnostics; it may be stale.
    pub fn state(&self) -> Option<SyncState> {
        self.state.read().head.as_ref().map(|s| s.revision.clone())
    }

    /// Classical certificate of the newest term, when that term has one.
    /// Use [Self::certified_term_change] to include hybrid terms.
    pub fn term_certificate(&self) -> Option<Arc<TermCertificate>> {
        self.state
            .read()
            .certificate
            .as_ref()
            .and_then(term::CertifiedTerm::classical)
    }

    /// The newest verified term change, whether classical or hybrid.
    pub fn certified_term_change(&self) -> Option<vera_domain::TermChange> {
        self.state
            .read()
            .certificate
            .as_ref()
            .map(term::CertifiedTerm::change)
    }

    /// The last accepted revision that a later term voided, if any.
    ///
    /// Each term voids at most one tracked revision, so a caller that
    /// remembers the term it last handled sees every report once.
    pub fn voided(&self) -> Option<Voided> {
        self.state.read().voided.clone()
    }

    /// Current authenticated state within the configured age and clock-skew bounds.
    pub fn fresh_state(&self) -> eyre::Result<SyncState> {
        let guard = self.state.read();
        let state = guard
            .head
            .as_ref()
            .ok_or_else(|| eyre::eyre!("no verified finalized state available"))?;
        state.check(self.freshness, self.clock.as_ref())?;
        self.proof_client.admit_revision(&state.revision)?;
        Ok(state.revision.clone())
    }

    /// Publish an independently verified response revision without regressing header state.
    ///
    /// A revision of a term above the one held is accepted only once that
    /// term's certificate verifies; see [`crate::term`].
    pub(crate) async fn accept_response(&self, revision: SyncState) -> eyre::Result<SyncState> {
        let root = revision.module_state_root;
        term::certify(&self.proof_client, &self.state, &revision).await?;
        self.proof_client.admit_revision(&revision)?;
        let current = observe_revision(
            &self.state,
            &self.notify,
            self.freshness,
            self.clock.as_ref(),
            revision,
        )?;
        eyre::ensure!(
            current.module_state_root == root,
            "ACP state changed during verification; retry the request"
        );
        Ok(current)
    }

    /// Latest authenticated height for diagnostics, or 0 if not yet synced.
    pub fn latest_height(&self) -> u64 {
        self.state
            .read()
            .head
            .as_ref()
            .map_or(0, |s| s.revision.height)
    }

    /// Latest finalized module state root.
    pub fn latest_module_state_root(&self) -> Option<B256> {
        self.state
            .read()
            .head
            .as_ref()
            .map(|s| s.revision.module_state_root)
    }

    /// Wait until the finalized height reaches at least `target`.
    pub async fn wait_for_height(
        &self,
        target: u64,
        timeout: std::time::Duration,
    ) -> eyre::Result<SyncState> {
        self.wait_until(timeout, |state| state.height >= target)
            .await
            .ok_or_else(|| {
                eyre::eyre!(
                    "timeout waiting for height {target} (current: {})",
                    self.latest_height()
                )
            })
    }

    /// Wait until the module state root changes from `previous`.
    pub async fn wait_for_root_change(
        &self,
        previous: B256,
        timeout: std::time::Duration,
    ) -> eyre::Result<SyncState> {
        self.wait_until(timeout, |state| state.module_state_root != previous)
            .await
            .ok_or_else(|| eyre::eyre!("timeout waiting for module_state_root change"))
    }

    /// The first fresh state that satisfies `done` within `timeout` on this chain's clock.
    async fn wait_until(
        &self,
        timeout: Duration,
        done: impl Fn(&SyncState) -> bool,
    ) -> Option<SyncState> {
        let deadline = self.clock.monotonic().saturating_add(timeout);
        loop {
            let notified = self.notify.notified();
            futures::pin_mut!(notified);
            notified.as_mut().enable();
            if let Ok(state) = self.fresh_state()
                && done(&state)
            {
                return Some(state);
            }
            let remaining = deadline.saturating_sub(self.clock.monotonic());
            if remaining.is_zero() {
                return None;
            }
            clock::timeout(self.clock.as_ref(), remaining, notified).await;
        }
    }
}

async fn run_header_loop(
    transport: &dyn AcpTransport,
    proof_client: &ProofClient,
    state: &RwLock<Tracked>,
    notify: &tokio::sync::Notify,
    freshness: FreshnessPolicy,
    clock: &dyn Clock,
) -> eyre::Result<()> {
    let mut headers = transport.subscribe_headers().await?;
    while let Some(header) = headers.next().await {
        let header = header?;
        // A header of a later term is read even below the head: the term may void the head.
        let known = {
            let tracked = state.read();
            header.term <= tracked.certified_term()
                && tracked
                    .head
                    .as_ref()
                    .is_some_and(|prev| header.height <= prev.revision.height)
        };
        if known {
            continue;
        }
        let accepted = async {
            let (verified, _) = authenticate_header(proof_client, &header).await?;
            term::certify(proof_client, state, &verified).await?;
            proof_client.admit_revision(&verified)?;
            observe_revision(state, notify, freshness, clock, verified)
        };
        match accepted.await {
            Ok(verified) => {
                debug!(height = verified.height, "verified finalized revision");
            }
            Err(error) => {
                warn!(height = header.height, %error, "rejecting unverified header")
            }
        }
    }
    Err(eyre::eyre!("header stream ended"))
}

/// The JSON-RPC request that opens a header subscription.
pub(crate) fn subscribe_request() -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "method": "vera_subscribeHeaders",
        "params": [],
        "id": 1,
    })
}

/// Subscribe over a WebSocket and yield each `vera_header` notification.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn websocket_headers(
    ws_url: &str,
    roots: Option<std::sync::Arc<rustls::RootCertStore>>,
) -> Result<crate::transport::HeaderStream, TransportError> {
    use futures::SinkExt as _;
    use tokio_tungstenite::tungstenite::{Message, protocol::WebSocketConfig};

    use rustls_platform_verifier::BuilderVerifierExt as _;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;

    let request = ws_url
        .into_client_request()
        .map_err(|error| TransportError::context("connecting to Vera WebSocket", error))?;
    let connector = if request.uri().scheme_str() == Some("wss") {
        // Feature unification can enable multiple providers in embedding applications.
        let builder = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .map_err(TransportError::other)?;
        let tls = match roots {
            Some(roots) => builder.with_root_certificates(roots),
            None => builder
                .with_platform_verifier()
                .map_err(TransportError::other)?,
        }
        .with_no_client_auth();
        Some(tokio_tungstenite::Connector::Rustls(tls.into()))
    } else {
        None
    };
    let config = WebSocketConfig::default()
        .max_message_size(Some(HEADER_MESSAGE_BYTES))
        .max_frame_size(Some(HEADER_MESSAGE_BYTES))
        .max_write_buffer_size(256 << 10);
    let (mut ws, _) = tokio::time::timeout(
        crate::transport::TRANSPORT_DEADLINE,
        tokio_tungstenite::connect_async_tls_with_config(request, Some(config), false, connector),
    )
    .await
    .map_err(|elapsed| TransportError::context("header WebSocket connection timeout", elapsed))?
    .map_err(|error| TransportError::context("connecting to Vera WebSocket", error))?;

    ws.send(Message::Text(subscribe_request().to_string().into()))
        .await
        .map_err(|error| TransportError::context("sending vera_subscribeHeaders", error))?;

    let acknowledgement = tokio::time::timeout(crate::transport::TRANSPORT_DEADLINE, async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Text(text))) => {
                    if let Ok(json) = serde_json::from_str::<serde_json::Value>(text.as_ref()) {
                        return subscription_id(&json);
                    }
                }
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(websocket_error(e)),
                None => return Err(TransportError::other("websocket closed")),
            }
        }
    })
    .await
    .map_err(|elapsed| {
        TransportError::context("header subscription acknowledgement timeout", elapsed)
    })??;

    Ok(
        futures::stream::unfold((ws, acknowledgement), |(mut ws, subscription)| async move {
            loop {
                let header = match ws.next().await {
                    Some(Ok(Message::Text(text))) => {
                        serde_json::from_str::<serde_json::Value>(text.as_ref())
                            .ok()
                            .and_then(|json| extract_header(&json, &subscription))
                    }
                    Some(Ok(_)) => None,
                    Some(Err(e)) => return Some((Err(websocket_error(e)), (ws, subscription))),
                    None => return None,
                };
                if let Some(header) = header {
                    return Some((Ok(header), (ws, subscription)));
                }
            }
        })
        .boxed(),
    )
}

#[cfg(not(target_arch = "wasm32"))]
fn websocket_error(error: tokio_tungstenite::tungstenite::Error) -> TransportError {
    TransportError::other(format!("websocket error: {error}"))
}

pub(crate) fn subscription_id(
    msg: &serde_json::Value,
) -> Result<serde_json::Value, TransportError> {
    if msg["jsonrpc"] != "2.0" || msg["id"] != 1 {
        return Err(TransportError::other(
            "invalid header subscription acknowledgement",
        ));
    }
    if let Some(error) = msg.get("error") {
        return Err(TransportError::other(format!(
            "header subscription rejected: {error}"
        )));
    }
    let id = &msg["result"];
    if !id.is_string() && id.as_u64().is_none() {
        return Err(TransportError::other("invalid header subscription ID"));
    }
    Ok(id.clone())
}

pub(crate) fn extract_header(
    msg: &serde_json::Value,
    subscription_id: &serde_json::Value,
) -> Option<GossipHeader> {
    if msg["jsonrpc"] != "2.0"
        || msg["method"] != "vera_header"
        || msg.pointer("/params/subscription") != Some(subscription_id)
    {
        return None;
    }
    let result = msg.pointer("/params/result")?;
    serde_json::from_value(result.clone()).ok()
}

async fn authenticate_header(
    client: &ProofClient,
    header: &GossipHeader,
) -> eyre::Result<(SyncState, Option<crate::proof_client::HomeSigner>)> {
    let (verified, signer) = client.verified_state_signed(header.height).await?;
    eyre::ensure!(
        verified.block_hash == header.block_hash,
        "header block hash differs from verified block"
    );
    eyre::ensure!(
        verified.module_state_root == header.module_state_root,
        "header root differs from verified block"
    );
    eyre::ensure!(
        verified.term == header.term,
        "header term differs from verified block"
    );
    Ok((verified, signer))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::{extract_header, subscription_id};
    use serde_json::json;

    #[test]
    fn header_subscription_acknowledgement_requires_matching_request_and_typed_id() {
        for id in [json!("stream"), json!(7)] {
            assert_eq!(
                subscription_id(&json!({"jsonrpc":"2.0", "id":1, "result":id})).unwrap(),
                id
            );
        }
        for message in [
            json!({"jsonrpc":"2.0", "id":2, "result":"stream"}),
            json!({"jsonrpc":"1.0", "id":1, "result":"stream"}),
            json!({"jsonrpc":"2.0", "id":1, "result":null}),
            json!({"jsonrpc":"2.0", "id":1, "result":-1}),
            json!({"jsonrpc":"2.0", "id":1, "result":{}, "error":{"code":-1}}),
            json!({"jsonrpc":"2.0", "method":"vera_header", "params":{}}),
        ] {
            assert!(subscription_id(&message).is_err(), "{message}");
        }
    }

    #[test]
    fn header_subscription_notifications_match_method_and_exact_id() {
        let header = super::GossipHeader {
            chain_id: 1,
            height: 1,
            block_hash: Default::default(),
            parent_hash: Default::default(),
            timestamp: 1,
            term: 0,
            module_state_root: Default::default(),
            tx_count: 0,
            publisher_index: 0,
            signature: vec![],
        };
        let mut message = json!({"jsonrpc":"2.0", "method":"vera_header", "params":{"subscription":"7", "result":header}});
        assert!(extract_header(&message, &json!("7")).is_some());
        for id in [json!(7), json!("other"), json!(null)] {
            assert!(extract_header(&message, &id).is_none());
        }
        message["method"] = json!("eth_subscription");
        assert!(extract_header(&message, &json!("7")).is_none());
    }

    use super::*;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// A client of a node nothing answers for, under a well-formed consensus key.
    fn proof_client() -> ProofClient {
        use commonware_cryptography::{
            Signer as _,
            bls12381::{
                dkg::feldman_desmedt::deal,
                primitives::{sharing::Mode, variant::MinSig},
            },
            ed25519,
        };
        use commonware_utils::{N3f1, TestRng, ordered::Set};

        let players = Set::from_iter_dedup([ed25519::PrivateKey::from_seed(1).public_key()]);
        let (output, _) =
            deal::<MinSig, _, N3f1>(TestRng::new(1), Mode::NonZeroCounter, players).unwrap();
        ProofClient::new("http://127.0.0.1:1", *output.public().public()).unwrap()
    }

    fn chain() -> HeaderChain {
        HeaderChain {
            state: Arc::new(RwLock::new(Tracked::default())),
            proof_client: proof_client(),
            freshness: FreshnessPolicy::default(),
            clock: Arc::new(SystemClock::default()),
            notify: Arc::new(tokio::sync::Notify::new()),
            _task: platform::spawn(std::future::pending()).unwrap(),
        }
    }

    fn revision(height: u64, term: u64) -> SyncState {
        SyncState {
            height,
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            term,
            module_state_root: B256::repeat_byte(1),
            block_hash: B256::repeat_byte(2),
        }
    }

    #[cfg(feature = "post-quantum")]
    #[tokio::test(start_paused = true)]
    async fn witnessed_age_includes_transit_and_repeated_reads() {
        use crate::freshness::ObservedState;
        let chain = chain();
        let clock = chain.clock.as_ref();
        let issued = (clock.monotonic(), clock.unix_now().unwrap());
        let mut head = revision(90, 0);
        head.timestamp -= 600;
        tokio::time::advance(Duration::from_secs(27)).await;
        let observed =
            ObservedState::witnessed(head.clone(), issued, chain.freshness, clock).unwrap();
        chain.state.write().head = Some(observed);
        assert_eq!(chain.accept_response(head.clone()).await.unwrap(), head);
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(chain.fresh_state().is_err());
        assert!(chain.accept_response(head.clone()).await.is_err());
        assert!(ObservedState::witnessed(head, issued, chain.freshness, clock).is_err());
    }

    #[tokio::test]
    async fn responses_and_delayed_headers_cannot_regress_or_renew_state() {
        let chain = chain();
        let first = revision(10, 0);
        chain.accept_response(first.clone()).await.unwrap();
        let second = SyncState {
            height: 11,
            module_state_root: B256::repeat_byte(3),
            block_hash: B256::repeat_byte(4),
            ..first.clone()
        };
        chain.accept_response(second.clone()).await.unwrap();
        let delayed = observe_revision(
            &chain.state,
            &chain.notify,
            chain.freshness,
            chain.clock.as_ref(),
            first.clone(),
        )
        .unwrap();
        assert_eq!(delayed, second);
        assert!(chain.accept_response(first).await.is_err());
        let conflicting = SyncState {
            block_hash: B256::repeat_byte(9),
            ..second.clone()
        };
        assert!(chain.accept_response(conflicting).await.is_err());
        let stale = SyncState {
            height: 12,
            timestamp: second.timestamp - 60,
            ..second.clone()
        };
        assert!(chain.accept_response(stale).await.is_err());
        assert_eq!(chain.fresh_state().unwrap(), second);
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(31)).await;
        assert!(chain.accept_response(second.clone()).await.is_err());
        assert!(chain.fresh_state().is_err());
        assert_eq!(chain.state().unwrap(), second);
    }

    #[tokio::test]
    async fn a_term_cannot_be_checked_without_the_deployment_identifier() {
        let chain = chain();
        chain.accept_response(revision(10, 0)).await.unwrap();
        let error = chain.accept_response(revision(11, 1)).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "term 1 cannot be checked: no deployment identifier is configured"
        );
        assert_eq!(chain.state().unwrap().height, 10);
        assert!(chain.term_certificate().is_none() && chain.voided().is_none());
    }
}
