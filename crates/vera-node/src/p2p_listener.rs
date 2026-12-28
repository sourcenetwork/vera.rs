//! Single-bind handoff of the consensus P2P listener to Commonware's network.
//!
//! Commonware's `discovery::Network` spawns an asynchronous `listener::Actor`
//! that calls `Network::bind(address)` on its runtime context and panics on
//! `Error::BindFailed`. Binding once via [`ReservedListener::bind`] before
//! durable startup mutations learns the OS-assigned port for port 0, fails fast
//! with the exact OS [`P2pBindError`] when an explicit address is unavailable,
//! and hands that already-bound socket directly to `listener::Actor` through
//! [`PreboundNetwork`] with zero release-and-rebind window.

use std::{
    convert::Infallible,
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use commonware_runtime::{
    Clock, Error as RuntimeError, Handle, IoBufMut, IoBufs, Listener, Metrics, Name, Network,
    Resolver, Sink, SinkOf, Spawner, Stream, StreamOf, Supervisor, signal,
    telemetry::metrics::{Metric, Registered, raw},
    tokio as cw_tokio,
};
use rand_core10::{TryCryptoRng, TryRng};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::{
        TcpListener as TokioTcpListener,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::oneshot,
    time::timeout,
};
use tracing::warn;

/// Matches `commonware_runtime::tokio::Config::default()` read/write timeout.
const READ_WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// Matches `commonware_runtime::network::tokio::Config::default()` read buffer.
const READ_BUFFER_SIZE: usize = 64 * 1024;

/// The consensus listener address could not be bound.
#[derive(Debug, thiserror::Error)]
#[error("cannot bind consensus listener {address}: {source}")]
pub(crate) struct P2pBindError {
    pub(crate) address: SocketAddr,
    pub(crate) source: std::io::Error,
}

/// An already-bound consensus TCP listener held until Commonware's listener actor takes it.
#[derive(Debug)]
pub(crate) struct ReservedListener {
    listener: std::net::TcpListener,
    address: SocketAddr,
}

impl ReservedListener {
    /// Bind `address` once; port 0 takes a port chosen by the OS.
    pub(crate) fn bind(address: SocketAddr) -> Result<Self, P2pBindError> {
        let failed = |source| P2pBindError { address, source };
        let listener = std::net::TcpListener::bind(address).map_err(failed)?;
        listener.set_nonblocking(true).map_err(failed)?;
        let address = listener.local_addr().map_err(failed)?;
        Ok(Self { listener, address })
    }

    pub(crate) const fn address(&self) -> SocketAddr {
        self.address
    }
}

enum SlotState {
    Pending {
        address: SocketAddr,
        listener: TokioTcpListener,
        claimed: oneshot::Sender<()>,
    },
    Claimed,
    Closed,
}

/// Drops an unclaimed listener if network startup aborts before `listener::Actor` binds.
pub(crate) struct PreboundSlot(Arc<Mutex<SlotState>>);

impl PreboundSlot {
    /// Transition to `Closed`, releasing any unclaimed listener and closing the
    /// claim notification channel.
    pub(crate) fn clear(&self) {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = SlotState::Closed;
    }
}

struct AcceptedMetrics {
    inbound_connections: Registered<raw::Counter>,
    inbound_bandwidth: Registered<raw::Counter>,
    outbound_bandwidth: Registered<raw::Counter>,
}

impl AcceptedMetrics {
    fn register(context: &cw_tokio::Context) -> Arc<Self> {
        Arc::new(Self {
            inbound_connections: context.register(
                "inbound_connections",
                "Number of connections accepted by the prebound consensus listener",
                raw::Counter::default(),
            ),
            inbound_bandwidth: context.register(
                "inbound_bandwidth",
                "Bandwidth received over connections accepted by the prebound consensus listener",
                raw::Counter::default(),
            ),
            outbound_bandwidth: context.register(
                "outbound_bandwidth",
                "Bandwidth sent over connections accepted by the prebound consensus listener",
                raw::Counter::default(),
            ),
        })
    }
}

/// A `commonware_runtime::tokio::Context` wrapper that transfers a prebound P2P
/// listener to `discovery::Network`'s `listener::Actor` on its first `bind`.
pub(crate) struct PreboundNetwork {
    inner: cw_tokio::Context,
    slot: Arc<Mutex<SlotState>>,
    metrics: Arc<AcceptedMetrics>,
}

/// Result of registering a prebound consensus listener on the node's Tokio runtime.
pub(crate) struct BoundP2p {
    pub(crate) network: PreboundNetwork,
    pub(crate) address: SocketAddr,
    pub(crate) claimed: oneshot::Receiver<()>,
    pub(crate) slot: PreboundSlot,
}

impl PreboundNetwork {
    /// Adopt `reserved` inside the active Tokio runtime so `discovery::Network`
    /// receives the exact already-bound socket without closing and re-binding it.
    pub(crate) fn from_reserved(
        context: cw_tokio::Context,
        reserved: ReservedListener,
    ) -> Result<BoundP2p, P2pBindError> {
        let address = reserved.address;
        let listener = TokioTcpListener::from_std(reserved.listener)
            .map_err(|source| P2pBindError { address, source })?;
        let metrics = AcceptedMetrics::register(&context);
        let (claimed_tx, claimed_rx) = oneshot::channel();
        let slot = Arc::new(Mutex::new(SlotState::Pending {
            address,
            listener,
            claimed: claimed_tx,
        }));
        Ok(BoundP2p {
            network: Self {
                inner: context,
                slot: Arc::clone(&slot),
                metrics,
            },
            address,
            claimed: claimed_rx,
            slot: PreboundSlot(slot),
        })
    }
}

/// Listener returned to Commonware's `listener::Actor` from the prebound socket.
pub(crate) struct AcceptedListener {
    listener: TokioTcpListener,
    metrics: Arc<AcceptedMetrics>,
}

impl Listener for AcceptedListener {
    type Sink = P2pSink;
    type Stream = P2pStream;

    async fn accept(&mut self) -> Result<(SocketAddr, Self::Sink, Self::Stream), RuntimeError> {
        let (stream, addr) = self
            .listener
            .accept()
            .await
            .map_err(|_| RuntimeError::Closed)?;
        if let Err(err) = stream.set_nodelay(true) {
            warn!(?err, "failed to set TCP_NODELAY");
        }
        if let Err(err) = stream.set_zero_linger() {
            warn!(?err, "failed to set SO_LINGER");
        }
        self.metrics.inbound_connections.inc();
        let (read_half, write_half) = stream.into_split();
        Ok((
            addr,
            P2pSink::Accepted(AcceptedSink::new(write_half, Arc::clone(&self.metrics))),
            P2pStream::Accepted(AcceptedStream::new(read_half, Arc::clone(&self.metrics))),
        ))
    }

    fn local_addr(&self) -> Result<SocketAddr, std::io::Error> {
        self.listener.local_addr()
    }
}

enum SinkState {
    Open,
    Sending,
    Closed,
}

pub(crate) struct AcceptedSink {
    sink: OwnedWriteHalf,
    state: SinkState,
    metrics: Arc<AcceptedMetrics>,
}

impl AcceptedSink {
    const fn new(sink: OwnedWriteHalf, metrics: Arc<AcceptedMetrics>) -> Self {
        Self {
            sink,
            state: SinkState::Open,
            metrics,
        }
    }

    async fn close(&mut self) {
        if matches!(self.state, SinkState::Closed) {
            return;
        }
        let _ = self.sink.shutdown().await;
        self.state = SinkState::Closed;
    }
}

impl Sink for AcceptedSink {
    async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), RuntimeError> {
        match self.state {
            SinkState::Open => {}
            SinkState::Sending => {
                self.close().await;
                return Err(RuntimeError::Closed);
            }
            SinkState::Closed => return Err(RuntimeError::Closed),
        }
        self.state = SinkState::Sending;
        let bufs = bufs.into();
        let len = bufs.len();
        let write = async {
            match bufs.try_into_single() {
                Ok(buf) => self.sink.write_all(buf.as_ref()).await,
                Err(mut bufs) => self.sink.write_all_buf(&mut bufs).await,
            }
            .map_err(|_| RuntimeError::SendFailed)
        };
        let result = timeout(READ_WRITE_TIMEOUT, write)
            .await
            .map_err(|_| RuntimeError::Timeout)
            .and_then(|res| res);
        if result.is_err() {
            self.close().await;
            return result;
        }
        self.metrics.outbound_bandwidth.inc_by(len as u64);
        self.state = SinkState::Open;
        Ok(())
    }
}

pub(crate) struct AcceptedStream {
    stream: BufReader<OwnedReadHalf>,
    poisoned: bool,
    metrics: Arc<AcceptedMetrics>,
}

impl AcceptedStream {
    fn new(stream: OwnedReadHalf, metrics: Arc<AcceptedMetrics>) -> Self {
        Self {
            stream: BufReader::with_capacity(READ_BUFFER_SIZE, stream),
            poisoned: false,
            metrics,
        }
    }
}

impl Stream for AcceptedStream {
    async fn recv(&mut self, len: usize) -> Result<IoBufs, RuntimeError> {
        if self.poisoned {
            return Err(RuntimeError::Closed);
        }
        self.poisoned = true;
        let buffered = self.stream.buffer().len() >= len;
        let read = async {
            let mut buf = IoBufMut::with_capacity(len);
            while buf.len() < len {
                let n = self
                    .stream
                    .read_buf(&mut buf)
                    .await
                    .map_err(|_| RuntimeError::RecvFailed)?;
                if n == 0 {
                    return Err(RuntimeError::RecvFailed);
                }
            }
            Ok(IoBufs::from(buf.freeze()))
        };
        let result = if buffered {
            read.await
        } else {
            timeout(READ_WRITE_TIMEOUT, read)
                .await
                .map_err(|_| RuntimeError::Timeout)
                .and_then(|res| res)
        };
        if result.is_ok() {
            self.metrics.inbound_bandwidth.inc_by(len as u64);
            self.poisoned = false;
        }
        result
    }

    fn peek(&self, max_len: usize) -> &[u8] {
        let buffered = self.stream.buffer();
        &buffered[..buffered.len().min(max_len)]
    }
}

/// Write half of a P2P connection, delegating dialed sockets to Commonware's metered sink.
pub(crate) enum P2pSink {
    Dialed(SinkOf<cw_tokio::Context>),
    Accepted(AcceptedSink),
}

impl Sink for P2pSink {
    async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), RuntimeError> {
        match self {
            Self::Dialed(sink) => sink.send(bufs).await,
            Self::Accepted(sink) => sink.send(bufs).await,
        }
    }
}

/// Read half of a P2P connection, delegating dialed sockets to Commonware's metered stream.
pub(crate) enum P2pStream {
    Dialed(StreamOf<cw_tokio::Context>),
    Accepted(AcceptedStream),
}

impl Stream for P2pStream {
    async fn recv(&mut self, len: usize) -> Result<IoBufs, RuntimeError> {
        match self {
            Self::Dialed(stream) => stream.recv(len).await,
            Self::Accepted(stream) => stream.recv(len).await,
        }
    }

    fn peek(&self, max_len: usize) -> &[u8] {
        match self {
            Self::Dialed(stream) => stream.peek(max_len),
            Self::Accepted(stream) => stream.peek(max_len),
        }
    }
}

impl Supervisor for PreboundNetwork {
    fn name(&self) -> Name {
        self.inner.name()
    }

    fn child(&self, label: &'static str) -> Self {
        Self {
            inner: self.inner.child(label),
            slot: Arc::clone(&self.slot),
            metrics: Arc::clone(&self.metrics),
        }
    }

    fn with_attribute(self, key: &'static str, value: impl std::fmt::Display) -> Self {
        Self {
            inner: self.inner.with_attribute(key, value),
            slot: self.slot,
            metrics: self.metrics,
        }
    }
}

impl Spawner for PreboundNetwork {
    fn shared(self, blocking: bool) -> Self {
        Self {
            inner: self.inner.shared(blocking),
            slot: self.slot,
            metrics: self.metrics,
        }
    }

    fn dedicated(self) -> Self {
        Self {
            inner: self.inner.dedicated(),
            slot: self.slot,
            metrics: self.metrics,
        }
    }

    fn spawn<F, Fut, T>(self, f: F) -> Handle<T>
    where
        F: FnOnce(Self) -> Fut + Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let slot = self.slot;
        let metrics = self.metrics;
        self.inner.spawn(move |inner| {
            f(Self {
                inner,
                slot,
                metrics,
            })
        })
    }

    fn stop(
        self,
        value: i32,
        timeout: Option<Duration>,
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send {
        self.inner.stop(value, timeout)
    }

    fn stopped(&self) -> signal::Signal {
        self.inner.stopped()
    }
}

impl Metrics for PreboundNetwork {
    fn register<N: Into<String>, H: Into<String>, M: Metric>(
        &self,
        name: N,
        help: H,
        metric: M,
    ) -> Registered<M> {
        self.inner.register(name, help, metric)
    }

    fn encode(&self) -> String {
        self.inner.encode()
    }
}

impl Clock for PreboundNetwork {
    fn current(&self) -> SystemTime {
        self.inner.current()
    }

    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send + 'static + use<> {
        self.inner.sleep(duration)
    }

    fn sleep_until(
        &self,
        deadline: SystemTime,
    ) -> impl Future<Output = ()> + Send + 'static + use<> {
        self.inner.sleep_until(deadline)
    }
}

impl Resolver for PreboundNetwork {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, RuntimeError> {
        self.inner.resolve(host).await
    }
}

impl TryRng for PreboundNetwork {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.inner.try_next_u32()
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.inner.try_next_u64()
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.inner.try_fill_bytes(dest)
    }
}

impl TryCryptoRng for PreboundNetwork {}

impl Network for PreboundNetwork {
    type Listener = AcceptedListener;

    async fn bind(&self, socket: SocketAddr) -> Result<Self::Listener, RuntimeError> {
        let mut guard = self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match std::mem::replace(&mut *guard, SlotState::Claimed) {
            SlotState::Pending {
                address,
                listener,
                claimed,
            } if address == socket => {
                let _ = claimed.send(());
                Ok(AcceptedListener {
                    listener,
                    metrics: Arc::clone(&self.metrics),
                })
            }
            pending @ SlotState::Pending { .. } => {
                *guard = pending;
                Err(RuntimeError::BindFailed)
            }
            SlotState::Claimed => Err(RuntimeError::BindFailed),
            SlotState::Closed => {
                *guard = SlotState::Closed;
                Err(RuntimeError::Closed)
            }
        }
    }

    async fn dial(
        &self,
        socket: SocketAddr,
    ) -> Result<(SinkOf<Self>, StreamOf<Self>), RuntimeError> {
        self.inner
            .dial(socket)
            .await
            .map(|(sink, stream)| (P2pSink::Dialed(sink), P2pStream::Dialed(stream)))
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
    use commonware_p2p::authenticated::discovery;
    use commonware_runtime::Runner as _;
    use commonware_utils::NZUsize;
    use vera_config::DiscoveryConfig;

    use super::*;

    #[test]
    fn prebound_ephemeral_listener_stays_held_through_discovery_handoff() {
        let dir = tempfile::tempdir().unwrap();
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let reserved = ReservedListener::bind(any).unwrap();
        let address = reserved.address();
        assert_ne!(address.port(), 0);
        assert_eq!(address.ip(), any.ip());
        assert_eq!(
            TcpListener::bind(address).unwrap_err().kind(),
            std::io::ErrorKind::AddrInUse
        );

        let runtime = cw_tokio::Config::default()
            .with_storage_directory(dir.path().to_path_buf())
            .with_worker_threads(NZUsize!(2));
        cw_tokio::Runner::new(runtime).start(|context| async move {
            let mut bound = PreboundNetwork::from_reserved(context.child("network"), reserved)
                .expect("adopt reserved socket");
            assert_eq!(bound.address, address);
            assert!(matches!(
                bound.claimed.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));

            let key = PrivateKey::from_seed(1);
            let config = crate::peer_discovery::config(
                key,
                address,
                address,
                Vec::new(),
                NZUsize!(4),
                &DiscoveryConfig::local(),
            )
            .unwrap();
            let (network, _oracle) = discovery::Network::new(bound.network, config);
            let handle = network.start();

            tokio::time::timeout(Duration::from_secs(5), &mut bound.claimed)
                .await
                .expect("listener actor claims prebound socket")
                .expect("claimed channel stays open");

            // After handoff, the listener actor owns the exact same bound socket.
            assert_eq!(
                TcpListener::bind(address).unwrap_err().kind(),
                std::io::ErrorKind::AddrInUse
            );

            handle.abort();
            let _ = handle.await;
            bound.slot.clear();
        });
    }

    #[test]
    fn explicit_occupied_port_fails_with_typed_p2p_bind_error() {
        let occupant = TcpListener::bind("127.0.0.1:0").unwrap();
        let occupied = occupant.local_addr().unwrap();
        let error = ReservedListener::bind(occupied).unwrap_err();
        assert_eq!(error.address, occupied);
        assert_eq!(error.source.kind(), std::io::ErrorKind::AddrInUse);
        drop(occupant);
    }

    #[test]
    fn clearing_slot_before_claim_releases_port_and_closes_claim_channel() {
        let dir = tempfile::tempdir().unwrap();
        let reserved = ReservedListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = reserved.address();
        let runtime = cw_tokio::Config::default()
            .with_storage_directory(dir.path().to_path_buf())
            .with_worker_threads(NZUsize!(2));
        cw_tokio::Runner::new(runtime).start(|context| async move {
            let bound = PreboundNetwork::from_reserved(context.child("network"), reserved).unwrap();
            assert_eq!(
                TcpListener::bind(address).unwrap_err().kind(),
                std::io::ErrorKind::AddrInUse
            );

            bound.slot.clear();

            assert!(bound.claimed.await.is_err());
            assert!(matches!(
                bound.network.bind(address).await,
                Err(RuntimeError::Closed)
            ));
            let rebound = TcpListener::bind(address).expect("cleared slot releases OS port");
            drop(rebound);
        });
    }

    #[test]
    fn mismatched_and_second_binds_fail_deterministically_and_streams_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let reserved = ReservedListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = reserved.address();
        let wrong = SocketAddr::new(address.ip(), address.port().wrapping_add(1).max(1));
        let runtime = cw_tokio::Config::default()
            .with_storage_directory(dir.path().to_path_buf())
            .with_worker_threads(NZUsize!(2));
        cw_tokio::Runner::new(runtime).start(|context| async move {
            let bound = PreboundNetwork::from_reserved(context.child("network"), reserved).unwrap();

            // Mismatched address fails without consuming the pending listener.
            assert!(matches!(
                bound.network.bind(wrong).await,
                Err(RuntimeError::BindFailed)
            ));
            let mut listener = bound
                .network
                .bind(address)
                .await
                .expect("matching bind claims the prebound socket");
            assert_eq!(listener.local_addr().unwrap(), address);
            bound.claimed.await.expect("claim notification delivered");

            // A second bind after claim is deterministically refused.
            assert!(matches!(
                bound.network.bind(address).await,
                Err(RuntimeError::BindFailed)
            ));

            // Accepted and dialed ends round-trip payloads cleanly.
            let dial = bound.network.dial(address);
            let accept = listener.accept();
            let (dialed, accepted) = tokio::join!(dial, accept);
            let (mut client_sink, mut client_stream) = dialed.expect("dial prebound listener");
            let (_, mut server_sink, mut server_stream) = accepted.expect("accept connection");

            client_sink.send(b"ping".as_slice()).await.unwrap();
            let got = server_stream.recv(4).await.unwrap();
            assert_eq!(got.coalesce().as_ref(), b"ping");
            server_sink.send(b"pong".as_slice()).await.unwrap();
            let reply = client_stream.recv(4).await.unwrap();
            assert_eq!(reply.coalesce().as_ref(), b"pong");

            let encoded = bound.network.encode();
            assert!(encoded.contains("network_inbound_connections_total 1\n"));
            assert!(encoded.contains("network_inbound_bandwidth_total 4\n"));
            assert!(encoded.contains("network_outbound_bandwidth_total 4\n"));
        });
    }
}
