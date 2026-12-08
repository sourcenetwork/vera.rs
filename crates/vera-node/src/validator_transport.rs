use std::{
    collections::BTreeMap,
    fs::{self, File},
    future::Future,
    io::{self, Read},
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use crate::checkpoint_capture::CheckpointCapture;
use alloy_primitives::B256;
use commonware_codec::{Copying, DecodeExt as _};
use commonware_cryptography::{
    ChaCha20Poly1305, Hasher as _, Signer as _, ed25519,
    ml_dsa::{self, MlDsa65},
    sha256::Sha256,
};
use commonware_p2p::authenticated::{Named, discovery};
use commonware_runtime::{Clock, IoBufs, Sink, Stream};
use commonware_stream::{
    Receiver, Sender, Upgrader,
    cups::{self, Cups},
    sake::{self, Multi, multi},
};
use commonware_utils::vec::NonEmptyVec;
use rand_core10::CryptoRng;
use tokio_util::sync::CancellationToken;
use vera_client::{
    VeraClient,
    devices::{DeviceTransportEvidence, DeviceTransportKey},
    validator_transport::{TransportAnchor, TransportDirectory, TransportEvidenceStore},
};
use vera_domain::{
    Block, BlockId, ConsensusPublicKey, FinalityTrust, LightBlock, LightBlockError, PublicKey,
};
use vera_modules::SharedModuleState;
use vera_modules::vera::mldsa65::{TRANSPORT_CHECKPOINT_KEY, successor_transport_checkpoint_key};
use vera_permission::{RecordProof, RecordResponse};
use zeroize::Zeroizing;

use crate::peer_kem::HybridKem;

type Wire = Cups<Multi<PublicKey>, ChaCha20Poly1305>;

/// SAKE V2 scheme byte of the classical X25519 and Ed25519 configuration.
const CLASSICAL_SCHEME: u8 = 0;
/// SAKE V2 scheme byte of the hybrid X-Wing and ML-DSA-65 configuration.
const HYBRID_SCHEME: u8 = 1;
type WireSuite = cups::Suite<multi::Suite>;
type TransportKey = ml_dsa::PrivateKey<MlDsa65>;
type TransportPublicKey = ml_dsa::PublicKey<MlDsa65>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PeerName(PublicKey);

impl Named<PublicKey> for PeerName {
    fn named(name: &PublicKey) -> Self {
        Self(name.clone())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransportScope {
    Bootstrap(B256),
    Runtime(BlockId),
}

#[derive(Clone, PartialEq, Eq)]
struct HybridPolicy {
    scope: TransportScope,
    peers: BTreeMap<PublicKey, TransportPublicKey>,
}

struct Generation {
    wire: Wire,
    hybrid: Option<HybridPolicy>,
    retired: CancellationToken,
    local_probe: Option<Arc<DevicePeer>>,
}

struct DevicePeer {
    genesis: [u8; 32],
    admission: u64,
    key: TransportPublicKey,
    retired: CancellationToken,
}

type DevicePeers = BTreeMap<PublicKey, Arc<DevicePeer>>;

#[derive(Clone)]
struct SessionLease {
    generation: CancellationToken,
    local_probe: Option<Arc<DevicePeer>>,
    device: Option<Arc<DevicePeer>>,
}

impl SessionLease {
    fn is_retired(&self) -> bool {
        self.generation.is_cancelled()
            || [&self.local_probe, &self.device].into_iter().any(|peer| {
                peer.as_ref()
                    .is_some_and(|peer| peer.retired.is_cancelled())
            })
    }

    async fn retired(&self) {
        async fn device_retired(peer: &Option<Arc<DevicePeer>>) {
            match peer {
                Some(peer) => peer.retired.cancelled().await,
                None => std::future::pending().await,
            }
        }
        tokio::select! {
            () = self.generation.cancelled() => {},
            () = device_retired(&self.local_probe) => {},
            () = device_retired(&self.device) => {},
        }
    }

    fn session<T>(&self, io: T) -> Result<TransportSession<T>, HandshakeError> {
        if self.is_retired() {
            return Err(HandshakeError::Retired);
        }
        Ok(TransportSession {
            io,
            lease: self.clone(),
        })
    }
}

impl Generation {
    fn namespace<'a>(&self, base: &'a [u8]) -> std::borrow::Cow<'a, [u8]> {
        self.hybrid.as_ref().map_or_else(
            || std::borrow::Cow::Borrowed(base),
            |policy| {
                let (domain, commitment): (&[u8], B256) = match policy.scope {
                    TransportScope::Bootstrap(id) => (b"/bootstrap/xwing-mldsa65/v1/", id),
                    TransportScope::Runtime(id) => (b"/xwing-mldsa65/v1/", id.0),
                };
                std::borrow::Cow::Owned([base, domain, commitment.as_slice()].concat())
            },
        )
    }

    fn suite(&self, peer: &PublicKey, devices: &DevicePeers) -> Option<(WireSuite, SessionLease)> {
        let mut lease = SessionLease {
            generation: self.retired.clone(),
            local_probe: self.local_probe.clone(),
            device: None,
        };
        let handshake = match &self.hybrid {
            Some(policy) => {
                let key = match policy.peers.get(peer) {
                    Some(key) => key,
                    None => {
                        let TransportScope::Runtime(genesis) = policy.scope else {
                            return None;
                        };
                        let device = devices
                            .get(peer)
                            .filter(|peer| peer.genesis == genesis.0.0)?;
                        lease.device = Some(device.clone());
                        &device.key
                    }
                };
                multi::Suite::labeled(key.clone(), &HybridKem, HYBRID_SCHEME)
            }
            None => multi::Suite::keyed::<PublicKey, _>(
                &sake::X25519,
                Some(sake::Version::V2(CLASSICAL_SCHEME)),
            ),
        };
        if lease.is_retired() {
            return None;
        }
        let suite = cups::Suite {
            handshake,
            version: Some(cups::Version::V1),
        };
        Some((suite, lease))
    }
}

struct LocalDeviceCredential {
    height: u64,
    binding: DeviceTransportKey,
    retired: CancellationToken,
}

#[derive(Clone)]
enum LocalTransport {
    Validator,
    Backup(Option<Arc<LocalDeviceCredential>>),
}

#[derive(Clone)]
pub(crate) struct ValidatorUpgrader {
    identity: ed25519::PrivateKey,
    local: LocalTransport,
    host: crate::HostTransport,
    generation: Arc<parking_lot::RwLock<Option<Arc<Generation>>>>,
    devices: Arc<parking_lot::RwLock<Arc<DevicePeers>>>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum HandshakeError {
    #[error("peer has no certified transport credentials")]
    UnknownPeer,
    #[error("transport credentials were retired during the handshake")]
    Retired,
    #[error(transparent)]
    Wire(#[from] sake::Error),
}

impl ValidatorUpgrader {
    pub(crate) fn new(identity: ed25519::PrivateKey) -> Self {
        let wire = Cups::new(
            Self::handshake(&identity).with(
                identity.clone(),
                sake::X25519,
                sake::Version::V2(CLASSICAL_SCHEME),
            ),
            cups::Version::V1,
        );
        Self {
            identity,
            local: LocalTransport::Validator,
            host: crate::HostTransport::default(),
            generation: Arc::new(parking_lot::RwLock::new(Some(Arc::new(Generation {
                wire,
                hybrid: None,
                retired: CancellationToken::new(),
                local_probe: None,
            })))),
            devices: Arc::default(),
        }
    }

    pub(crate) fn with_host_transport(mut self, host: crate::HostTransport) -> Self {
        self.host = host;
        self
    }

    pub(crate) async fn with_backup_credential(
        mut self,
        home: &Path,
        genesis: BlockId,
        minimum: u64,
        trust: &(impl FinalityTrust + Sync),
        direct_proof_rpc: bool,
    ) -> anyhow::Result<Self> {
        let device = self.identity.public_key();
        let identity = device.as_ref().try_into()?;
        let anchor = self.host.device_anchor;
        let minimum = if let Some(anchor) = anchor {
            anyhow::ensure!(
                anchor.genesis_id == genesis.0.0 && &anchor.device == identity,
                "backup does not match the host's certified transport identity"
            );
            minimum.max(anchor.minimum_height)
        } else {
            minimum
        };
        let path = home.join("device-transport-proof.json");
        let cached = read_cached_device_transport(home)?;
        let check_binding = |binding: &DeviceTransportKey| {
            anyhow::ensure!(
                anchor.is_none_or(|anchor| anchor.admission == binding.admission),
                "device transport proof has a different admission"
            );
            anyhow::ensure!(
                self.host
                    .device
                    .as_ref()
                    .is_none_or(|seed| seed.public_key() == binding.public_key),
                "host device transport seed does not match the certified key"
            );
            Ok::<_, anyhow::Error>(())
        };
        let certified = match (&self.host.proof_rpc, cached) {
            (Some(url), cached) if cached.as_ref().is_none_or(|proof| proof.height() < minimum) => {
                let client = if direct_proof_rpc {
                    VeraClient::new_direct(url)?
                } else {
                    VeraClient::new(url)
                };
                let (proof, binding) = client
                    .read_device_transport_evidence(&genesis.0.0, identity, minimum, trust)
                    .await?;
                let binding = binding.ok_or_else(|| {
                    anyhow::anyhow!("device transport proof certifies no active key")
                })?;
                check_binding(&binding)?;
                vera_cli::write_durable(&path, &serde_json::to_vec(&proof)?)?;
                Some((proof.height(), binding))
            }
            (_, Some(cached)) => {
                let binding = cached
                    .verify(&genesis.0.0, identity, minimum, trust)?
                    .ok_or_else(|| {
                        anyhow::anyhow!("device transport proof certifies no active key")
                    })?;
                check_binding(&binding)?;
                Some((cached.height(), binding))
            }
            (_, None) if anchor.is_none() && self.host.device.is_none() => None,
            (_, None) => anyhow::bail!("hosted backup requires a certified device transport key"),
        };
        let credential = certified.map(|(height, binding)| {
            Arc::new(LocalDeviceCredential {
                height,
                binding,
                retired: CancellationToken::new(),
            })
        });
        self.local = LocalTransport::Backup(credential);
        Ok(self)
    }

    pub(crate) fn refresh_device_transports(&self, modules: &SharedModuleState, height: u64) {
        let mut known = self.devices.write();
        let read = || -> anyhow::Result<_> {
            let modules = modules
                .read()
                .map_err(|_| anyhow::anyhow!("module state lock poisoned"))?;
            let mut next = DevicePeers::new();
            for identity in modules.vera.devices()?.listed() {
                let Some(binding) = modules.vera.device_transport(&identity)? else {
                    continue;
                };
                let name = PublicKey::decode(Copying(identity.as_slice()))?;
                let key = TransportPublicKey::decode(Copying(binding.public_key.as_slice()))?;
                let peer = known
                    .get(&name)
                    .filter(|peer| {
                        peer.genesis == binding.genesis_id
                            && peer.admission == binding.admission
                            && peer.key == key
                    })
                    .cloned()
                    .unwrap_or_else(|| {
                        Arc::new(DevicePeer {
                            genesis: binding.genesis_id,
                            admission: binding.admission,
                            key,
                            retired: CancellationToken::new(),
                        })
                    });
                next.insert(name, peer);
            }
            Ok(next)
        };
        let next = read().unwrap_or_else(|error| {
            tracing::error!(%error, "discarding unreadable hybrid device transport credentials");
            DevicePeers::new()
        });
        for (name, old) in known.iter() {
            if next.get(name).is_none_or(|peer| !Arc::ptr_eq(old, peer)) {
                old.retired.cancel();
            }
        }
        if let LocalTransport::Backup(Some(local)) = &self.local
            && height >= local.height
            && next.get(&self.identity.public_key()).is_none_or(|peer| {
                peer.genesis != local.binding.genesis_id
                    || peer.admission != local.binding.admission
                    || peer.key.as_ref() != local.binding.public_key
            })
        {
            local.retired.cancel();
            self.disable();
        }
        *known = Arc::new(next);
    }

    fn handshake(identity: &ed25519::PrivateKey) -> Multi<PublicKey> {
        Multi::new(
            identity.public_key(),
            Duration::from_secs(5),
            Duration::from_secs(10),
        )
    }

    fn current(&self) -> Result<Arc<Generation>, HandshakeError> {
        self.generation
            .read()
            .clone()
            .ok_or(HandshakeError::Retired)
    }

    fn install(
        &self,
        home: &Path,
        genesis: BlockId,
        directory: &TransportDirectory,
    ) -> anyhow::Result<()> {
        let peers = directory
            .identities()
            .iter()
            .map(|(name, key)| {
                let key = TransportPublicKey::decode(Copying(key))
                    .map_err(|_| anyhow::anyhow!("invalid certified validator transport key"))?;
                Ok((name.clone(), key))
            })
            .collect::<anyhow::Result<BTreeMap<_, _>>>()?;
        self.install_hybrid(home, TransportScope::Runtime(genesis), peers)?;
        tracing::info!(
            epoch = directory.epoch(),
            "installed certified hybrid validator transport credentials"
        );
        Ok(())
    }

    pub(crate) fn device_transport_proof_height(&self) -> Option<u64> {
        match &self.local {
            LocalTransport::Backup(Some(credential)) => Some(credential.height),
            _ => None,
        }
    }

    pub(crate) fn is_hybrid(&self) -> Result<bool, HandshakeError> {
        Ok(self.current()?.hybrid.is_some())
    }

    pub(crate) fn install_hybrid(
        &self,
        home: &Path,
        scope: TransportScope,
        peers: BTreeMap<PublicKey, TransportPublicKey>,
    ) -> anyhow::Result<()> {
        let policy = HybridPolicy { scope, peers };
        let mut generation = self.generation.write();
        if generation
            .as_ref()
            .and_then(|active| active.hybrid.as_ref())
            == Some(&policy)
        {
            return Ok(());
        }
        let local = self.identity.public_key();
        let (key, retired) = match &self.local {
            LocalTransport::Validator => (
                policy.peers.get(&local).cloned().ok_or_else(|| {
                    anyhow::anyhow!("no certified transport key for this validator")
                })?,
                CancellationToken::new(),
            ),
            LocalTransport::Backup(credential) => {
                let local = credential.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("hybrid backup requires a certified device transport proof")
                })?;
                anyhow::ensure!(
                    scope == TransportScope::Runtime(BlockId(B256::from(local.binding.genesis_id)))
                        && !local.retired.is_cancelled(),
                    "backup transport credential is retired or belongs to another deployment"
                );
                (
                    TransportPublicKey::decode(Copying(local.binding.public_key.as_slice()))?,
                    local.retired.child_token(),
                )
            }
        };
        let seed = match self.local {
            LocalTransport::Validator => self.host.validator.as_ref(),
            LocalTransport::Backup(_) => self.host.device.as_ref(),
        };
        let signer = Self::load_transport_seed(home, &key, seed)?;
        let wire = Cups::new(
            Self::handshake(&self.identity).with(
                signer,
                HybridKem,
                sake::Version::V2(HYBRID_SCHEME),
            ),
            cups::Version::V1,
        );
        if let Some(previous) = generation.replace(Arc::new(Generation {
            wire,
            hybrid: Some(policy),
            retired,
            local_probe: None,
        })) {
            previous.retired.cancel();
        }
        Ok(())
    }

    fn load_transport_seed(
        home: &Path,
        key: &TransportPublicKey,
        hosted: Option<&crate::TransportSeed>,
    ) -> anyhow::Result<TransportKey> {
        if let Some(seed) = hosted {
            let signer = TransportKey::decode(Copying(seed.bytes().as_slice()))?;
            anyhow::ensure!(
                signer.public_key() == *key,
                "host transport seed differs from certified key"
            );
            return Ok(signer);
        }
        let id = hex::encode(Sha256::hash(&[key.as_ref()]).0);
        let mut file =
            vera_cli::open_private(home.join("mldsa65-transport").join(format!("{id}.seed")))?;
        let mut seed = Zeroizing::new([0u8; 32]);
        file.read_exact(seed.as_mut())?;
        let mut extra = Zeroizing::new([0u8; 1]);
        anyhow::ensure!(
            file.read(extra.as_mut())? == 0,
            "invalid ML-DSA transport seed length"
        );
        let signer = TransportKey::decode(Copying(seed.as_ref()))
            .map_err(|_| anyhow::anyhow!("invalid ML-DSA transport seed"))?;
        anyhow::ensure!(
            signer.public_key() == *key,
            "transport seed differs from certified key"
        );
        Ok(signer)
    }

    /// Open a probe under the device's identity with the running deployment's transport rules.
    pub(crate) fn for_device_probe(
        &self,
        identity: ed25519::PrivateKey,
        home: &Path,
    ) -> anyhow::Result<Self> {
        let active = self.current()?;
        let handshake = Self::handshake(&identity);
        let (wire, local_probe) = match &active.hybrid {
            Some(policy) => {
                let TransportScope::Runtime(genesis) = policy.scope else {
                    anyhow::bail!("term probes require the runtime transport domain");
                };
                let device = self
                    .devices
                    .read()
                    .get(&identity.public_key())
                    .cloned()
                    .filter(|device| {
                        device.genesis == genesis.0.0 && !device.retired.is_cancelled()
                    })
                    .ok_or_else(|| {
                        anyhow::anyhow!("term probe requires a certified device transport key")
                    })?;
                let signer =
                    Self::load_transport_seed(home, &device.key, self.host.device.as_ref())?;
                let wire = Cups::new(
                    handshake.with(signer, HybridKem, sake::Version::V2(HYBRID_SCHEME)),
                    cups::Version::V1,
                );
                (wire, Some(device))
            }
            None => {
                let wire = Cups::new(
                    handshake.with(
                        identity.clone(),
                        sake::X25519,
                        sake::Version::V2(CLASSICAL_SCHEME),
                    ),
                    cups::Version::V1,
                );
                (wire, None)
            }
        };
        let probe = Self {
            identity,
            local: LocalTransport::Validator,
            host: crate::HostTransport::default(),
            generation: Arc::new(parking_lot::RwLock::new(Some(Arc::new(Generation {
                wire,
                hybrid: active.hybrid.clone(),
                retired: active.retired.clone(),
                local_probe,
            })))),
            devices: self.devices.clone(),
        };
        probe.check_credentials()?;
        Ok(probe)
    }

    pub(crate) fn check_credentials(&self) -> Result<(), HandshakeError> {
        let active = self.current()?;
        if active.retired.is_cancelled()
            || active
                .local_probe
                .as_ref()
                .is_some_and(|device| device.retired.is_cancelled())
        {
            return Err(HandshakeError::Retired);
        }
        Ok(())
    }

    fn disable(&self) {
        if let Some(previous) = self.generation.write().take() {
            previous.retired.cancel();
        }
    }
}

pub(crate) struct TransportSession<T> {
    io: T,
    lease: SessionLease,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum SessionError {
    #[error("transport session credentials retired")]
    Retired,
    #[error(transparent)]
    Wire(#[from] cups::Error),
}

impl<T: Sender<Error = cups::Error>> Sender for TransportSession<T> {
    type Error = SessionError;

    async fn send(&mut self, message: impl Into<IoBufs> + Send) -> Result<(), Self::Error> {
        tokio::select! {
            biased;
            () = self.lease.retired() => Err(SessionError::Retired),
            result = self.io.send(message) => Ok(result?),
        }
    }

    async fn send_many<I>(&mut self, messages: I) -> Result<(), Self::Error>
    where
        I: IntoIterator + Send,
        I::Item: Into<IoBufs> + Send,
        I::IntoIter: Send,
    {
        tokio::select! {
            biased;
            () = self.lease.retired() => Err(SessionError::Retired),
            result = self.io.send_many(messages) => Ok(result?),
        }
    }
}

impl<T: Receiver<Error = cups::Error>> Receiver for TransportSession<T> {
    type Error = SessionError;

    async fn recv(&mut self) -> Result<IoBufs, Self::Error> {
        tokio::select! {
            biased;
            () = self.lease.retired() => Err(SessionError::Retired),
            result = self.io.recv() => {
                let message = result?;
                if self.lease.is_retired() {
                    return Err(SessionError::Retired);
                }
                Ok(message)
            },
        }
    }
}

impl Upgrader for ValidatorUpgrader {
    const MAX_SIZE: u32 = Wire::MAX_SIZE;
    type Name = PublicKey;
    type Suite = PeerName;
    type Error = HandshakeError;
    type Sender<I: Stream, O: Sink> = TransportSession<<Wire as Upgrader>::Sender<I, O>>;
    type Receiver<I: Stream, O: Sink> = TransportSession<<Wire as Upgrader>::Receiver<I, O>>;

    fn name(&self) -> PublicKey {
        self.identity.public_key()
    }

    async fn dial<C, I, O>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        peer: PublicKey,
        PeerName(tracked): PeerName,
        stream: I,
        sink: O,
    ) -> Result<(Self::Sender<I, O>, Self::Receiver<I, O>), HandshakeError>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        if peer != tracked {
            return Err(HandshakeError::UnknownPeer);
        }
        let generation = self.current()?;
        let (suite, lease) = generation
            .suite(&peer, &self.devices.read())
            .ok_or(HandshakeError::UnknownPeer)?;
        let namespace = generation.namespace(namespace);
        let (sender, receiver) = generation
            .wire
            .clone()
            .dial(
                context,
                &namespace,
                max_message_size,
                peer,
                suite,
                stream,
                sink,
            )
            .await?;
        Ok((lease.session(sender)?, lease.session(receiver)?))
    }

    async fn listen<C, I, O, B, F>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        bouncer: B,
        stream: I,
        sink: O,
    ) -> Result<
        (
            PublicKey,
            PeerName,
            Self::Sender<I, O>,
            Self::Receiver<I, O>,
        ),
        HandshakeError,
    >
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(PublicKey) -> F + Send,
        F: Future<Output = Option<NonEmptyVec<PeerName>>> + Send,
    {
        let generation = self.current()?;
        let namespace = generation.namespace(namespace);
        let listen = generation.clone();
        let devices = self.devices.read().clone();
        let listening_devices = devices.clone();
        let (peer, _, sender, receiver) = generation
            .wire
            .clone()
            .listen(
                context,
                &namespace,
                max_message_size,
                |peer| async move {
                    let accepted = bouncer(peer.clone()).await?;
                    if !accepted.iter().any(|name| name.0 == peer) {
                        return None;
                    }
                    let (suite, _) = listen.suite(&peer, &listening_devices)?;
                    Some(NonEmptyVec::new(suite))
                },
                stream,
                sink,
            )
            .await?;
        let (_, lease) = generation
            .suite(&peer, &devices)
            .ok_or(HandshakeError::Retired)?;
        Ok((
            peer.clone(),
            PeerName(peer),
            lease.session(sender)?,
            lease.session(receiver)?,
        ))
    }
}

/// Discovery records stay signed by the validator's Ed25519 identity whatever the session's
/// transport key, so a peer set can name a peer before its transport key is certified.
impl discovery::Upgrader for ValidatorUpgrader {
    type Signature = ed25519::Signature;

    fn signature_cfg(&self, _: &PeerName) -> Option<()> {
        Some(())
    }

    fn max_signature_size(&self) -> usize {
        <ed25519::Signature as commonware_codec::FixedSize>::SIZE
    }

    fn sign(&self, _: &PeerName, namespace: &[u8], message: &[u8]) -> Option<ed25519::Signature> {
        Some(self.identity.sign(namespace, message))
    }

    fn verify(
        &self,
        name: &PublicKey,
        _: &PeerName,
        namespace: &[u8],
        message: &[u8],
        signature: &ed25519::Signature,
    ) -> bool {
        commonware_cryptography::Verifier::verify(name, namespace, message, signature)
    }

    fn named(&self, name: &PublicKey) -> Option<PeerName> {
        Some(PeerName(name.clone()))
    }
}

#[derive(PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct ActivationPin {
    activation_epoch: NonZeroU64,
    through_epoch: Option<NonZeroU64>,
    commitment: B256,
    archive_url: Option<String>,
    #[serde(default)]
    capture_only: bool,
}

impl ActivationPin {
    #[cfg(any(test, feature = "post-quantum"))]
    const fn local(
        activation_epoch: NonZeroU64,
        commitment: B256,
        through_epoch: Option<NonZeroU64>,
    ) -> Self {
        Self {
            activation_epoch,
            through_epoch,
            commitment,
            archive_url: None,
            capture_only: false,
        }
    }
}

#[derive(Default)]
struct ArchiveHead {
    directory: Option<TransportDirectory>,
    minimum_epoch: u64,
    needs_install: bool,
}

#[derive(Clone)]
pub(crate) struct TransportArchive {
    anchor: TransportAnchor,
    store: TransportEvidenceStore,
    trust: Arc<TransportFinality>,
    head: Arc<parking_lot::Mutex<ArchiveHead>>,
    live: Option<(PathBuf, ValidatorUpgrader)>,
    archive_url: Option<String>,
}

pub(crate) struct TransportFinality {
    pub(crate) committee: Option<CheckpointCapture>,
    pub(crate) historical: ConsensusPublicKey,
}

impl FinalityTrust for TransportFinality {
    fn finalized_block(&self, revision: &LightBlock) -> Result<Block, LightBlockError> {
        self.committee.as_ref().map_or_else(
            || self.historical.finalized_block(revision),
            |committee| committee.finalized_block(revision),
        )
    }
}

impl TransportArchive {
    fn successor_epoch(&self, height: u64) -> Option<u64> {
        let next = height.checked_add(1)?;
        let length = self.anchor.epoch_length.get();
        let epoch = next / length;
        (next % length == 0 && epoch >= self.anchor.activation_epoch).then_some(epoch)
    }

    pub(crate) fn record_key(&self, block: &Block) -> Option<Vec<u8>> {
        let epoch = self.successor_epoch(block.height)?;
        Some(if epoch == self.anchor.activation_epoch {
            TRANSPORT_CHECKPOINT_KEY.to_vec()
        } else {
            successor_transport_checkpoint_key(epoch)
        })
    }

    pub(crate) fn reject_uncertified_boundary(&self, height: u64) {
        if let Some(epoch) = self.successor_epoch(height) {
            self.disable_if_pending(epoch);
        }
    }

    fn disable_if_pending(&self, epoch: u64) {
        let mut head = self.head.lock();
        if head
            .directory
            .as_ref()
            .is_none_or(|directory| directory.epoch() < epoch)
            && let Some((_, upgrader)) = &self.live
        {
            head.minimum_epoch = head.minimum_epoch.max(epoch);
            upgrader.disable();
        }
    }

    fn install_pending(&self, head: &mut ArchiveHead) -> anyhow::Result<bool> {
        let (Some((home, upgrader)), Some(directory)) = (&self.live, &head.directory) else {
            return Ok(false);
        };
        if !head.needs_install || directory.epoch() < head.minimum_epoch {
            return Ok(false);
        }
        if let Err(error) = upgrader.install(home, self.anchor.genesis, directory) {
            upgrader.disable();
            return Err(error);
        }
        head.needs_install = false;
        Ok(true)
    }

    async fn retry_install(&self) -> anyhow::Result<()> {
        if !self.head.lock().needs_install {
            return Ok(());
        }
        let archive = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut head = archive.head.lock();
            if archive.install_pending(&mut head)? {
                let epoch = head
                    .directory
                    .as_ref()
                    .expect("installed directory")
                    .epoch();
                tracing::info!(
                    epoch,
                    "recovered validator transport credentials from archive"
                );
            }
            Ok(())
        })
        .await?
    }

    async fn install_evidence(
        &self,
        epoch: u64,
        response: RecordResponse,
        trust: Arc<impl FinalityTrust + Send + Sync + 'static>,
    ) -> anyhow::Result<bool> {
        let archive = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut head = archive.head.lock();
            if head
                .directory
                .as_ref()
                .is_some_and(|directory| directory.epoch() >= epoch)
            {
                return Ok(false);
            }
            let expected = head
                .directory
                .as_ref()
                .map_or(Some(archive.anchor.activation_epoch), |directory| {
                    directory.epoch().checked_add(1)
                });
            anyhow::ensure!(
                expected == Some(epoch),
                "missing predecessor transport evidence"
            );
            let proof = serde_json::to_vec(&response)?;
            let directory = match head.directory.as_ref() {
                Some(previous) => {
                    archive
                        .store
                        .store_successor(previous, &proof, trust.as_ref())?
                }
                None => archive
                    .store
                    .store_activation(&archive.anchor, &proof, trust.as_ref())?,
            };
            head.directory = Some(directory);
            head.needs_install = archive.live.is_some();
            archive.install_pending(&mut head)
        })
        .await?
    }

    pub(crate) async fn persist(
        &self,
        revision: LightBlock,
        record: RecordProof,
    ) -> anyhow::Result<()> {
        let epoch = self
            .successor_epoch(revision.height)
            .ok_or_else(|| anyhow::anyhow!("transport capture outside an epoch boundary"))?;
        if record.value.is_none() {
            self.disable_if_pending(epoch);
            return Ok(());
        }
        let result = self
            .install_evidence(
                epoch,
                RecordResponse { revision, record },
                self.trust.clone(),
            )
            .await;
        if result.is_err() {
            self.disable_if_pending(epoch);
        }
        result.map(|_| ())
    }

    pub(crate) fn refresh_source(&self) -> Option<&str> {
        self.live.as_ref()?;
        self.archive_url.as_deref()
    }

    pub(crate) async fn refresh(&self, client: &VeraClient) -> anyhow::Result<()> {
        let result = self.refresh_from_archive(client).await;
        let epoch = self
            .head
            .lock()
            .directory
            .as_ref()
            .map(TransportDirectory::epoch);
        if let (Some(committee), Some(epoch)) = (&self.trust.committee, epoch) {
            committee.trust_through(epoch, Some(client)).await?;
        }
        if !matches!(result, Ok(true)) {
            self.retry_install().await?;
        }
        result.map(|_| ())
    }

    async fn refresh_from_archive(&self, client: &VeraClient) -> anyhow::Result<bool> {
        let epoch = self
            .head
            .lock()
            .directory
            .as_ref()
            .map_or(Some(self.anchor.activation_epoch), |directory| {
                directory.epoch().checked_add(1)
            });
        let Some(epoch) = epoch else { return Ok(false) };
        let Some(response) = client.fetch_archived_transport_evidence(epoch).await? else {
            return Ok(false);
        };
        let installed = match &self.trust.committee {
            Some(committee) => match committee.trust_through(epoch - 1, Some(client)).await? {
                Some(policy) => self.install_evidence(epoch, response, policy).await?,
                None => {
                    self.install_evidence(epoch, response, self.trust.clone())
                        .await?
                }
            },
            None => {
                self.install_evidence(epoch, response, self.trust.clone())
                    .await?
            }
        };
        if installed {
            tracing::info!(
                epoch,
                "recovered validator transport credentials from archive"
            );
        }
        Ok(installed)
    }

    pub(crate) fn evidence(
        &self,
        epoch: u64,
    ) -> Result<
        Option<vera_permission::RecordResponse>,
        vera_client::administration::Mldsa65EvidenceError,
    > {
        self.store.archived_evidence(&self.anchor, epoch)
    }
}

fn activation_pin(home: &Path, evidence: &Path) -> anyhow::Result<Option<ActivationPin>> {
    match File::open(home.join("transport-activation.json")) {
        Ok(file) => Ok(Some(serde_json::from_slice(&read(file, 4096)?)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound && !evidence.try_exists()? => {
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(feature = "post-quantum")]
pub(crate) fn install_takeover_boundary_proof(
    home: &Path,
    (genesis, epoch_length): (BlockId, NonZeroU64),
    epoch: u64,
    cut: vera_domain::TermCut,
    proof: &[u8],
    trust: &impl FinalityTrust,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        proof.len() <= vera_permission::RECORD_RESPONSE_BYTES,
        "transport proof exceeds its size limit"
    );
    let response: RecordResponse = serde_json::from_slice(proof)?;
    let boundary = trust.finalized_block(&response.revision)?;
    anyhow::ensure!(
        boundary.height == cut.height && boundary.id().0 == cut.block,
        "the certified transport proof differs from the takeover cut"
    );
    let directory = home.join("transport-evidence");
    let pin = activation_pin(home, &directory)?
        .ok_or_else(|| anyhow::anyhow!("the backup has no validator transport evidence pin"))?;
    anyhow::ensure!(
        !pin.capture_only && epoch > pin.activation_epoch.get(),
        "transport proof import requires a live successor directory"
    );
    let anchor = TransportAnchor {
        genesis,
        epoch_length,
        activation_epoch: pin.activation_epoch.get(),
        commitment: pin.commitment,
    };
    let store = TransportEvidenceStore::new(directory);
    let predecessor = store.restore(&anchor, epoch - 1, trust)?;
    store.store_successor(&predecessor, proof, trust)?;
    let archived = store
        .archived_evidence(&anchor, epoch)?
        .ok_or_else(|| anyhow::anyhow!("the transport successor is absent after import"))?;
    let archived = trust.finalized_block(&archived.revision)?;
    anyhow::ensure!(
        archived.height == cut.height && archived.id().0 == cut.block,
        "the installed transport proof differs from the takeover cut"
    );
    Ok(())
}

#[cfg(feature = "post-quantum")]
pub(crate) fn retired_boundary_proof(
    home: &Path,
    (genesis, epoch_length): (BlockId, NonZeroU64),
    epoch: u64,
    cut: vera_domain::TermCut,
    trust: &impl FinalityTrust,
) -> anyhow::Result<RecordResponse> {
    let evidence = home.join("transport-evidence");
    let pin = activation_pin(home, &evidence)?
        .ok_or_else(|| anyhow::anyhow!("the incumbent has no validator transport evidence pin"))?;
    let anchor = TransportAnchor {
        genesis,
        epoch_length,
        activation_epoch: pin.activation_epoch.get(),
        commitment: pin.commitment,
    };
    let store = TransportEvidenceStore::new(evidence);
    let proof = store.archived_evidence(&anchor, epoch)?.ok_or_else(|| {
        anyhow::anyhow!("missing validator transport proof at the retired boundary")
    })?;
    let bytes = serde_json::to_vec(&proof)?;
    if epoch == anchor.activation_epoch {
        TransportDirectory::verify_activation(&bytes, &anchor, trust)?;
    } else {
        store
            .restore(&anchor, epoch - 1, trust)?
            .verify_successor(&bytes, trust)?;
    }
    let boundary = trust.finalized_block(&proof.revision)?;
    anyhow::ensure!(
        boundary.height == cut.height && boundary.id().0 == cut.block,
        "validator transport proof differs from the certified retirement cut",
    );
    Ok(proof)
}

#[cfg(feature = "post-quantum")]
pub(crate) fn prepare_pin(
    home: &Path,
    activation_epoch: NonZeroU64,
    commitment: B256,
) -> anyhow::Result<()> {
    let expected = ActivationPin::local(activation_epoch, commitment, None);
    let evidence = home.join("transport-evidence");
    if let Some(installed) = activation_pin(home, &evidence)? {
        anyhow::ensure!(
            installed == expected,
            "the existing transport pin differs from the prepared pin"
        );
        return Ok(());
    }
    vera_cli::write_durable(
        home.join("transport-activation.json"),
        &serde_json::to_vec(&expected)?,
    )?;
    Ok(())
}

#[cfg(any(test, feature = "post-quantum"))]
pub(crate) fn install_pin_bundle(
    home: &Path,
    anchor: &TransportAnchor,
    through_epoch: NonZeroU64,
    proofs: &[Vec<u8>],
    trust: &impl FinalityTrust,
) -> anyhow::Result<()> {
    let activation_epoch = NonZeroU64::new(anchor.activation_epoch)
        .ok_or_else(|| anyhow::anyhow!("transport activation epoch must be nonzero"))?;
    let first_epoch = proofs
        .len()
        .checked_sub(1)
        .and_then(|offset| u64::try_from(offset).ok())
        .and_then(|offset| through_epoch.get().checked_sub(offset))
        .filter(|first| *first >= activation_epoch.get())
        .ok_or_else(|| {
            anyhow::anyhow!("transport proof bundle does not cover the specified epochs")
        })?;
    let expected = ActivationPin::local(activation_epoch, anchor.commitment, Some(through_epoch));
    let evidence = home.join("transport-evidence");
    let installed = activation_pin(home, &evidence)?;
    anyhow::ensure!(
        installed.as_ref().is_none_or(|installed| {
            installed.activation_epoch == expected.activation_epoch
                && installed.commitment == expected.commitment
                && installed.archive_url.is_none()
                && !installed.capture_only
        }),
        "the existing transport pin differs from the supplied pin",
    );
    anyhow::ensure!(
        installed
            .as_ref()
            .and_then(|pin| pin.through_epoch)
            .is_none_or(|prior| prior <= through_epoch),
        "cannot lower the existing transport evidence horizon",
    );
    let store = TransportEvidenceStore::new(&evidence);
    let prefix = if first_epoch == activation_epoch.get() {
        None
    } else {
        anyhow::ensure!(
            installed.is_some(),
            "transport proof suffix requires an installed pin and predecessor evidence",
        );
        Some(store.restore(anchor, first_epoch - 1, trust)?)
    };
    let mut verified = None;
    for proof in proofs {
        verified = Some(match verified.as_ref().or(prefix.as_ref()) {
            Some(previous) => previous.verify_successor(proof, trust)?,
            None => TransportDirectory::verify_activation(proof, anchor, trust)?,
        });
    }

    // A valid pin requires the entire horizon at startup. If evidence
    // persistence is interrupted, startup refuses and this install can retry.
    let pin_path = home.join("transport-activation.json");
    let pin_bytes = serde_json::to_vec(&expected)?;
    if installed.is_none() {
        vera_cli::write_durable(&pin_path, &pin_bytes)?;
    }
    fs::create_dir_all(&evidence)?;
    File::open(home)?.sync_all()?;
    let mut directory = prefix;
    for proof in proofs {
        directory = Some(match directory {
            Some(previous) => store.store_successor(&previous, proof, trust)?,
            None => store.store_activation(anchor, proof, trust)?,
        });
    }
    if installed.is_some_and(|installed| installed != expected) {
        vera_cli::write_durable(&pin_path, &pin_bytes)?;
    }
    Ok(())
}

#[cfg(feature = "post-quantum")]
pub(crate) fn verify_retirement_successor(
    home: &Path,
    epoch_length: NonZeroU64,
    identity: &PublicKey,
    term: u64,
    epoch: u64,
    evidence: Option<&[u8]>,
    trust: &vera_domain::Mldsa65TransitionTrust,
) -> anyhow::Result<()> {
    let archive = home.join("transport-evidence");
    let Some(pin) = activation_pin(home, &archive)? else {
        anyhow::ensure!(
            evidence.is_none(),
            "planned transport retirement requires an installed transport pin"
        );
        return Ok(());
    };
    let activation = pin.activation_epoch.get();
    anyhow::ensure!(
        !pin.capture_only && epoch > activation,
        "transport must be active before arming retirement"
    );
    let evidence = evidence.ok_or_else(|| {
        anyhow::anyhow!("planned retirement requires the transport successor publication")
    })?;
    let anchor = TransportAnchor {
        genesis: trust.genesis(),
        epoch_length,
        activation_epoch: activation,
        commitment: pin.commitment,
    };
    let predecessor = TransportEvidenceStore::new(archive).restore(&anchor, epoch - 1, trust)?;
    let (successor, publication) = predecessor.verify_successor_publication(evidence, trust)?;
    anyhow::ensure!(
        publication.term == term,
        "transport successor publication belongs to another term"
    );
    let key = |directory: &TransportDirectory| {
        directory
            .identities()
            .iter()
            .find(|(name, _)| name == identity)
            .map(|(_, key)| *key)
    };
    anyhow::ensure!(
        key(&predecessor).is_some()
            && key(&successor).is_some()
            && key(&predecessor) != key(&successor),
        "retirement requires a certified replacement transport key"
    );
    Ok(())
}

#[cfg(feature = "post-quantum")]
pub(crate) fn verify_active_custody(
    home: &Path,
    anchor: (BlockId, NonZeroU64),
    next_epoch: u64,
    genesis: &vera_genesis::VeraGenesis,
    identity: &PublicKey,
    seed: &crate::TransportSeed,
    trust: &impl FinalityTrust,
) -> anyhow::Result<()> {
    let evidence = home.join("transport-evidence");
    let Some(pin) = activation_pin(home, &evidence)? else {
        return verify_genesis_transport_custody(home, genesis, identity, seed);
    };
    let activation = pin.activation_epoch.get();
    if pin.capture_only {
        anyhow::ensure!(
            next_epoch < activation,
            "transport capture mode cannot reopen at or after activation"
        );
        return verify_genesis_transport_custody(home, genesis, identity, seed);
    }
    if pin.through_epoch.is_none()
        && next_epoch < activation
        && !evidence.join("activation.json").try_exists()?
    {
        return verify_genesis_transport_custody(home, genesis, identity, seed);
    }
    let anchor = TransportAnchor {
        genesis: anchor.0,
        epoch_length: anchor.1,
        activation_epoch: activation,
        commitment: pin.commitment,
    };
    let epoch = next_epoch.max(pin.through_epoch.map_or(activation, NonZeroU64::get));
    let store = TransportEvidenceStore::new(evidence);
    let directory = store.restore(&anchor, epoch, trust)?;
    let directory = store.restore_local_successors(directory, trust)?;
    verify_directory_transport_custody(home, &directory, identity, seed)
}

#[cfg(feature = "post-quantum")]
fn verify_genesis_transport_custody(
    home: &Path,
    genesis: &vera_genesis::VeraGenesis,
    identity: &PublicKey,
    seed: &crate::TransportSeed,
) -> anyhow::Result<()> {
    let key = genesis
        .validator_transport_keys()?
        .and_then(|mut keys| keys.remove(identity))
        .ok_or_else(|| anyhow::anyhow!("no genesis transport key for this validator"))?;
    ValidatorUpgrader::load_transport_seed(home, &key, Some(seed))?;
    Ok(())
}

#[cfg(any(test, feature = "post-quantum"))]
pub(crate) fn verify_planned_promotion(
    home: &Path,
    (genesis, epoch_length): (BlockId, NonZeroU64),
    cut: vera_domain::TermCut,
    identity: &PublicKey,
    genesis_key: Option<&TransportPublicKey>,
    seed: Option<&crate::TransportSeed>,
    trust: &impl FinalityTrust,
) -> anyhow::Result<()> {
    let evidence = home.join("transport-evidence");
    let Some(pin) = activation_pin(home, &evidence)? else {
        if let Some(key) = genesis_key {
            ValidatorUpgrader::load_transport_seed(home, key, seed)?;
        } else {
            anyhow::ensure!(
                seed.is_none(),
                "a staged validator transport seed requires a certified transport directory"
            );
        }
        return Ok(());
    };
    let next_height = cut
        .height
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("transport height overflow"))?;
    let epoch = next_height / epoch_length.get();
    anyhow::ensure!(
        next_height % epoch_length.get() == 0
            && epoch >= pin.activation_epoch.get()
            && pin
                .through_epoch
                .is_none_or(|through| through.get() <= epoch)
            && !pin.capture_only,
        "planned takeover requires live pinned transport coverage at its exact epoch",
    );
    let seed =
        seed.ok_or_else(|| anyhow::anyhow!("planned takeover requires a host transport seed"))?;
    let anchor = TransportAnchor {
        genesis,
        epoch_length,
        activation_epoch: pin.activation_epoch.get(),
        commitment: pin.commitment,
    };
    let store = TransportEvidenceStore::new(evidence);
    let evidence = store.archived_evidence(&anchor, epoch)?.ok_or_else(|| {
        anyhow::anyhow!("planned takeover requires local certified transport boundary evidence")
    })?;
    let boundary = trust.finalized_block(&evidence.revision)?;
    anyhow::ensure!(
        boundary.height == cut.height && boundary.id().0 == cut.block,
        "the certified transport boundary differs from the takeover cut",
    );
    let evidence = serde_json::to_vec(&evidence)?;
    let directory = if epoch == anchor.activation_epoch {
        TransportDirectory::verify_activation(&evidence, &anchor, trust)?
    } else {
        store
            .restore(&anchor, epoch - 1, trust)?
            .verify_successor(&evidence, trust)?
    };
    let directory = store.restore_local_successors(directory, trust)?;
    anyhow::ensure!(
        directory.epoch() == epoch,
        "the local transport archive has advanced beyond the planned takeover cut",
    );
    verify_directory_transport_custody(home, &directory, identity, seed)
}

#[cfg(feature = "post-quantum")]
pub(crate) fn verify_recovered_promotion_transport(
    home: &Path,
    (genesis, epoch_length): (BlockId, NonZeroU64),
    epoch: u64,
    identity: &PublicKey,
    genesis_key: Option<&TransportPublicKey>,
    seed: Option<&crate::TransportSeed>,
    trust: &impl FinalityTrust,
) -> anyhow::Result<()> {
    let evidence = home.join("transport-evidence");
    let Some(pin) = activation_pin(home, &evidence)? else {
        if let Some(key) = genesis_key {
            ValidatorUpgrader::load_transport_seed(home, key, seed)?;
        } else {
            anyhow::ensure!(
                seed.is_none(),
                "a staged validator transport seed requires a certified transport directory"
            );
        }
        return Ok(());
    };
    anyhow::ensure!(
        !pin.capture_only
            && epoch >= pin.activation_epoch.get()
            && pin
                .through_epoch
                .is_none_or(|through| through.get() <= epoch),
        "recovered promotion requires live transport coverage at the current epoch",
    );
    let anchor = TransportAnchor {
        genesis,
        epoch_length,
        activation_epoch: pin.activation_epoch.get(),
        commitment: pin.commitment,
    };
    let store = TransportEvidenceStore::new(evidence);
    let directory = store.restore(&anchor, epoch, trust)?;
    let directory = store.restore_local_successors(directory, trust)?;
    anyhow::ensure!(
        directory.epoch() == epoch,
        "the local transport archive has advanced beyond the recovered head",
    );
    let seed = seed.ok_or_else(|| {
        anyhow::anyhow!("recovered promotion requires a protected validator transport seed")
    })?;
    verify_directory_transport_custody(home, &directory, identity, seed)
}

#[cfg(any(test, feature = "post-quantum"))]
fn verify_directory_transport_custody(
    home: &Path,
    directory: &TransportDirectory,
    identity: &PublicKey,
    seed: &crate::TransportSeed,
) -> anyhow::Result<()> {
    let (_, key) = directory
        .identities()
        .iter()
        .find(|(participant, _)| participant == identity)
        .ok_or_else(|| anyhow::anyhow!("no certified transport key for this validator"))?;
    let key = TransportPublicKey::decode(Copying(key))
        .map_err(|_| anyhow::anyhow!("invalid certified validator transport key"))?;
    ValidatorUpgrader::load_transport_seed(home, &key, Some(seed))?;
    Ok(())
}

pub(crate) async fn load(
    home: &Path,
    upgrader: ValidatorUpgrader,
    genesis: BlockId,
    epoch_length: NonZeroU64,
    executed_height: u64,
    trust: Arc<TransportFinality>,
) -> anyhow::Result<Option<TransportArchive>> {
    let evidence = home.join("transport-evidence");
    let Some(pin) = activation_pin(home, &evidence)? else {
        return Ok(None);
    };
    let required = executed_height
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("transport height overflow"))?
        / epoch_length.get();
    let anchor = TransportAnchor {
        genesis,
        epoch_length,
        activation_epoch: pin.activation_epoch.get(),
        commitment: pin.commitment,
    };
    let store = TransportEvidenceStore::new(&evidence);
    fs::create_dir_all(&evidence)?;
    File::open(home)?.sync_all()?;
    let mut archive = TransportArchive {
        anchor,
        store: store.clone(),
        trust: trust.clone(),
        head: Arc::default(),
        live: (!pin.capture_only).then(|| (home.to_owned(), upgrader.clone())),
        archive_url: pin.archive_url.clone(),
    };
    if pin.capture_only {
        anyhow::ensure!(
            required < anchor.activation_epoch,
            "cannot start classical discovery at or after transport activation"
        );
        return Ok(Some(archive));
    }
    if pin.through_epoch.is_none()
        && required < anchor.activation_epoch
        && !evidence.join("activation.json").try_exists()?
    {
        return Ok(Some(archive));
    }
    let epoch = required.max(
        pin.through_epoch
            .map_or(anchor.activation_epoch, NonZeroU64::get),
    );
    let directory = if let Some(url) = pin.archive_url {
        VeraClient::new(url)
            .restore_transport_from_archive(&store, &anchor, epoch, trust.clone())
            .await?
    } else {
        let local = store.clone();
        let trust = trust.clone();
        tokio::task::spawn_blocking(move || local.restore(&anchor, epoch, trust.as_ref())).await??
    };
    let directory = tokio::task::spawn_blocking(move || {
        store.restore_local_successors(directory, trust.as_ref())
    })
    .await??;
    upgrader.install(home, genesis, &directory)?;
    archive.head = Arc::new(parking_lot::Mutex::new(ArchiveHead {
        directory: Some(directory),
        ..ArchiveHead::default()
    }));
    Ok(Some(archive))
}

pub(crate) fn read_cached_device_transport(
    home: &Path,
) -> anyhow::Result<Option<DeviceTransportEvidence>> {
    let maximum =
        vera_domain::LIGHT_BLOCK_RESPONSE_BYTES + vera_permission::RECORD_PROOF_BYTES + 1024;
    match File::open(home.join("device-transport-proof.json")) {
        Ok(file) => Ok(Some(serde_json::from_slice(&read(file, maximum)?)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn read(file: File, max: usize) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() <= max,
        "transport configuration or proof exceeds byte limit"
    );
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct PendingRead;

    impl Receiver for PendingRead {
        type Error = cups::Error;

        async fn recv(&mut self) -> Result<IoBufs, Self::Error> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn rotation_retires_an_idle_session_and_rejects_the_next_receive() {
        let upgrader = ValidatorUpgrader::new(ed25519::PrivateKey::from_seed(0));
        let generation = upgrader.current().unwrap();
        let (_, lease) = generation
            .suite(&upgrader.name(), &DevicePeers::new())
            .unwrap();
        let mut stream = lease.session(PendingRead).unwrap();
        {
            let receive = stream.recv();
            tokio::pin!(receive);
            assert!(futures::poll!(receive.as_mut()).is_pending());
            upgrader.disable();
            assert!(matches!(receive.await, Err(SessionError::Retired)));
        }
        assert!(matches!(upgrader.current(), Err(HandshakeError::Retired)));
        assert!(matches!(stream.recv().await, Err(SessionError::Retired)));
    }

    #[test]
    fn finalized_device_removal_retires_only_its_authenticated_sessions() {
        use commonware_runtime::{Runner as _, Supervisor as _, deterministic, mocks};
        use ed25519_dalek::Signer as _;
        use vera_crypto::mldsa65::SigningKey;
        use vera_modules::{
            types::Timestamp,
            vera::{
                administration::{
                    AdministrativeCommand, AdministrativeRequest, OperatorApproval, OperatorPolicy,
                    SignedAdministrativeRequest,
                },
                devices::DeviceTransportEnrollment,
            },
        };

        let runtime = deterministic::Runner::new(
            deterministic::Config::default().with_timeout(Some(Duration::from_secs(20))),
        );
        runtime.start(|context| async move {
            let genesis = BlockId(B256::repeat_byte(7));
            let scope = TransportScope::Runtime(genesis);
            let validator = ValidatorUpgrader::new(ed25519::PrivateKey::from_seed(21));
            let peer = ValidatorUpgrader::new(ed25519::PrivateKey::from_seed(22));
            let device = ValidatorUpgrader::new(ed25519::PrivateKey::from_seed(23));
            let device_name: [u8; 32] = device.name().as_ref().try_into().unwrap();

            let provisioned = |upgrader: &ValidatorUpgrader, seed: [u8; 32]| {
                let home = tempfile::tempdir().unwrap();
                let directory = home.path().join("mldsa65-transport");
                fs::create_dir(&directory).unwrap();
                let key = TransportKey::decode(Copying(seed.as_slice()))
                    .unwrap()
                    .public_key();
                let id = hex::encode(Sha256::hash(&[key.as_ref()]).0);
                vera_cli::write_private(directory.join(format!("{id}.seed")), &seed).unwrap();
                (home, (upgrader.name(), key))
            };
            let (validator_home, validator_binding) = provisioned(&validator, [31; 32]);
            let (peer_home, peer_binding) = provisioned(&peer, [32; 32]);
            let (device_home, device_binding) = provisioned(&device, [33; 32]);
            let directory = BTreeMap::from([validator_binding, peer_binding]);
            validator
                .install_hybrid(validator_home.path(), scope, directory.clone())
                .unwrap();
            peer.install_hybrid(peer_home.path(), scope, directory.clone())
                .unwrap();
            let mut device_directory = directory;
            device_directory.insert(device_binding.0, device_binding.1);
            device
                .install_hybrid(device_home.path(), scope, device_directory)
                .unwrap();

            let operator = ed25519_dalek::SigningKey::from_bytes(&[50; 32]);
            let modules = SharedModuleState::default();
            modules
                .write()
                .unwrap()
                .vera
                .initialize_administration(OperatorPolicy {
                    threshold: 1,
                    keys: vec![
                        vera_crypto::actor::ed25519_did(&operator.verifying_key().to_bytes())
                            .unwrap(),
                    ],
                })
                .unwrap();
            let apply = |sequence, command| {
                let request = AdministrativeRequest {
                    genesis_id: genesis.0.0,
                    sequence,
                    expires_at: 100,
                    command,
                };
                let signature = operator.sign(&request.signing_digest().unwrap()).to_bytes();
                let approved = SignedAdministrativeRequest {
                    request,
                    approvals: vec![OperatorApproval {
                        signer: 0,
                        signature: hex::encode(signature),
                        webauthn: None,
                    }],
                };
                let mut modules = modules.write().unwrap();
                let modules = &mut *modules;
                modules
                    .vera
                    .apply_administrative_request(
                        &mut modules.acp,
                        genesis.0.0,
                        &Timestamp {
                            seconds: sequence + 10,
                            block_height: sequence + 1,
                        },
                        &approved,
                    )
                    .unwrap();
            };
            apply(0, AdministrativeCommand::AddDevice(device_name));
            let mut rng = context.child("enrollment");
            let enrollment = DeviceTransportEnrollment::sign(
                &genesis.0.0,
                1,
                device_name,
                0,
                &SigningKey::from_seed(&[33; 32]),
                &mut rng,
            )
            .unwrap();
            apply(
                1,
                AdministrativeCommand::EnrollDeviceTransportKey(enrollment.encode()),
            );
            validator.refresh_device_transports(&modules, 2);

            let connect = |dialer: ValidatorUpgrader, label: &'static str| {
                let server = validator.clone();
                let server_name = server.name();
                let expected = dialer.name();
                let ctx = context.child(label);
                async move {
                    let (dial_sink, listen_stream) = mocks::Channel::init();
                    let (listen_sink, dial_stream) = mocks::Channel::init();
                    futures::join!(
                        dialer.dial(
                            ctx.child("dial"),
                            b"transport",
                            64,
                            server_name.clone(),
                            PeerName(server_name),
                            dial_stream,
                            dial_sink,
                        ),
                        server.listen(
                            ctx.child("listen"),
                            b"transport",
                            64,
                            |name| async move {
                                (name == expected).then(|| NonEmptyVec::new(PeerName(name)))
                            },
                            listen_stream,
                            listen_sink,
                        ),
                    )
                }
            };
            let (dial, listen) = connect(device.clone(), "device").await;
            let (mut device_sender, _) = dial.unwrap();
            let (_, _, _, mut device_receiver) = listen.unwrap();
            let (dial, listen) = connect(peer.clone(), "validator").await;
            let (mut validator_sender, _) = dial.unwrap();
            let (_, _, _, mut validator_receiver) = listen.unwrap();

            device_sender.send(b"before removal").await.unwrap();
            assert_eq!(
                device_receiver.recv().await.unwrap().coalesce(),
                b"before removal"
            );

            apply(2, AdministrativeCommand::RemoveDevice(device_name));
            validator.refresh_device_transports(&modules, 3);
            assert!(matches!(
                device_receiver.recv().await,
                Err(SessionError::Retired)
            ));
            let (_, reconnect) = connect(device, "revoked").await;
            assert!(reconnect.is_err());
            validator_sender.send(b"still connected").await.unwrap();
            assert_eq!(
                validator_receiver.recv().await.unwrap().coalesce(),
                b"still connected"
            );
        });
    }
}
