//! The handshake a node authenticates its peers with, one suite per peer.
//!
//! The node holds its Ed25519 identity for the classical suite from the
//! start and adds its certified ML-DSA-65 transport key for the hybrid
//! suite once a directory names it; installing a key changes no session.
//! Each tracked peer set registers a suite per peer
//! ([`ValidatorUpgrader::suites`]), and Commonware's discovery dials, accepts
//! and closes connections by the suites of the sets it tracks.

use std::{
    collections::BTreeMap, future::Future, io::Read as _, path::Path, sync::Arc, time::Duration,
};

use alloy_primitives::B256;
use commonware_codec::{Copying, DecodeExt as _};
use commonware_cryptography::{
    ChaCha20Poly1305, Hasher as _, Signer as _, ed25519, sha256::Sha256,
};
use commonware_cryptography_ml_dsa::{self as ml_dsa, MlDsa65};
use commonware_p2p::{Ingress, TrackedPeers, authenticated::discovery};
use commonware_runtime::{Clock, IoBufs, Sink, Stream};
use commonware_stream::{
    Admission, Entry, Receiver, Sender, Upgrader,
    cups::{self, Cups},
    sake,
};
use commonware_utils::{NonEmptyBytes, ordered::Map};
use rand_core10::CryptoRng;
use tokio_util::sync::CancellationToken;
use vera_client::{
    VeraClient, devices::DeviceTransportKey, validator_transport::TransportDirectory,
};
use vera_domain::{BlockId, FinalityTrust, PublicKey};
use vera_modules::SharedModuleState;
use zeroize::Zeroizing;

use super::open_sessions::OpenSessions;
use crate::{
    peer_kem::HybridKem,
    transport_suites::{CLASSICAL_SCHEME, HYBRID_SCHEME, PeerSuite, SuitePlan, TransportPublicKey},
};

type Wire = Cups<sake::Sake<PublicKey>, ChaCha20Poly1305>;
pub(super) type TransportKey = ml_dsa::PrivateKey<MlDsa65>;

/// What a network's handshakes are bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TransportScope {
    /// The launch configuration of a genesis ceremony.
    Bootstrap(B256),
    /// The genesis block of a running deployment.
    Runtime(BlockId),
}

impl TransportScope {
    /// The namespace both suites of the network run under.
    ///
    /// SAKE commits each suite's scheme byte and names, which separates the
    /// suites; the namespace binds both to the deployment, and a listener
    /// accepts either under one namespace.
    pub(crate) fn namespace(self, base: &[u8]) -> Vec<u8> {
        let (domain, commitment): (&[u8], B256) = match self {
            Self::Bootstrap(id) => (b"/bootstrap/v1/", id),
            Self::Runtime(id) => (b"/runtime/v1/", id.0),
        };
        [base, domain, commitment.as_slice()].concat()
    }
}

struct DevicePeer {
    genesis: [u8; 32],
    admission: u64,
    key: TransportPublicKey,
    retired: CancellationToken,
}

type DevicePeers = BTreeMap<PublicKey, Arc<DevicePeer>>;

/// What ends a session: this node's credentials being retired, or the
/// certified transport key of the device it authenticated being replaced.
#[derive(Clone)]
struct SessionLease {
    local: CancellationToken,
    device: Option<Arc<DevicePeer>>,
    /// Held so the session is listed as open until its last half drops.
    _open: Option<Arc<super::open_sessions::SessionRecord>>,
}

impl SessionLease {
    /// The lease of the session opened with `peer` under `suite`, listed in
    /// `sessions` while it is open.
    fn opened(
        self,
        sessions: &OpenSessions,
        peer: PublicKey,
        suite: PeerSuite,
    ) -> Result<Self, HandshakeError> {
        let local = self.local.child_token();
        let record = sessions
            .open(peer, suite, local.clone())
            .ok_or(HandshakeError::Retired)?;
        Ok(Self {
            local,
            _open: Some(Arc::new(record)),
            ..self
        })
    }

    fn is_retired(&self) -> bool {
        self.local.is_cancelled()
            || self
                .device
                .as_ref()
                .is_some_and(|device| device.retired.is_cancelled())
    }

    async fn retired(&self) {
        match &self.device {
            Some(device) => {
                tokio::select! {
                    () = self.local.cancelled() => {},
                    () = device.retired.cancelled() => {},
                }
            }
            None => self.local.cancelled().await,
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

struct LocalDeviceCredential {
    height: u64,
    binding: DeviceTransportKey,
    retired: CancellationToken,
}

#[derive(Clone)]
enum LocalTransport {
    Validator,
    Backup(Option<Arc<LocalDeviceCredential>>),
    Probe,
}

/// The handshake configurations this node signs with.
struct Credentials {
    wire: Wire,
    hybrid: Option<TransportPublicKey>,
}

type Refresh = Arc<parking_lot::Mutex<Option<Box<dyn Fn() + Send>>>>;

#[derive(Clone)]
pub(crate) struct ValidatorUpgrader {
    identity: ed25519::PrivateKey,
    scope: TransportScope,
    local: LocalTransport,
    host: crate::HostTransport,
    credentials: Arc<parking_lot::RwLock<Arc<Credentials>>>,
    retired: CancellationToken,
    plan: SuitePlan,
    staged_probe: bool,
    home_term_cut: Option<u64>,
    devices: Arc<parking_lot::RwLock<Arc<DevicePeers>>>,
    refresh: Refresh,
    sessions: OpenSessions,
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
    pub(crate) fn new(identity: ed25519::PrivateKey, scope: TransportScope) -> Self {
        let credentials = Credentials::new(&identity, None);
        Self {
            identity,
            scope,
            local: LocalTransport::Validator,
            host: crate::HostTransport::default(),
            credentials: Arc::new(parking_lot::RwLock::new(Arc::new(credentials))),
            retired: CancellationToken::new(),
            plan: SuitePlan::default(),
            staged_probe: false,
            home_term_cut: None,
            devices: Arc::default(),
            refresh: Arc::default(),
            sessions: OpenSessions::default(),
        }
    }

    pub(crate) const fn scope(&self) -> TransportScope {
        self.scope
    }

    pub(crate) fn with_host_transport(mut self, host: crate::HostTransport) -> Self {
        self.host = host;
        self
    }

    /// Register the tracked peer sets again with `refresh` whenever the
    /// suites they register change.
    pub(crate) fn on_suites_changed(&self, refresh: impl Fn() + Send + 'static) {
        *self.refresh.lock() = Some(Box::new(refresh));
    }

    fn suites_changed(&self) {
        if let Some(refresh) = self.refresh.lock().as_ref() {
            refresh();
        }
    }

    pub(crate) async fn with_backup_credential(
        mut self,
        home: &Path,
        genesis: BlockId,
        minimum: u64,
        account_cut_proof: Option<vera_permission::RecordResponse>,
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
        let mut cached = super::read_cached_device_transport(home)?;
        if let Some(proof) =
            account_cut_proof.map(vera_client::devices::DeviceTransportEvidence::from)
            && cached
                .as_ref()
                .is_none_or(|cached| cached.height() < proof.height())
        {
            // This proof was carried in the account term. Use the same
            // credential checks as a proof read from disk.
            cached = Some(proof);
        }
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
                retired: self.retired.clone(),
            })
        });
        self.local = LocalTransport::Backup(credential);
        Ok(self)
    }

    pub(crate) fn refresh_device_transports(&self, modules: &SharedModuleState, height: u64) {
        if self.home_term_cut.is_some_and(|cut| height < cut) {
            return;
        }
        let changed = {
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
            let mut changed = known.len() != next.len();
            for (name, old) in known.iter() {
                if next.get(name).is_none_or(|peer| !Arc::ptr_eq(old, peer)) {
                    old.retired.cancel();
                    changed = true;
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
            }
            *known = Arc::new(next);
            changed
        };
        if changed {
            self.suites_changed();
        }
    }

    pub(crate) fn device_transport_proof_height(&self) -> Option<u64> {
        match &self.local {
            LocalTransport::Backup(Some(credential)) => Some(credential.height),
            _ => None,
        }
    }

    /// Whether this node signs the hybrid suite: a certified directory or
    /// device binding names its key and it holds the seed.
    pub(crate) fn signs_hybrid(&self) -> bool {
        self.credentials.read().hybrid.is_some()
    }

    /// The suite of each open session, by peer.
    pub(crate) fn open_sessions(&self) -> std::collections::BTreeMap<PublicKey, PeerSuite> {
        self.sessions.suites()
    }

    /// Whether any certified transport directory is installed.
    pub(crate) fn is_hybrid(&self) -> bool {
        self.plan.is_active()
    }

    /// Activate a home term with the holder's certified transport key.
    /// Each participant signs with its own independently certified device seed.
    #[cfg(feature = "post-quantum")]
    pub(crate) fn with_home_term(
        mut self,
        home: &Path,
        epoch: u64,
        cut: u64,
        holder: PublicKey,
        binding: &DeviceTransportKey,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            self.scope == TransportScope::Runtime(BlockId(B256::from(binding.genesis_id)))
                && !self.plan.is_active(),
            "home transport term conflicts with the deployment's transport directory"
        );
        let holder_key = TransportPublicKey::decode(Copying(binding.public_key.as_slice()))?;
        let key = if self.identity.public_key() == holder {
            holder_key.clone()
        } else {
            let LocalTransport::Backup(Some(credential)) = &self.local else {
                anyhow::bail!("home transport requires this backup's certified device key");
            };
            anyhow::ensure!(
                !credential.retired.is_cancelled(),
                "home transport device key is retired"
            );
            TransportPublicKey::decode(Copying(credential.binding.public_key.as_slice()))?
        };
        let signer = Self::load_transport_seed(home, &key, self.host.device.as_ref())?;
        *self.credentials.write() = Arc::new(Credentials::new(&self.identity, Some(signer)));
        let peer = Arc::new(DevicePeer {
            genesis: binding.genesis_id,
            admission: binding.admission,
            key: holder_key,
            retired: CancellationToken::new(),
        });
        if self.identity.public_key() == holder {
            self.retired = peer.retired.child_token();
        }
        *self.devices.write() = Arc::new(BTreeMap::from([(holder, peer)]));
        self.plan.insert(epoch, BTreeMap::new());
        self.home_term_cut = Some(cut);
        Ok(self)
    }

    /// Install a certified directory together with its predecessor.
    pub(crate) fn install_with_predecessor(
        &self,
        home: &Path,
        genesis: BlockId,
        predecessor: Option<&TransportDirectory>,
        directory: &TransportDirectory,
    ) -> anyhow::Result<()> {
        let decode = |directory: &TransportDirectory| {
            directory
                .identities()
                .iter()
                .map(|(name, key)| {
                    let key = TransportPublicKey::decode(Copying(key)).map_err(|_| {
                        anyhow::anyhow!("invalid certified validator transport key")
                    })?;
                    Ok((name.clone(), key))
                })
                .collect::<anyhow::Result<BTreeMap<_, _>>>()
        };
        let peers = decode(directory)?;
        let predecessor = predecessor
            .map(|previous| Ok::<_, anyhow::Error>((previous.epoch(), decode(previous)?)))
            .transpose()?;
        self.install_directory_pair(
            home,
            TransportScope::Runtime(genesis),
            predecessor,
            directory.epoch(),
            peers,
        )?;
        tracing::info!(
            epoch = directory.epoch(),
            "installed certified hybrid validator transport credentials"
        );
        Ok(())
    }

    /// Install the transport directory that takes effect at `epoch`: the
    /// sets of that epoch and later register its keys, and this node signs
    /// the hybrid suite with its own key once the directory names it.
    pub(crate) fn install_directory(
        &self,
        home: &Path,
        scope: TransportScope,
        epoch: u64,
        peers: BTreeMap<PublicKey, TransportPublicKey>,
    ) -> anyhow::Result<()> {
        self.install_directory_pair(home, scope, None, epoch, peers)
    }

    fn install_directory_pair(
        &self,
        home: &Path,
        scope: TransportScope,
        predecessor: Option<(u64, BTreeMap<PublicKey, TransportPublicKey>)>,
        epoch: u64,
        peers: BTreeMap<PublicKey, TransportPublicKey>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            scope == self.scope,
            "transport directory belongs to another deployment"
        );
        let local = self.identity.public_key();
        let key = match &self.local {
            LocalTransport::Validator => peers.get(&local).cloned(),
            LocalTransport::Backup(credential) => {
                let local = credential.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("hybrid backup requires a certified device transport proof")
                })?;
                anyhow::ensure!(
                    scope == TransportScope::Runtime(BlockId(B256::from(local.binding.genesis_id)))
                        && !local.retired.is_cancelled(),
                    "backup transport credential is retired or belongs to another deployment"
                );
                Some(TransportPublicKey::decode(Copying(
                    local.binding.public_key.as_slice(),
                ))?)
            }
            LocalTransport::Probe => None,
        };
        let signing = match key {
            Some(key) if self.credentials.read().hybrid.as_ref() != Some(&key) => {
                let seed = match self.local {
                    LocalTransport::Validator => self.host.validator.as_ref(),
                    _ => self.host.device.as_ref(),
                };
                let signer = Self::load_transport_seed(home, &key, seed)?;
                *self.credentials.write() =
                    Arc::new(Credentials::new(&self.identity, Some(signer)));
                true
            }
            _ => false,
        };
        let planned = self.plan.install(predecessor, epoch, peers);
        if planned || signing {
            self.suites_changed();
        }
        Ok(())
    }

    pub(super) fn load_transport_seed(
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

    /// The first dial can precede registration of the first tracked set.
    pub(crate) fn bootstrappers(
        &self,
        addresses: &[(PublicKey, std::net::SocketAddr)],
    ) -> Vec<discovery::Bootstrapper<PublicKey, PeerSuite>> {
        let local = self.name();
        addresses
            .iter()
            .filter(|(peer, _)| *peer != local)
            .filter_map(|(peer, address)| {
                let suite = self.suite(u64::MAX, peer, false)?;
                self.sessions.bootstrapper(peer.clone(), suite.clone());
                Some((peer.clone(), Ingress::Socket(*address), suite))
            })
            .collect()
    }

    pub(crate) fn retain_sessions(&self, sets: &[crate::transport_cutoff::RetainedSet]) {
        self.sessions.retain(|peer| {
            let mut allowed = None;
            for (_, peers, suites) in sets.iter().rev() {
                if peers.primary.position(peer).is_none()
                    && peers.secondary.position(peer).is_none()
                {
                    continue;
                }
                let allowed = allowed.get_or_insert_with(Vec::new);
                if let Some(suite) = suites
                    .primary
                    .get_value(peer)
                    .or_else(|| suites.secondary.get_value(peer))
                    && !allowed.contains(suite)
                {
                    allowed.push(suite.clone());
                }
            }
            allowed
        });
    }

    /// The suite a set of `epoch` registers for `peer`, or `None` for a
    /// device the set does not admit.
    ///
    /// A set of an epoch more than one before the newest directory, as a
    /// node that restarts or joins behind registers, takes the newest
    /// directory: its peers have moved past both. Before any directory, and
    /// while this node cannot sign the hybrid suite, every peer is classical. Under a directory a validator it
    /// names is hybrid and one it does not is classical; a device is hybrid
    /// under its certified key and not admitted without one.
    fn suite(&self, epoch: u64, peer: &PublicKey, device: bool) -> Option<PeerSuite> {
        // Startup has crossed the certified cut. Retained sets must not
        // offer a classical handshake for the same successor.
        let epoch = if self.home_term_cut.is_some() {
            u64::MAX
        } else {
            self.plan.effective(epoch)
        };
        let Some(directory) = self.plan.at(epoch) else {
            return Some(PeerSuite::Classical);
        };
        if self.credentials.read().hybrid.is_none() {
            return Some(PeerSuite::Classical);
        }
        if let Some(key) = directory.get(peer) {
            return Some(PeerSuite::hybrid(key.clone()));
        }
        let TransportScope::Runtime(genesis) = self.scope else {
            return (!device).then_some(PeerSuite::Classical);
        };
        match self.devices.read().get(peer) {
            Some(bound) if bound.genesis == genesis.0.0 && !bound.retired.is_cancelled() => {
                Some(PeerSuite::hybrid(bound.key.clone()))
            }
            _ => (!device && self.home_term_cut.is_none()).then_some(PeerSuite::Classical),
        }
    }

    /// The suites a set of `epoch` registers for `peers`, including the
    /// account devices and incoming DKG players among the secondary peers.
    pub(crate) fn suites(
        &self,
        epoch: u64,
        peers: &TrackedPeers<commonware_utils::ordered::Set<PublicKey>>,
        account_devices: &[PublicKey],
    ) -> TrackedPeers<commonware_utils::ordered::Map<PublicKey, PeerSuite>> {
        let primary = Map::from_iter_dedup(
            peers
                .primary
                .iter()
                .filter_map(|peer| Some((peer.clone(), self.suite(epoch, peer, false)?))),
        );
        let secondary = Map::from_iter_dedup(peers.secondary.iter().filter_map(|peer| {
            let device = account_devices.contains(peer) || self.devices.read().contains_key(peer);
            Some((peer.clone(), self.suite(epoch, peer, device)?))
        }));
        TrackedPeers::new(primary, secondary)
    }

    /// The suite to reach the device `peer` under the newest directory.
    pub(crate) fn device_suite(&self, peer: &PublicKey) -> Option<PeerSuite> {
        self.suite(u64::MAX, peer, true)
    }

    /// A staged device can discover a successor that already activated
    /// hybrid transport. This does not change its consensus peer sets.
    pub(crate) fn staged_probe_suite(&self, peer: &PublicKey) -> Option<PeerSuite> {
        if !self.staged_probe {
            return None;
        }
        let TransportScope::Runtime(genesis) = self.scope else {
            return None;
        };
        self.devices
            .read()
            .get(peer)
            .filter(|peer| peer.genesis == genesis.0.0 && !peer.retired.is_cancelled())
            .map(|peer| PeerSuite::hybrid(peer.key.clone()))
    }

    /// Open a probe under the device's identity with the running deployment's transport rules.
    pub(crate) fn for_device_probe(
        &self,
        identity: ed25519::PrivateKey,
        home: &Path,
    ) -> anyhow::Result<Self> {
        self.check_credentials()?;
        let staged_probe = !self.plan.is_active() && self.host.device.is_some();
        let (signer, retired) = if self.plan.is_active() || staged_probe {
            let TransportScope::Runtime(genesis) = self.scope else {
                anyhow::bail!("term probes require the runtime transport domain");
            };
            let device = self
                .devices
                .read()
                .get(&identity.public_key())
                .cloned()
                .filter(|device| device.genesis == genesis.0.0 && !device.retired.is_cancelled())
                .ok_or_else(|| {
                    anyhow::anyhow!("term probe requires a certified device transport key")
                })?;
            let signer = Self::load_transport_seed(home, &device.key, self.host.device.as_ref())?;
            (Some(signer), device.retired.child_token())
        } else {
            (None, self.retired.child_token())
        };
        let credentials = Credentials::new(&identity, signer);
        Ok(Self {
            identity,
            scope: self.scope,
            local: LocalTransport::Probe,
            host: crate::HostTransport::default(),
            credentials: Arc::new(parking_lot::RwLock::new(Arc::new(credentials))),
            retired,
            plan: self.plan.clone(),
            staged_probe,
            home_term_cut: self.home_term_cut,
            devices: self.devices.clone(),
            refresh: Arc::default(),
            sessions: OpenSessions::default(),
        })
    }

    pub(crate) fn check_credentials(&self) -> Result<(), HandshakeError> {
        if self.retired.is_cancelled() {
            return Err(HandshakeError::Retired);
        }
        Ok(())
    }

    /// Retire this node's credentials: every session ends and no handshake starts.
    #[cfg(test)]
    pub(crate) fn disable(&self) {
        self.retired.cancel();
    }

    /// The lease of a session with `peer` under `suite`: a hybrid suite
    /// must carry the key a directory or the peer's device binding certifies.
    fn lease(&self, peer: &PublicKey, suite: &PeerSuite) -> Result<SessionLease, HandshakeError> {
        let device = match suite {
            PeerSuite::Hybrid(key) => {
                let device = self
                    .devices
                    .read()
                    .get(peer)
                    .filter(|device| device.key == **key)
                    .cloned();
                if device.is_none() && !self.plan.names(peer, key) {
                    return Err(HandshakeError::UnknownPeer);
                }
                device
            }
            PeerSuite::Classical if self.home_term_cut.is_some() => {
                return Err(HandshakeError::UnknownPeer);
            }
            PeerSuite::Classical => None,
        };
        let lease = SessionLease {
            local: self.retired.clone(),
            device,
            _open: None,
        };
        if lease.is_retired() {
            return Err(HandshakeError::Retired);
        }
        Ok(lease)
    }
}

impl Credentials {
    fn suite(
        &self,
        name: &PublicKey,
        suite: &PeerSuite,
    ) -> Option<crate::transport_suites::WireSuite> {
        use commonware_cryptography::Blake3;
        let wire = &self.wire;
        Some(match suite {
            PeerSuite::Classical => wire
                .entry(
                    wire.handshake
                        .named::<PublicKey, _, Blake3>(sake::X25519, CLASSICAL_SCHEME),
                    cups::Version::V1,
                )
                .suite(name),
            PeerSuite::Hybrid(key) => {
                self.hybrid.as_ref()?;
                wire.entry(
                    wire.handshake
                        .named::<TransportPublicKey, _, Blake3>(HybridKem, HYBRID_SCHEME),
                    cups::Version::V1,
                )
                .suite(key)
            }
        })
    }

    fn local(&self, peer: &PeerSuite, requested: Option<&PeerSuite>) -> Option<PeerSuite> {
        let own = match peer {
            PeerSuite::Classical => PeerSuite::Classical,
            PeerSuite::Hybrid(_) => PeerSuite::hybrid(self.hybrid.clone()?),
        };
        requested.is_none_or(|key| key == &own).then_some(own)
    }

    fn new(identity: &ed25519::PrivateKey, hybrid: Option<TransportKey>) -> Self {
        let mut keys = sake::Identity::<PublicKey>::new(identity.public_key())
            .with::<commonware_cryptography::Blake3>(identity.clone(), sake::X25519);
        let hybrid = hybrid.map(|signer| {
            let key = signer.public_key();
            keys = keys
                .clone()
                .with::<commonware_cryptography::Blake3>(signer, HybridKem);
            key
        });
        let handshake = sake::Sake::new(
            keys,
            Duration::from_secs(5),
            Duration::from_secs(10),
            commonware_parallel::Sequential,
        );
        Self {
            wire: Cups::new(handshake),
            hybrid,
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
    type Suite = PeerSuite;
    type Error = HandshakeError;
    type Sender<I: Stream, O: Sink> = TransportSession<<Wire as Upgrader>::Sender<I, O>>;
    type Receiver<I: Stream, O: Sink> = TransportSession<<Wire as Upgrader>::Receiver<I, O>>;

    fn name(&self) -> PublicKey {
        self.identity.public_key()
    }

    fn pairs(own: &PeerSuite, peer: &PeerSuite) -> bool {
        matches!(
            (own, peer),
            (PeerSuite::Classical, PeerSuite::Classical)
                | (PeerSuite::Hybrid(_), PeerSuite::Hybrid(_))
        )
    }

    async fn dial<C, I, O>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        peer: PublicKey,
        suite: PeerSuite,
        own: Option<PeerSuite>,
        stream: I,
        sink: O,
    ) -> Result<(PeerSuite, Self::Sender<I, O>, Self::Receiver<I, O>), HandshakeError>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        let lease = self.lease(&peer, &suite)?;
        let keys = self.credentials.read().clone();
        let own = keys
            .local(&suite, own.as_ref())
            .ok_or(HandshakeError::UnknownPeer)?;
        let local = keys
            .suite(&self.name(), &own)
            .ok_or(HandshakeError::UnknownPeer)?;
        let (authenticated, sender, receiver) = keys
            .wire
            .clone()
            .dial(
                context,
                namespace,
                max_message_size,
                peer.clone(),
                keys.suite(&peer, &suite)
                    .ok_or(HandshakeError::UnknownPeer)?,
                Some(local.clone()),
                stream,
                sink,
            )
            .await?;
        if authenticated != local {
            return Err(HandshakeError::UnknownPeer);
        }
        let lease = lease.opened(&self.sessions, peer, suite)?;
        Ok((own, lease.session(sender)?, lease.session(receiver)?))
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
            PeerSuite,
            PeerSuite,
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
        F: Future<Output = Admission<PeerSuite>> + Send,
    {
        self.check_credentials()?;
        let keys = self.credentials.read().clone();
        let name = self.name();
        let mut offered = Vec::new();
        let accepted = &mut offered;
        let (peer, authenticated, local, sender, receiver) = keys
            .wire
            .clone()
            .listen(
                context,
                namespace,
                max_message_size,
                |peer| async move {
                    let pairs = bouncer(peer.clone())
                        .await
                        .pairs
                        .into_iter()
                        .filter_map(|(suite, requested)| {
                            let own = keys.local(&suite, requested.as_ref())?;
                            let remote = keys.suite(&peer, &suite)?;
                            let local = keys.suite(&name, &own)?;
                            accepted.push((remote.clone(), local.clone(), suite, own));
                            Some((remote, Some(local)))
                        })
                        .collect();
                    Admission::new(pairs)
                },
                stream,
                sink,
            )
            .await?;
        let (_, _, suite, own) = offered
            .into_iter()
            .find(|(remote, own, _, _)| *remote == authenticated && *own == local)
            .ok_or(HandshakeError::UnknownPeer)?;
        let lease =
            self.lease(&peer, &suite)?
                .opened(&self.sessions, peer.clone(), suite.clone())?;
        Ok((
            peer,
            suite,
            own,
            lease.session(sender)?,
            lease.session(receiver)?,
        ))
    }
}

impl discovery::HasIdentity for ValidatorUpgrader {
    type Identity = Self;
    fn identity(&self) -> &Self {
        self
    }
}

impl discovery::Records<PublicKey, PeerSuite> for ValidatorUpgrader {
    fn signatures(&self) -> discovery::Signatures<PublicKey> {
        discovery::Signatures::NamedOnly {
            max_named_size: <ml_dsa::Signature<MlDsa65> as commonware_codec::FixedSize>::SIZE,
        }
    }
    fn sign(
        &self,
        own: &PeerSuite,
        namespace: NonEmptyBytes<'_>,
        message: &[u8],
    ) -> Option<commonware_runtime::IoBuf> {
        let keys = self.credentials.read().clone();
        let suite = keys.suite(&self.name(), own)?;
        discovery::Records::sign(keys.wire.handshake.identity(), &suite, namespace, message)
    }
    fn verify(
        &self,
        name: &PublicKey,
        peer: &PeerSuite,
        namespace: NonEmptyBytes<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        let keys = self.credentials.read().clone();
        keys.suite(name, peer).is_some_and(|suite| {
            discovery::Records::verify(
                keys.wire.handshake.identity(),
                name,
                &suite,
                namespace,
                message,
                signature,
            )
        })
    }
    fn scheme(&self, suite: &PeerSuite) -> Option<u8> {
        Some(match suite {
            PeerSuite::Classical => CLASSICAL_SCHEME,
            PeerSuite::Hybrid(_) => HYBRID_SCHEME,
        })
    }
}

#[cfg(test)]
#[path = "upgrader_tests.rs"]
mod tests;
