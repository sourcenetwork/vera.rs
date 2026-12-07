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
    validator_transport::{TransportAnchor, TransportDirectory, TransportEvidenceStore},
};
use vera_domain::{
    Block, BlockId, ConsensusPublicKey, FinalityTrust, LightBlock, LightBlockError, PublicKey,
};
use vera_modules::vera::mldsa65::{TRANSPORT_CHECKPOINT_KEY, successor_transport_checkpoint_key};
use vera_permission::{RecordProof, RecordResponse};
use zeroize::Zeroizing;

use crate::peer_kem::HybridKem;

type Wire = Cups<Multi<PublicKey>, ChaCha20Poly1305>;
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

#[derive(PartialEq, Eq)]
struct HybridPolicy {
    scope: TransportScope,
    peers: BTreeMap<PublicKey, TransportPublicKey>,
}

struct Generation {
    wire: Wire,
    hybrid: Option<HybridPolicy>,
    retired: CancellationToken,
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

    fn suite(&self, peer: &PublicKey) -> Option<WireSuite> {
        let version = Some(sake::Version::V1);
        let handshake = match &self.hybrid {
            Some(policy) => multi::Suite::new(policy.peers.get(peer)?.clone(), &HybridKem, version),
            None => multi::Suite::new(peer.clone(), &sake::X25519, version),
        };
        Some(cups::Suite {
            handshake,
            version: Some(cups::Version::V1),
        })
    }
}

#[derive(Clone)]
pub(crate) struct ValidatorUpgrader {
    identity: ed25519::PrivateKey,
    generation: Arc<parking_lot::RwLock<Option<Arc<Generation>>>>,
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
            Self::handshake(&identity).with(identity.clone(), sake::X25519, sake::Version::V1),
            cups::Version::V1,
        );
        Self {
            identity,
            generation: Arc::new(parking_lot::RwLock::new(Some(Arc::new(Generation {
                wire,
                hybrid: None,
                retired: CancellationToken::new(),
            })))),
        }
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
        let key = policy
            .peers
            .get(&local)
            .ok_or_else(|| anyhow::anyhow!("no certified transport key for this validator"))?;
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
        let wire = Cups::new(
            Self::handshake(&self.identity).with(signer, HybridKem, sake::Version::V1),
            cups::Version::V1,
        );
        if let Some(previous) = generation.replace(Arc::new(Generation {
            wire,
            hybrid: Some(policy),
            retired: CancellationToken::new(),
        })) {
            previous.retired.cancel();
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
    retired: CancellationToken,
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
            () = self.retired.cancelled() => Err(SessionError::Retired),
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
            () = self.retired.cancelled() => Err(SessionError::Retired),
            result = self.io.send_many(messages) => Ok(result?),
        }
    }
}

impl<T: Receiver<Error = cups::Error>> Receiver for TransportSession<T> {
    type Error = SessionError;

    async fn recv(&mut self) -> Result<IoBufs, Self::Error> {
        tokio::select! {
            biased;
            () = self.retired.cancelled() => Err(SessionError::Retired),
            result = self.io.recv() => {
                let message = result?;
                if self.retired.is_cancelled() {
                    return Err(SessionError::Retired);
                }
                Ok(message)
            },
        }
    }
}

impl Generation {
    fn session<T>(&self, io: T) -> Result<TransportSession<T>, HandshakeError> {
        if self.retired.is_cancelled() {
            return Err(HandshakeError::Retired);
        }
        Ok(TransportSession {
            io,
            retired: self.retired.clone(),
        })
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
        let suite = generation.suite(&peer).ok_or(HandshakeError::UnknownPeer)?;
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
        Ok((generation.session(sender)?, generation.session(receiver)?))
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
                    Some(NonEmptyVec::new(listen.suite(&peer)?))
                },
                stream,
                sink,
            )
            .await?;
        Ok((
            peer.clone(),
            PeerName(peer),
            generation.session(sender)?,
            generation.session(receiver)?,
        ))
    }
}

impl discovery::Upgrader for ValidatorUpgrader {
    fn sign(&self, namespace: &[u8], message: &[u8]) -> ed25519::Signature {
        self.identity.sign(namespace, message)
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivationPin {
    activation_epoch: NonZeroU64,
    through_epoch: Option<NonZeroU64>,
    commitment: B256,
    archive_url: Option<String>,
    #[serde(default)]
    capture_only: bool,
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
        match &self.committee {
            Some(committee) => committee.finalized_block(revision),
            None => self.historical.finalized_block(revision),
        }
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
            committee.trust_through(epoch).await?;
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
            Some(committee) => match committee.trust_through(epoch - 1).await? {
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

pub(crate) async fn load(
    home: &Path,
    upgrader: ValidatorUpgrader,
    genesis: BlockId,
    epoch_length: NonZeroU64,
    executed_height: u64,
    trust: Arc<TransportFinality>,
) -> anyhow::Result<Option<TransportArchive>> {
    let evidence = home.join("transport-evidence");
    let file = match File::open(home.join("transport-activation.json")) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound && !evidence.try_exists()? => {
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    };
    let pin: ActivationPin = serde_json::from_slice(&read(file, 4096)?)?;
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
        let mut stream = generation.session(PendingRead).unwrap();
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
}
