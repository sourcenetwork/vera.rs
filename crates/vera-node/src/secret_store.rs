//! File-backed secret store for DKG/reshare private material.

use std::{
    collections::BTreeMap,
    fs,
    io::Read as _,
    path::{Path, PathBuf},
    sync::Arc,
};

use commonware_codec::{Decode, DecodeExt as _, Encode as _};
use commonware_consensus::types::Epoch;
use commonware_cryptography::{
    Hasher as _, PublicKey, Sha256,
    bls12381::{
        dkg::feldman_desmedt::{DealerPrivMsg, DealerPubMsg},
        primitives::{group::Share, variant::Variant},
    },
    transcript::Summary,
};
use commonware_glue::dkg;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

mod held;
mod observer;
mod source;

pub(crate) use held::HeldSecretStore;
pub(crate) use observer::ObserverSecretStore;
pub(crate) use source::NodeSecretStore;

/// JSON-file-backed [`dkg::SecretStore`] holding shares, dealer seeds, and dealings.
///
/// Updates replace the file atomically after syncing its contents. On Unix, new
/// files are readable and writable only by the owner. The async DKG interface
/// awaits persistence on Tokio's blocking pool; cached reads retain the previous
/// durable view until file and directory synchronization complete.
#[derive(Clone)]
pub struct FileSecretStore {
    path: PathBuf,
    inner: Arc<Mutex<Arc<SecretData>>>,
    writes: Arc<Mutex<()>>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct SecretData {
    shares: BTreeMap<u64, String>,
    seeds: BTreeMap<u64, String>,
    dealings: BTreeMap<String, String>,
}

impl std::fmt::Debug for FileSecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileSecretStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl FileSecretStore {
    /// Open the store at `path`, starting empty if the file does not exist.
    pub fn load(path: impl Into<PathBuf>) -> anyhow::Result<Self> {
        let path = path.into();
        let inner: SecretData = match vera_cli::open_private(&path).and_then(|mut file| {
            let mut contents = String::new();
            file.read_to_string(&mut contents)?;
            Ok(contents)
        }) {
            Ok(contents) => serde_json::from_str(&contents)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match fs::symlink_metadata(&path) {
                    Err(missing) if missing.kind() == std::io::ErrorKind::NotFound => {
                        SecretData::default()
                    }
                    _ => return Err(error.into()),
                }
            }
            Err(error) => return Err(error.into()),
        };
        for raw in inner.shares.values() {
            decode_secret::<Share>(raw)?;
        }
        for raw in inner.seeds.values() {
            decode_secret::<Summary>(raw)?;
        }
        for (key, raw) in &inner.dealings {
            let valid_key = key
                .split_once(':')
                .and_then(|(epoch, rest)| {
                    let (dealer, commitment) = rest.split_once(':')?;
                    Some((epoch, dealer, commitment))
                })
                .is_some_and(|(epoch, dealer, commitment)| {
                    epoch
                        .parse::<u64>()
                        .is_ok_and(|value| value.to_string() == epoch)
                        && hex::decode(dealer)
                            .is_ok_and(|bytes| !bytes.is_empty() && hex::encode(bytes) == dealer)
                        && hex::decode(commitment).is_ok_and(|bytes| {
                            bytes.len() == 32 && hex::encode(bytes) == commitment
                        })
                });
            anyhow::ensure!(valid_key, "invalid stored DKG dealing key");
            decode_secret::<DealerPrivMsg>(raw)?;
        }
        Ok(Self {
            path,
            inner: Arc::new(Mutex::new(Arc::new(inner))),
            writes: Arc::new(Mutex::new(())),
        })
    }

    /// Whether any epoch share is stored.
    #[must_use]
    pub fn has_shares(&self) -> bool {
        !self.inner.lock().shares.is_empty()
    }

    /// The share of the newest epoch stored.
    pub(crate) fn latest_share(&self) -> Option<Share> {
        let raw = self.inner.lock().shares.values().next_back().cloned()?;
        Some(decode_secret(&raw).expect("validated stored DKG share"))
    }

    /// Check that every legacy persisted secret is compatible with the
    /// single-share store used by a host-held solo validator.
    pub(crate) fn solo_custody_share(&self, local: &impl PublicKey) -> anyhow::Result<Share> {
        use commonware_cryptography::bls12381::primitives::variant::MinSig;
        use commonware_math::algebra::CryptoGroup as _;

        let data = self.inner.lock();
        let Some(latest) = data.shares.values().next_back() else {
            anyhow::bail!("consensus share is missing");
        };
        let share = decode_secret::<Share>(latest)?;
        for raw in data.shares.values() {
            anyhow::ensure!(
                decode_secret::<Share>(raw)? == share,
                "solo consensus shares differ"
            );
        }
        let dealer = hex::encode(local.encode());
        let (commitment, private) = share.private.expose(|scalar| {
            let point = <MinSig as Variant>::Public::generator() * scalar;
            let commitment = Sha256::hash(&[&vec![point].encode()]);
            let private =
                zeroize::Zeroizing::new(DealerPrivMsg::new(scalar.clone()).encode().to_vec());
            (hex::encode(commitment.0), private)
        });
        let suffix = format!(":{dealer}:{commitment}");
        for (key, raw) in &data.dealings {
            let value = zeroize::Zeroizing::new(hex::decode(raw)?);
            anyhow::ensure!(
                key.ends_with(&suffix) && value.as_slice() == private.as_slice(),
                "legacy DKG dealing cannot be reconstructed from the solo share",
            );
        }
        Ok(share)
    }

    /// Seed the store with a trusted-setup share for `epoch`.
    pub fn put_initial_share(&self, epoch: Epoch, share: Share) -> anyhow::Result<()> {
        self.update(|data| {
            data.shares.insert(epoch.get(), hex::encode(share.encode()));
        })
    }

    fn update(&self, change: impl FnOnce(&mut SecretData)) -> anyhow::Result<()> {
        self.update_with_sync(change, fs::File::sync_all)
    }

    async fn persist(&self, change: impl FnOnce(&mut SecretData) + Send + 'static) {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.update(change))
            .await
            .expect("DKG persistence task failed")
            .expect("failed to persist DKG material");
    }

    fn update_with_sync(
        &self,
        change: impl FnOnce(&mut SecretData),
        mut sync: impl FnMut(&fs::File) -> std::io::Result<()>,
    ) -> anyhow::Result<()> {
        // Serialize writers while cached readers retain the last durable view.
        let _write = self.writes.lock();
        let current = self.inner.lock().clone();
        let mut next = (*current).clone();
        change(&mut next);
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        vera_cli::validate_private_acl(file.as_file())?;
        serde_json::to_writer_pretty(file.as_file_mut(), &next)?;
        sync(file.as_file())?;
        file.persist(&self.path)?;
        sync(&fs::File::open(parent)?)?;
        *self.inner.lock() = Arc::new(next);
        Ok(())
    }

    fn dealing_key<V: Variant, P: PublicKey>(
        epoch: Epoch,
        dealer: &P,
        public: &DealerPubMsg<V>,
    ) -> String {
        let commitment = Sha256::hash(&[&public.encode()]);
        format!(
            "{}:{}:{}",
            epoch.get(),
            hex::encode(dealer.encode()),
            hex::encode(commitment.0)
        )
    }
}

fn decode_secret<T: Decode<Cfg = ()>>(raw: &str) -> anyhow::Result<T> {
    let bytes = hex::decode(raw).map_err(|_| anyhow::anyhow!("invalid stored DKG encoding"))?;
    T::decode(commonware_codec::Copying(bytes.as_slice()))
        .map_err(|_| anyhow::anyhow!("invalid stored DKG material"))
}

impl dkg::SecretStore for FileSecretStore {
    async fn put_share(&mut self, epoch: Epoch, share: Share) {
        self.persist(move |data| {
            data.shares.insert(epoch.get(), hex::encode(share.encode()));
        })
        .await;
        #[cfg(feature = "fault-injection")]
        {
            let marker = self.path.with_extension("share-crash");
            if marker.is_file() {
                fs::remove_file(&marker).expect("remove share crash marker");
                let parent = marker
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                fs::File::open(parent)
                    .and_then(|file| file.sync_all())
                    .expect("persist share crash marker removal");
                std::process::exit(86);
            }
        }
    }

    async fn get_share(&mut self, epoch: Epoch) -> Option<Share> {
        let raw = self.inner.lock().shares.get(&epoch.get()).cloned()?;
        Some(decode_secret(&raw).expect("validated stored DKG share"))
    }

    async fn put_seed(&mut self, epoch: Epoch, seed: Summary) {
        self.persist(move |data| {
            data.seeds.insert(epoch.get(), hex::encode(seed.encode()));
        })
        .await;
    }

    async fn get_seed(&mut self, epoch: Epoch) -> Option<Summary> {
        let raw = self.inner.lock().seeds.get(&epoch.get()).cloned()?;
        Some(decode_secret(&raw).expect("validated stored DKG seed"))
    }

    async fn put_dealing<V: Variant, P: PublicKey>(
        &mut self,
        epoch: Epoch,
        dealer: P,
        public: &DealerPubMsg<V>,
        private: DealerPrivMsg,
    ) {
        let key = Self::dealing_key(epoch, &dealer, public);
        self.persist(move |data| {
            let encoded = hex::encode(private.encode());
            let stored = data.dealings.entry(key).or_insert_with(|| encoded.clone());
            assert!(stored == &encoded, "stored private dealing must not change");
        })
        .await;
    }

    async fn get_dealing<V: Variant, P: PublicKey>(
        &mut self,
        epoch: Epoch,
        dealer: &P,
        public: &DealerPubMsg<V>,
    ) -> Option<DealerPrivMsg> {
        let key = Self::dealing_key(epoch, dealer, public);
        let raw = self.inner.lock().dealings.get(&key).cloned()?;
        Some(decode_secret(&raw).expect("validated stored DKG dealing"))
    }

    async fn prune(&mut self, min: Epoch) {
        self.persist(move |inner| {
            inner.shares.retain(|epoch, _| *epoch >= min.get());
            inner.seeds.retain(|epoch, _| *epoch >= min.get());
            inner.dealings.retain(|key, _| {
                key.split_once(':')
                    .and_then(|(epoch, _)| epoch.parse::<u64>().ok())
                    .is_some_and(|epoch| epoch >= min.get())
            });
        })
        .await;
    }
}

#[cfg(test)]
fn test_commitment(
    scalar: &commonware_cryptography::bls12381::primitives::group::Scalar,
) -> DealerPubMsg<commonware_cryptography::bls12381::primitives::variant::MinSig> {
    use commonware_cryptography::bls12381::primitives::variant::MinSig;
    use commonware_math::algebra::CryptoGroup;
    let point = <MinSig as Variant>::Public::generator() * scalar;
    let encoded = vec![point].encode();
    DealerPubMsg::decode_cfg(
        commonware_codec::Copying(&encoded),
        &commonware_utils::NZU32!(1),
    )
    .unwrap()
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod async_tests;
