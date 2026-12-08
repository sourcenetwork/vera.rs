//! Selects whether the node participates in classical resharing or observes it.

use std::path::PathBuf;

use commonware_consensus::types::Epoch;
use commonware_cryptography::{
    PublicKey,
    bls12381::{
        dkg::feldman_desmedt::{DealerPrivMsg, DealerPubMsg},
        primitives::{group::Share, variant::Variant},
    },
    transcript::Summary,
};
use commonware_glue::dkg;

use super::{FileSecretStore, held::HeldSecretStore, observer::ObserverSecretStore};
use crate::SoloKeys;

/// One store type for the reshare actor, whichever way the key material is kept.
pub(crate) struct NodeSecretStore {
    kind: Kind,
    /// First epoch whose ceremony this node deals nothing in.
    silent_from: Option<Epoch>,
}

enum Kind {
    File(FileSecretStore),
    Held(HeldSecretStore),
    Observer(ObserverSecretStore),
}

impl NodeSecretStore {
    const fn of(kind: Kind) -> Self {
        Self {
            kind,
            silent_from: None,
        }
    }

    /// Keep the public reshare state without opening any private share store.
    pub(crate) fn observer() -> Self {
        Self::of(Kind::Observer(ObserverSecretStore::default()))
    }

    /// Deal nothing from `epoch` on: the store answers no share for it.
    ///
    /// A committee of one holds the group secret itself, since its share is
    /// a constant polynomial, and a ceremony that dealt to another player
    /// would hand that player the secret. From ML-DSA activation the share
    /// signs no finality, so a lone validator stops dealing: every later
    /// ceremony fails and carries the public output forward, and a device
    /// that replaces it never holds the secret.
    pub(crate) const fn silent_from(mut self, epoch: Option<Epoch>) -> Self {
        self.silent_from = epoch;
        self
    }

    fn silent(&self, epoch: Epoch) -> bool {
        self.silent_from.is_some_and(|from| epoch >= from)
    }

    /// Open the legacy validator store and return a reusable share only for
    /// host-held solo custody, whose share remains valid across epochs.
    pub(crate) fn legacy_validator(
        local: &impl PublicKey,
        keys: Option<&SoloKeys>,
        path: PathBuf,
    ) -> anyhow::Result<(Self, Option<Share>)> {
        if let Some(keys) = keys {
            let share = keys.consensus_share();
            Ok((
                Self::of(Kind::Held(HeldSecretStore::new(local, share.clone()))),
                Some(share),
            ))
        } else {
            Ok((Self::of(Kind::File(FileSecretStore::load(path)?)), None))
        }
    }
}

impl dkg::SecretStore for NodeSecretStore {
    async fn put_share(&mut self, epoch: Epoch, share: Share) {
        match &mut self.kind {
            Kind::File(store) => store.put_share(epoch, share).await,
            Kind::Held(store) => store.put_share(epoch, share).await,
            Kind::Observer(store) => store.put_share(epoch, share).await,
        }
    }

    async fn get_share(&mut self, epoch: Epoch) -> Option<Share> {
        if self.silent(epoch) {
            return None;
        }
        match &mut self.kind {
            Kind::File(store) => store.get_share(epoch).await,
            Kind::Held(store) => store.get_share(epoch).await,
            Kind::Observer(store) => store.get_share(epoch).await,
        }
    }

    async fn put_seed(&mut self, epoch: Epoch, seed: Summary) {
        match &mut self.kind {
            Kind::File(store) => store.put_seed(epoch, seed).await,
            Kind::Held(store) => store.put_seed(epoch, seed).await,
            Kind::Observer(store) => store.put_seed(epoch, seed).await,
        }
    }

    async fn get_seed(&mut self, epoch: Epoch) -> Option<Summary> {
        match &mut self.kind {
            Kind::File(store) => store.get_seed(epoch).await,
            Kind::Held(store) => store.get_seed(epoch).await,
            Kind::Observer(store) => store.get_seed(epoch).await,
        }
    }

    async fn put_dealing<V: Variant, P: PublicKey>(
        &mut self,
        epoch: Epoch,
        dealer: P,
        public: &DealerPubMsg<V>,
        private: DealerPrivMsg,
    ) {
        match &mut self.kind {
            Kind::File(store) => store.put_dealing(epoch, dealer, public, private).await,
            Kind::Held(store) => store.put_dealing(epoch, dealer, public, private).await,
            Kind::Observer(store) => store.put_dealing(epoch, dealer, public, private).await,
        }
    }

    async fn get_dealing<V: Variant, P: PublicKey>(
        &mut self,
        epoch: Epoch,
        dealer: &P,
        public: &DealerPubMsg<V>,
    ) -> Option<DealerPrivMsg> {
        match &mut self.kind {
            Kind::File(store) => store.get_dealing(epoch, dealer, public).await,
            Kind::Held(store) => store.get_dealing(epoch, dealer, public).await,
            Kind::Observer(store) => store.get_dealing(epoch, dealer, public).await,
        }
    }

    async fn prune(&mut self, min: Epoch) {
        match &mut self.kind {
            Kind::File(store) => store.prune(min).await,
            Kind::Held(store) => store.prune(min).await,
            Kind::Observer(store) => store.prune(min).await,
        }
    }
}

#[cfg(test)]
#[path = "source_tests.rs"]
mod tests;
