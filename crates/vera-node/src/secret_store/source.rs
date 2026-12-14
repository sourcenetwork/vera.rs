//! Selects whether the node participates in classical resharing or observes it.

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

/// One store type for the reshare actor, whichever way the key material is kept.
pub(crate) enum NodeSecretStore {
    File(FileSecretStore),
    Held(HeldSecretStore),
    Observer(ObserverSecretStore),
}

impl dkg::SecretStore for NodeSecretStore {
    async fn put_share(&mut self, epoch: Epoch, share: Share) {
        match self {
            Self::File(store) => store.put_share(epoch, share).await,
            Self::Held(store) => store.put_share(epoch, share).await,
            Self::Observer(store) => store.put_share(epoch, share).await,
        }
    }

    async fn get_share(&mut self, epoch: Epoch) -> Option<Share> {
        match self {
            Self::File(store) => store.get_share(epoch).await,
            Self::Held(store) => store.get_share(epoch).await,
            Self::Observer(store) => store.get_share(epoch).await,
        }
    }

    async fn put_seed(&mut self, epoch: Epoch, seed: Summary) {
        match self {
            Self::File(store) => store.put_seed(epoch, seed).await,
            Self::Held(store) => store.put_seed(epoch, seed).await,
            Self::Observer(store) => store.put_seed(epoch, seed).await,
        }
    }

    async fn get_seed(&mut self, epoch: Epoch) -> Option<Summary> {
        match self {
            Self::File(store) => store.get_seed(epoch).await,
            Self::Held(store) => store.get_seed(epoch).await,
            Self::Observer(store) => store.get_seed(epoch).await,
        }
    }

    async fn put_dealing<V: Variant, P: PublicKey>(
        &mut self,
        epoch: Epoch,
        dealer: P,
        public: &DealerPubMsg<V>,
        private: DealerPrivMsg,
    ) {
        match self {
            Self::File(store) => store.put_dealing(epoch, dealer, public, private).await,
            Self::Held(store) => store.put_dealing(epoch, dealer, public, private).await,
            Self::Observer(store) => store.put_dealing(epoch, dealer, public, private).await,
        }
    }

    async fn get_dealing<V: Variant, P: PublicKey>(
        &mut self,
        epoch: Epoch,
        dealer: &P,
        public: &DealerPubMsg<V>,
    ) -> Option<DealerPrivMsg> {
        match self {
            Self::File(store) => store.get_dealing(epoch, dealer, public).await,
            Self::Held(store) => store.get_dealing(epoch, dealer, public).await,
            Self::Observer(store) => store.get_dealing(epoch, dealer, public).await,
        }
    }

    async fn prune(&mut self, min: Epoch) {
        match self {
            Self::File(store) => store.prune(min).await,
            Self::Held(store) => store.prune(min).await,
            Self::Observer(store) => store.prune(min).await,
        }
    }
}
