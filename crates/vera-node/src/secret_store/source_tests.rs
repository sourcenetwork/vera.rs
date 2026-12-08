use commonware_consensus::types::Epoch;
use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
use commonware_glue::dkg::SecretStore as _;

use super::NodeSecretStore;
use crate::SoloKeys;

#[tokio::test]
async fn a_lone_validator_deals_nothing_from_its_silent_epoch() {
    let key = PrivateKey::from_seed(1);
    let local = key.public_key();
    let (_, shares) = crate::trusted_setup(1, [local.clone()]).unwrap();
    let share = shares.get_value(&local).cloned().unwrap();
    let keys = SoloKeys::new(key, share.clone());
    let directory = tempfile::tempdir().unwrap();
    let (store, _) =
        NodeSecretStore::legacy_validator(&local, Some(&keys), directory.path().join("s.json"))
            .unwrap();
    let mut store = store.silent_from(Some(Epoch::new(4)));

    for epoch in [0, 3] {
        assert_eq!(
            store.get_share(Epoch::new(epoch)).await,
            Some(share.clone())
        );
    }
    for epoch in [4, 5, 1_000] {
        assert_eq!(store.get_share(Epoch::new(epoch)).await, None);
    }
}
