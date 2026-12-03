//! The active device's announcement of where it is reached.
//!
//! A backup dials the address its host configured for the active device. An
//! active device that starts on another address is not found there, and it
//! never dials a backup on its own network: Commonware dials no secondary
//! peer. The active device therefore tells each backup its host gave an
//! address for where it listens now, signed with its transport key.

use std::net::SocketAddr;

use alloy_primitives::{B256, FixedBytes};
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_cryptography::{Signer as _, Verifier as _, ed25519};
use serde::{Deserialize, Serialize};
use vera_domain::PublicKey;

use super::device_id;

/// What the transport key signs an announcement under. The key otherwise
/// signs Commonware's handshake and a device's term approvals, each under a
/// namespace of its own.
const NAMESPACE: &[u8] = b"vera/term/active/v1";

/// A device's statement that it is the deployment's active device and where
/// its consensus listener is reached.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Announcement {
    /// The deployment the device is active in.
    pub genesis_id: B256,
    /// Transport key of the announcing device.
    pub device: B256,
    /// Where the device's consensus listener is reached.
    pub address: SocketAddr,
    /// When the device started listening there, in milliseconds since the
    /// Unix epoch. A later announcement replaces an earlier one.
    pub since: u64,
    /// The device's signature of the fields above.
    pub signature: FixedBytes<64>,
}

fn message(genesis_id: &B256, device: &B256, address: SocketAddr, since: u64) -> Vec<u8> {
    let address = address.to_string();
    let mut message = Vec::with_capacity(32 + 32 + 8 + address.len());
    message.extend_from_slice(genesis_id.as_slice());
    message.extend_from_slice(device.as_slice());
    message.extend_from_slice(&since.to_be_bytes());
    message.extend_from_slice(address.as_bytes());
    message
}

impl Announcement {
    /// Announce `address` under the transport key `signer`.
    pub(crate) fn sign(
        signer: &ed25519::PrivateKey,
        genesis_id: B256,
        address: SocketAddr,
        since: u64,
    ) -> Self {
        let device = device_id(&signer.public_key());
        let signature = signer.sign(NAMESPACE, &message(&genesis_id, &device, address, since));
        Self {
            genesis_id,
            device,
            address,
            since,
            signature: FixedBytes::from_slice(signature.encode().as_ref()),
        }
    }

    /// The device that made this announcement for `genesis_id`, if its
    /// signature verifies.
    pub(crate) fn signed_by(&self, genesis_id: &B256) -> Option<PublicKey> {
        if self.genesis_id != *genesis_id {
            return None;
        }
        let device = PublicKey::decode(commonware_codec::Copying(self.device.as_slice())).ok()?;
        let signature =
            ed25519::Signature::decode(commonware_codec::Copying(self.signature.as_slice()))
                .ok()?;
        device
            .verify(
                NAMESPACE,
                &message(&self.genesis_id, &self.device, self.address, self.since),
                &signature,
            )
            .then_some(device)
    }
}

/// Why a backup does not take an announcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Unheeded {
    /// It names another deployment, or its signature does not verify.
    #[error("the announcement is not signed by the device it names")]
    Unsigned,
    /// The device list in this backup's state does not list its device.
    #[error("the announcing device is not listed in state")]
    Unlisted,
    /// This backup follows a term another device holds.
    #[error("the announcing device does not hold the term this device follows")]
    NotHolder,
}

/// The device whose announcement a backup takes: one that signed it, that
/// the device list in the backup's state lists, and that holds the term the
/// backup follows. In term 0 no certificate names a holder, and any listed
/// device is taken.
pub(crate) fn heeded(
    announcement: &Announcement,
    genesis_id: &B256,
    listed: impl FnOnce(&B256) -> bool,
    holder: Option<B256>,
) -> Result<PublicKey, Unheeded> {
    let device = announcement
        .signed_by(genesis_id)
        .ok_or(Unheeded::Unsigned)?;
    if !listed(&announcement.device) {
        return Err(Unheeded::Unlisted);
    }
    if holder.is_some_and(|holder| holder != announcement.device) {
        return Err(Unheeded::NotHolder);
    }
    Ok(device)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    #[test]
    fn an_announcement_verifies_only_as_its_device_signed_it() {
        let signer = ed25519::PrivateKey::from_seed(7);
        let genesis = B256::repeat_byte(1);
        let announced = Announcement::sign(&signer, genesis, address(4_000), 9);
        assert_eq!(announced.signed_by(&genesis), Some(signer.public_key()));
        assert_eq!(announced.signed_by(&B256::repeat_byte(2)), None);

        let other = ed25519::PrivateKey::from_seed(8);
        for forged in [
            Announcement {
                address: address(4_001),
                ..announced.clone()
            },
            Announcement {
                since: 10,
                ..announced.clone()
            },
            Announcement {
                device: device_id(&other.public_key()),
                ..announced.clone()
            },
            Announcement {
                genesis_id: B256::repeat_byte(2),
                ..announced
            },
        ] {
            assert_eq!(forged.signed_by(&forged.genesis_id), None);
        }
    }

    #[test]
    fn a_backup_heeds_a_listed_device_that_holds_the_term_it_follows() {
        let signer = ed25519::PrivateKey::from_seed(7);
        let genesis = B256::repeat_byte(1);
        let announced = Announcement::sign(&signer, genesis, address(4_000), 9);
        let device = announced.device;
        assert_eq!(
            heeded(&announced, &genesis, |_| true, None),
            Ok(signer.public_key())
        );
        assert_eq!(
            heeded(&announced, &genesis, |_| true, Some(device)),
            Ok(signer.public_key())
        );
        assert_eq!(
            heeded(&announced, &genesis, |_| false, Some(device)),
            Err(Unheeded::Unlisted)
        );
        assert_eq!(
            heeded(&announced, &genesis, |_| true, Some(B256::repeat_byte(5))),
            Err(Unheeded::NotHolder)
        );
        let forged = Announcement {
            address: address(4_001),
            ..announced
        };
        assert_eq!(
            heeded(&forged, &genesis, |_| true, None),
            Err(Unheeded::Unsigned)
        );
    }
}
