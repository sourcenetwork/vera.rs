//! Devices: the transport keys of an account's devices, kept in the vera
//! module's store.
//!
//! The operator policy admits and removes devices with administrative
//! commands. A majority of the listed devices approves a switch of the
//! active device; a device key carries no other weight. A removed record stays, so a term
//! certificate can be judged against the list at its cut.

mod commands;
mod error;
mod record;
mod records;
mod set;
#[cfg(test)]
mod tests;
mod transport;
mod voter;
pub use voter::{
    DEVICE_VOTER_PREFIX, DeviceVoter, DeviceVoterEnrollment, DeviceVoterKey, device_voter_key,
};

pub use error::DeviceError;
pub use record::{DEVICE_PREFIX, DeviceRecord, device_key};
pub use records::{DEVICE_RECORDS_PREFIX, DeviceRecords};
pub use set::{DeviceEntry, DeviceSet};
pub use transport::{
    DEVICE_TRANSPORT_PREFIX, DeviceTransportEnrollment, DeviceTransportKey, device_transport_key,
};

/// Most devices listed at once.
pub const MAX_DEVICES: usize = 16;
/// Most device records kept, removed ones included.
pub const MAX_DEVICE_RECORDS: usize = 64;

/// Whether `key` is an Ed25519 key a device can be listed under.
#[must_use]
pub fn valid_device_key(key: &[u8; 32]) -> bool {
    *key != [0; 32] && vera_crypto::actor::ed25519_did(key).is_ok()
}
