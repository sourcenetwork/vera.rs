//! Switching the account's active device.
//!
//! A term certificate moves the active role to another device at a certified
//! cut and raises the term its blocks carry. For post-quantum homes, the
//! successor votes with its own certified identity and voter key. The former
//! holder's historical keys stay on that device. See `docs/active-term.md`.

mod actor;
mod announcement;
mod archive;
mod authorization;
mod contest;
mod control;
#[cfg(feature = "fault-injection")]
pub(crate) mod fault;
mod floor;
mod gate;
mod holders;
mod inquiry;
mod journal;
mod kept;
mod probe;
mod record;
mod refusal;
mod reporter;
mod rewind;
mod seating;
mod start_at_cut;
mod switching;
mod verify;
mod wire;

pub(crate) use actor::{Parts, run};
pub(crate) use archive::{Archived, archived};
pub use authorization::Authorization;
#[cfg(feature = "post-quantum")]
pub use authorization::{AccountTermAuthorization, HybridFollowRoute, HybridTermAuthorization};
pub use contest::Contest;
pub use control::TermSeat;
pub(crate) use control::{Accept, TermControl};
#[cfg(test)]
pub(crate) use control::{Asked, Command};
pub(crate) use floor::seat;
pub(crate) use gate::WakeGate;
pub(crate) use holders::TermHolders;
pub(crate) use inquiry::{Inquiry, refused};
pub(crate) use journal::settle_role;
pub(crate) use probe::{Herald, Probe};
pub(crate) use record::TermRecord;
pub use refusal::TermRefusal;
pub(crate) use reporter::{Applied, TermReporter};
pub(crate) use rewind::{acknowledge, discarded, resync_after, rewind};
pub(crate) use seating::{Role, Start, settle as settle_seating};
pub(crate) use start_at_cut::start_at_cut;
pub use switching::{Device, Switching};
pub(crate) use verify::verify;

use alloy_primitives::B256;
use commonware_codec::Encode as _;
use vera_domain::PublicKey;

/// The identifier a term certificate names a device by: its transport key.
pub(crate) fn device_id(key: &PublicKey) -> B256 {
    B256::from_slice(key.encode().as_ref())
}

/// Bound partial term evidence jointly across the listener and temporary connections.
pub(crate) fn evidence_pool() -> crate::evidence_frames::Pool {
    crate::evidence_frames::Pool::new(wire::MAX_BYTES, 2)
}
