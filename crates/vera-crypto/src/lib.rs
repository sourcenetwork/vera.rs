//! Cryptographic utilities for vera.

#![doc(issue_tracker_base_url = "https://github.com/sourcenetwork/vera.rs/issues/")]
#![cfg_attr(docsrs, feature(doc_cfg, doc_auto_cfg))]
#![cfg_attr(not(test), warn(unused_crate_dependencies))]

mod actor_key;
mod did_key;

pub mod actor;
#[cfg(feature = "bls-verify")]
pub mod bls;
pub mod committee_scheme;
pub mod jwt;
#[cfg(feature = "post-quantum")]
pub mod mldsa65;
pub mod operation;
pub mod secp256k1;
#[cfg(feature = "threshold")]
pub mod threshold;
pub mod webauthn;
