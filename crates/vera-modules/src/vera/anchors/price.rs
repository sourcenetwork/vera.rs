//! What an anchor call costs, from its arguments alone.
//!
//! The price is fixed before anything is verified, so a refusal costs what an
//! accepted call with the same arguments costs and no refusal is a cheaper
//! probe. One native request covers an anchor or fork report with up to 75
//! ML-DSA-65 signatures. Eight one-signature committee steps fit, but eight
//! three-signature steps exceed the limit and must be split across requests.

use vera_crypto::mldsa65::SIGNATURE_BYTES;

/// Charge of a term change, and the least any anchor call costs: decoding
/// the artifacts, one aggregate pairing check and the ancestry proof, or the
/// approvals of a certificate.
pub const ANCHOR_GAS: u64 = 250_000;
/// Charge of each ML-DSA-65 signature a certificate carries, on top of
/// [`ANCHOR_GAS`]: a twentieth of a pairing check.
pub const MLDSA65_SIGNATURE_GAS: u64 = 10_000;
/// Charge of each committee record an `advanceCommittee` call carries, before
/// the signatures of its certificate: decoding the evidence and verifying the
/// record proof.
pub const COMMITTEE_STEP_GAS: u64 = 100_000;
/// Gas one native request may use. A call priced above it runs out of gas.
pub const ANCHOR_REQUEST_GAS: u64 = 1_000_000;

/// Signatures a finalization of `length` bytes can carry: none for a BLS
/// certificate, one for a home's, one per signer for a committee's.
#[must_use]
pub const fn certificate_signatures(length: usize) -> u64 {
    (length / SIGNATURE_BYTES) as u64
}

/// Price of an anchor or a fork report whose finalization is `length` bytes.
#[must_use]
pub const fn anchor_price(length: usize) -> u64 {
    ANCHOR_GAS.saturating_add(MLDSA65_SIGNATURE_GAS * certificate_signatures(length))
}

/// Price of one committee record whose certificate's finalization is
/// `length` bytes. An `advanceCommittee` call costs the sum over its records,
/// and never less than [`ANCHOR_GAS`].
#[must_use]
pub const fn committee_step_price(length: usize) -> u64 {
    COMMITTEE_STEP_GAS.saturating_add(MLDSA65_SIGNATURE_GAS * certificate_signatures(length))
}
