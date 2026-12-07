use std::{num::NonZeroU64, path::Path};

use alloy_primitives::B256;
use anyhow::{Context as _, ensure};
use vera_client::{
    administration::{Mldsa65EvidenceStore, Mldsa65ScheduleAnchor},
    validator_transport::TransportAnchor,
};
use vera_domain::BlockId;

use crate::Mldsa65ActivationPin;

/// Prepare live transport evidence capture on a stopped, genesis-hybrid solo home.
///
/// The commitment must come from the operator. The durable history must show
/// that the boundary block is still later than the next block to finalize.
pub fn prepare_solo_transport_pin(
    home: &Path,
    expected_genesis: B256,
    activation_epoch: NonZeroU64,
    commitment: B256,
) -> anyhow::Result<()> {
    ensure!(
        commitment != B256::ZERO,
        "transport commitment must be nonzero"
    );
    let _claim = super::directory::claim(home)?;
    let _storage = super::directory::claim_storage(&home.join("commonware"))?;
    let public = crate::read_solo_public_genesis(home)?;
    ensure!(
        B256::from(public.genesis_id) == expected_genesis,
        "transport pin belongs to another solo deployment"
    );
    let genesis: vera_genesis::VeraGenesis = serde_json::from_slice(&public.record)?;
    ensure!(
        genesis.validators.len() == 1 && genesis.validator_transport_keys()?.is_some(),
        "transport capture preparation requires genesis-hybrid solo transport"
    );
    let boundary = activation_epoch
        .get()
        .checked_mul(public.blocks_per_epoch.get())
        .and_then(|height| height.checked_sub(1))
        .context("transport activation boundary overflows")?;
    let head =
        crate::FinalizedHistory::stored_head_height(&home.join("history"), &expected_genesis)?;
    let next_height = head
        .checked_add(1)
        .context("next history height overflows")?;
    ensure!(
        next_height < boundary,
        "transport activation boundary is already due"
    );
    crate::validator_transport::prepare_pin(home, activation_epoch, commitment)
}

/// Install a live transport pin and local evidence on a stopped solo home.
///
/// The caller supplies an independently trusted genesis and transport commitment.
/// Proofs are JSON-encoded record responses for consecutive epochs ending
/// at `through_epoch`. A newly installed pin requires the entire series from
/// `activation_epoch`. An installed pin also accepts a suffix when the
/// preceding proofs are already held in its authenticated local archive.
/// Finality is verified
/// against the installed genesis and, where needed, local pinned committee evidence.
/// A separately configured finality pin must agree with any installed epoch
/// and commitment. Archive URLs are ignored.
pub fn install_solo_transport_pin(
    home: &Path,
    expected_genesis: B256,
    activation_epoch: NonZeroU64,
    commitment: B256,
    through_epoch: NonZeroU64,
    finality: Option<Mldsa65ActivationPin>,
    proofs: &[Vec<u8>],
) -> anyhow::Result<()> {
    let _claim = super::directory::claim(home)?;
    let public = crate::read_solo_public_genesis(home)?;
    ensure!(
        B256::from(public.genesis_id) == expected_genesis,
        "transport pin belongs to another solo deployment"
    );
    let anchor = TransportAnchor {
        genesis: BlockId(expected_genesis),
        epoch_length: public.blocks_per_epoch,
        activation_epoch: activation_epoch.get(),
        commitment,
    };
    let last_certifying_epoch = through_epoch.get() - 1;
    if let Some(pin) = crate::checkpoint_capture::resolve_offline_pin(home, finality)?
        && last_certifying_epoch >= pin.epoch.get()
    {
        let schedule_anchor = Mldsa65ScheduleAnchor {
            genesis: anchor.genesis,
            epoch_length: anchor.epoch_length,
            historical_key: public.consensus_key,
            activation_commitment: pin.commitment,
        };
        let trust = Mldsa65EvidenceStore::new(home.join("committee-evidence"))
            .restore(&schedule_anchor, last_certifying_epoch)
            .context("restore local committee evidence for the transport pin")?;
        ensure!(
            trust.activation_epoch() == pin.epoch.get(),
            "the archived ML-DSA activation differs from its pin"
        );
        return crate::validator_transport::install_pin_bundle(
            home,
            &anchor,
            through_epoch,
            proofs,
            &trust,
        );
    }
    crate::validator_transport::install_pin_bundle(
        home,
        &anchor,
        through_epoch,
        proofs,
        &public.consensus_key,
    )
}
