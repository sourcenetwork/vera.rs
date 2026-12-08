use std::{num::NonZeroU64, path::Path};

use alloy_primitives::B256;
use anyhow::{Context as _, ensure};
use vera_client::{
    administration::{Mldsa65EvidenceStore, Mldsa65ScheduleAnchor},
    validator_transport::TransportAnchor,
};
use vera_domain::BlockId;

use crate::Mldsa65ActivationPin;

/// Prepare live transport evidence capture on a stopped single-validator home.
///
/// For a deployment that started classical, the pin names the activation of
/// its first certified transport directory, which moves it to hybrid
/// transport; for one hybrid from genesis, the activation of a published
/// successor directory. The commitment must come from the operator. The
/// home must hold no other transport pin, and its durable history must
/// show that the boundary block is still later than the next block to
/// finalize. Preparing the same pin again changes nothing.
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
        genesis.validators.len() == 1,
        "transport pin preparation requires a single-validator deployment"
    );
    if let Some((epoch, installed)) = crate::validator_transport::installed_pin(home)? {
        ensure!(
            epoch == activation_epoch && installed == commitment,
            "the deployment already moves to hybrid transport under the pin of epoch {epoch}"
        );
    }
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

/// Export the exact public validator transport proof from a stopped, retired incumbent.
///
/// The installed genesis and pinned finality authenticate the durable retirement and
/// the local transport directory. No validator or device keys are opened.
pub fn export_retired_solo_transport_proof(
    home: &Path,
    expected_genesis: B256,
    finality: Option<Mldsa65ActivationPin>,
) -> anyhow::Result<vera_permission::RecordResponse> {
    let _claim = super::directory::claim(home)?;
    let _storage = super::directory::claim_storage(&home.join("commonware"))?;
    let public = crate::read_solo_public_genesis(home)?;
    ensure!(
        B256::from(public.genesis_id) == expected_genesis,
        "transport proof export belongs to another solo deployment",
    );
    let retirement = crate::voter_retirement::VoterRetirement::load(home)?
        .filter(|retirement| retirement.boundary.is_some())
        .context("the incumbent has no completed planned retirement")?;
    let (_, participant) =
        crate::solo::verify_solo_backup(home, &public.identity()?, &public.record)?;
    ensure!(
        retirement.genesis == expected_genesis
            && retirement.participant == crate::term::device_id(&participant),
        "the retirement belongs to another deployment or validator",
    );
    let pin = crate::checkpoint_capture::resolve_offline_pin(home, finality)?
        .context("retired transport proof export requires a pinned finality schedule")?;
    let genesis = BlockId(expected_genesis);
    let epoch_length = public.blocks_per_epoch;
    let schedule_anchor = Mldsa65ScheduleAnchor {
        genesis,
        epoch_length,
        historical_key: public.consensus_key,
        activation_commitment: pin.commitment,
    };
    let store = Mldsa65EvidenceStore::new(home.join("committee-evidence"));
    let trust = store.restore(&schedule_anchor, retirement.epoch)?;
    ensure!(
        trust.activation_epoch() == pin.epoch.get(),
        "the archived ML-DSA activation differs from its pin",
    );
    let evidence = store
        .archived_evidence(pin.epoch.get(), retirement.epoch)?
        .context("missing committee evidence for the retired boundary")?;
    let boundary = trust.finalized_for_successor(&evidence.revision, retirement.epoch)?;
    let cut = retirement.check(&trust, &boundary, None)?;
    let (height, id) =
        crate::FinalizedHistory::stored_head(&home.join("history"), &expected_genesis)?;
    ensure!(
        height == cut.height && id.0 == cut.block,
        "the stopped incumbent history does not end at the certified retirement cut",
    );
    crate::validator_transport::retired_boundary_proof(
        home,
        (genesis, epoch_length),
        retirement.epoch,
        cut,
        &trust,
    )
}
