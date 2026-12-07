//! Stopped validator replacement preflight using only public history and local keys.

use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
use vera_domain::{BlockId, PublicKey, TermCut};

use super::{DeviceRole, EmbedError, EmbeddedConfig, directory};
use crate::{FinalizedHistory, TermRefusal, checkpoint_capture::CheckpointCapture};

impl EmbeddedConfig {
    /// Verify the local credentials and evidence for a stopped validator replacement.
    ///
    /// Requires the exact local cut, the adjacent committee evidence and the
    /// replacement's local voter and transport keys. The caller supplies the
    /// expected outgoing identity and the local replacement consensus identity.
    /// This checks readiness without accepting a term or opening validator custody.
    pub fn verify_planned_validator_replacement(
        &self,
        cut: TermCut,
        outgoing: &PublicKey,
        replacement: &PrivateKey,
    ) -> Result<(), EmbedError> {
        let DeviceRole::Backup(backup) = &self.role else {
            return Err(EmbedError::Config("replacement requires a stopped backup"));
        };
        let home = &self.data_dir;
        let _claim = directory::claim(home)?;
        let storage = home.join("commonware");
        let _storage_claim = storage
            .is_dir()
            .then(|| directory::claim_storage(&storage))
            .transpose()?;

        let installed = crate::read_solo_public_genesis(home)?;
        if installed.record != backup.record {
            return Err(EmbedError::Config(
                "replacement genesis differs from the paired backup",
            ));
        }
        crate::solo::verify_solo_backup(home, &self.genesis, &installed.record)?;
        let genesis = BlockId(installed.genesis_id.into());
        let history = FinalizedHistory::open_stored(
            &home.join("history"),
            &genesis.0,
            Some(self.history_memory),
        )
        .map_err(refused)?;
        let head = history.stored_block(cut.height).map_err(refused)?;
        if history.head_height() != cut.height || head.is_none_or(|block| block.id().0 != cut.block)
        {
            return Err(EmbedError::Config(
                "replacement requires its exact finalized cut",
            ));
        }
        let capture = CheckpointCapture::load(
            home,
            genesis,
            installed.blocks_per_epoch,
            installed.consensus_key,
            self.finality_pin.clone(),
        )
        .map_err(refused)?
        .ok_or(EmbedError::Config(
            "replacement requires pinned ML-DSA finality",
        ))?;
        let (trust, epoch) = capture.planned_schedule(cut).map_err(refused)?;
        let replacement = replacement.public_key();
        trust
            .verify_validator_replacement(epoch.get(), outgoing, &replacement)
            .map_err(refused)?;
        CheckpointCapture::verify_voter_ready(home, &trust, epoch, &replacement)
            .map_err(refused)?;
        let seed = self.transport.validator.as_ref().ok_or(EmbedError::Config(
            "replacement requires a local validator transport seed",
        ))?;
        crate::validator_transport::verify_planned_promotion(
            home,
            (genesis, installed.blocks_per_epoch),
            cut,
            &replacement,
            None,
            Some(seed),
            &trust,
        )
        .map_err(refused)?;
        Ok(())
    }
}

fn refused(error: impl std::fmt::Display) -> TermRefusal {
    TermRefusal::Policy(format!("validator replacement refused: {error}"))
}
