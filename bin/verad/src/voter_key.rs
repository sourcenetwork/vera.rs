use std::path::Path;

use alloy_primitives::B256;
use commonware_codec::{Copying, DecodeExt as _};
use commonware_cryptography::ed25519::PublicKey;

#[derive(Debug, clap::Args)]
pub(crate) struct VoterKeyArgs {
    /// Genesis identifier of the validator deployment.
    #[arg(long)]
    genesis: B256,
    /// Stable Ed25519 validator identity from the certified registry.
    #[arg(long)]
    identity: B256,
    /// Current validator admission number from the certified registry.
    #[arg(long)]
    admission: u64,
    /// Operator sequence for the enrollment command.
    #[arg(long)]
    operator_sequence: u64,
    /// Reissue the enrollment proof for this already staged local key.
    #[arg(long)]
    key_id: Option<B256>,
}

impl VoterKeyArgs {
    pub(crate) fn run(self, directory: &Path) -> eyre::Result<()> {
        let identity = PublicKey::decode(Copying(self.identity.as_slice()))?;
        let staged = vera_node::stage_voter_key(
            directory,
            self.genesis,
            &identity,
            self.admission,
            self.operator_sequence,
            self.key_id,
        )?;
        println!(
            "{}",
            serde_json::json!({
                "key_id": staged.key_id,
                "public_key": hex::encode(staged.enrollment.public_key),
                "enrollment": staged.enrollment.encode(),
            })
        );
        Ok(())
    }
}
