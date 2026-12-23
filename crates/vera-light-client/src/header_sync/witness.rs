use super::*;
use crate::freshness::ObservedState;
use rand10::{TryRng as _, rngs::SysRng};
use vera_domain::{
    BlockId, Mldsa65EpochTrust, PublicKey,
    head_witness::{HeadChallenge, HeadWitness},
};

impl HeaderChain {
    /// Refresh a home over the same channel used for its proofs.
    /// Status supplies only a candidate height. The holder and voter must come
    /// from the independently followed schedule.
    pub async fn refresh_local_home(&self) -> eyre::Result<SyncState> {
        if let Ok(state) = self.fresh_state() {
            return Ok(state);
        }
        let (schedule, transport) = self
            .proof_client
            .local_witness()
            .ok_or_else(|| eyre::eyre!("missing followed home schedule"))?;
        let status = transport
            .call("vera_nodeStatus", serde_json::json!([]), 64 << 10)
            .await?;
        let height = status["finalizedHeight"]
            .as_u64()
            .filter(|height| *height > 0)
            .ok_or_else(|| eyre::eyre!("home has no finalized head"))?;
        let light = self.proof_client.get_light_block(height).await?;
        eyre::ensure!(light.height == height, "unexpected home height");
        let (revision, _) = self.proof_client.verify_state_signed(&light).await?;
        term::certify(&self.proof_client, &self.state, &revision).await?;
        let (epoch, holder) = schedule
            .local_authority()
            .ok_or_else(|| eyre::eyre!("expected a certified home holder"))?;
        self.witness_light(
            &light,
            &epoch,
            Some(&holder),
            std::slice::from_ref(transport),
        )
        .await
    }

    /// Refresh a finalized head with a single-use challenge sent through the host's
    /// validator connections. Supply an independently authenticated current epoch
    /// and, for a home, its current holder. Never derive either from the responses.
    pub async fn refresh_head(
        &self,
        height: u64,
        epoch: &Mldsa65EpochTrust,
        holder: Option<&PublicKey>,
        peers: &[Arc<dyn AcpTransport>],
    ) -> eyre::Result<SyncState> {
        eyre::ensure!(
            !peers.is_empty() && peers.len() <= epoch.checkpoint().validators.len(),
            "invalid number of validator endpoints"
        );
        let light = self.proof_client.get_light_block(height).await?;
        eyre::ensure!(light.height == height, "unexpected head height");
        self.witness_light(&light, epoch, holder, peers).await
    }

    async fn witness_light(
        &self,
        light: &vera_domain::LightBlock,
        epoch: &Mldsa65EpochTrust,
        holder: Option<&PublicKey>,
        peers: &[Arc<dyn AcpTransport>],
    ) -> eyre::Result<SyncState> {
        use vera_domain::FinalityTrust as _;
        let height = light.height;
        // Both the configured finality schedule and the supplied witness keys
        // must authenticate the same block.
        epoch.finalized_block(light)?;
        let (revision, signer) = self.proof_client.verify_state_signed(light).await?;
        term::certify(&self.proof_client, &self.state, &revision).await?;
        eyre::ensure!(
            signer.as_ref().map(|s| &s.device) == holder,
            "unexpected home signer"
        );
        let mut nonce = B256::ZERO;
        SysRng
            .try_fill_bytes(nonce.as_mut_slice())
            .map_err(|_| eyre::eyre!("head challenge randomness unavailable"))?;
        let challenge = HeadChallenge {
            block: BlockId(revision.block_hash),
            nonce,
        };
        let clock = self.clock.as_ref();
        let issued = (
            clock.monotonic(),
            clock
                .unix_now()
                .ok_or_else(|| eyre::eyre!("wall clock unavailable"))?,
        );
        let mut quorum = challenge.quorum(epoch, holder)?;
        let params = serde_json::json!([format!("0x{height:x}"), challenge.nonce]);
        let collect = async {
            let mut calls = peers
                .iter()
                .map(|peer| peer.call("vera_witnessHead", params.clone(), 8192))
                .collect::<futures::stream::FuturesUnordered<_>>();
            while let Some(reply) = calls.next().await {
                let Ok(value) = reply else { continue };
                let Ok((voter, bytes)) =
                    serde_json::from_value::<(u32, alloy_primitives::Bytes)>(value)
                else {
                    continue;
                };
                let Ok(signature) = bytes.to_vec().into_boxed_slice().try_into() else {
                    continue;
                };
                if quorum.add(&HeadWitness { voter, signature }) == Ok(true) {
                    return true;
                }
            }
            false
        };
        eyre::ensure!(
            clock::timeout(clock, self.freshness.max_age, collect).await == Some(true),
            "no fresh quorum for the requested head"
        );
        let mut tracked = self.state.write();
        if let Some(current) = &tracked.head
            && current.revision.height > height
            && current.revision.term >= revision.term
        {
            current.check(self.freshness, clock)?;
            self.proof_client.admit_revision(&current.revision)?;
            return Ok(current.revision.clone());
        }
        self.proof_client.admit_revision(&revision)?;
        tracked.admit(&revision)?;
        if let Some(previous) = &tracked.head {
            eyre::ensure!(
                previous.revision.height < height || previous.revision == revision,
                "head changed during challenge"
            );
            eyre::ensure!(
                revision.term >= previous.revision.term,
                "head term regressed during challenge"
            );
        }
        if let (Some(holder), Some(term)) = (holder, &tracked.certificate) {
            eyre::ensure!(
                term.change().holder.as_slice() == holder.as_ref(),
                "holder changed during challenge"
            );
        }
        tracked.head = Some(ObservedState::witnessed(
            revision.clone(),
            issued,
            self.freshness,
            clock,
        )?);
        self.notify.notify_waiters();
        Ok(revision)
    }
}
