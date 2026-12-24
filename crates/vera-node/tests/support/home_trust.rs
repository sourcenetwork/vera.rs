//! Finality trust for a home's light blocks, rooted in its genesis record.

use serde_json::json;
use vera_node::EmbeddedNode;

/// The committees of the home `node` runs, rooted in its genesis record and
/// extended from the node's committee evidence as a revision needs them.
pub(crate) struct HomeTrust {
    rpc: vera_jsonrpc::LocalRpc,
    client_terms: vera_domain::HomeTerms,
    anchor: vera_client::administration::Mldsa65ScheduleAnchor,
    store: vera_client::administration::Mldsa65EvidenceStore,
    schedule: std::sync::Mutex<vera_domain::Mldsa65TransitionTrust>,
    _directory: tempfile::TempDir,
}

impl HomeTrust {
    pub(crate) fn of(node: &EmbeddedNode) -> Self {
        Self::for_client(node, None)
    }

    /// The node authenticates committee evidence with the terms it has accepted.
    /// A client verifying a handover can still know only the predecessor.
    pub(crate) fn for_client(
        node: &EmbeddedNode,
        client_terms: Option<vera_domain::HomeTerms>,
    ) -> Self {
        let root = vera_node::home_trust_root(&node.record().unwrap(), node.genesis_id())
            .unwrap()
            .expect("an embedded node runs a home");
        let directory = tempfile::tempdir().unwrap();
        // The tests read from the node they run, as a device reads from the
        // one it follows.
        let store = vera_client::administration::Mldsa65EvidenceStore::new(directory.path())
            .with_home_terms(node.accepted_home_terms().unwrap().from_followed_device());
        store
            .store_genesis_activation(&root.anchor, &root.committee)
            .unwrap();
        let schedule = store.restore(&root.anchor, 0).unwrap();
        Self {
            rpc: node.rpc().clone(),
            client_terms: client_terms.unwrap_or_else(|| store.home_terms()),
            anchor: root.anchor,
            store,
            schedule: std::sync::Mutex::new(schedule),
            _directory: directory,
        }
    }

    #[cfg(feature = "post-quantum")]
    #[allow(dead_code, reason = "only backup tests verify holder challenges")]
    pub(crate) fn authority(
        &self,
        epoch: u64,
    ) -> (vera_domain::Mldsa65EpochTrust, vera_domain::PublicKey) {
        self.reach(epoch);
        let schedule = self.schedule.lock().unwrap();
        let checkpoint = schedule.checkpoint_at(epoch).unwrap();
        (
            vera_domain::Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint.clone())
                .unwrap(),
            schedule.home_terms().current().unwrap(),
        )
    }

    /// Install the committees through `epoch` the node serves evidence for.
    fn reach(&self, epoch: u64) {
        let mut schedule = self.schedule.lock().unwrap();
        while schedule.latest_epoch() < epoch {
            let next = schedule.latest_epoch() + 1;
            let evidence: Option<serde_json::Value> =
                futures::executor::block_on(self.rpc.request(
                    "vera_getMldsa65CommitteeEvidence",
                    vec![json!(format!("{next:#x}"))],
                ))
                .unwrap();
            let Some(evidence) = evidence else {
                return;
            };
            self.store
                .store_successor(&self.anchor, next, &serde_json::to_vec(&evidence).unwrap())
                .unwrap();
            *schedule = self.store.restore(&self.anchor, next).unwrap();
        }
    }
}

impl vera_domain::FinalityTrust for HomeTrust {
    fn home_terms(&self) -> Option<vera_domain::HomeTerms> {
        Some(self.client_terms.clone())
    }
    fn finalized_block(
        &self,
        light: &vera_domain::LightBlock,
    ) -> Result<vera_domain::Block, vera_domain::LightBlockError> {
        self.finalized_block_signed(light).map(|(block, _)| block)
    }

    fn finalized_block_signed(
        &self,
        light: &vera_domain::LightBlock,
    ) -> Result<(vera_domain::Block, Option<vera_domain::HomeSigner>), vera_domain::LightBlockError>
    {
        let result = self.schedule.lock().unwrap().finalized_block_signed(light);
        let Err(vera_domain::LightBlockError::UntrustedFinalityEpoch(epoch)) = result else {
            return result;
        };
        self.reach(epoch);
        self.schedule.lock().unwrap().finalized_block_signed(light)
    }
}
