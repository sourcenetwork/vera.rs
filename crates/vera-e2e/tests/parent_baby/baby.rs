//! A baby deployment: one embedded validator on a user's device, holding its own policy.

use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};

use alloy_primitives::B256;
use vera_client::{
    BlsSigner, VeraClient,
    administration::{Mldsa65EvidenceStore, Mldsa65LiveFinality},
    anchoring::{DeploymentRegistration, KeylessDeployment},
};
use vera_domain::{LightBlock, TermCertificate, TermChange};
use vera_modules::vera::administration::OperatorPolicy;
use vera_node::{EmbeddedConfig, EmbeddedNode, SOLO_BLOCKS_PER_EPOCH, SoloGenesis};

const POLICY: &str = "\
name: shared-home
resources:
  - name: collection
    relations:
      - name: reader
        types: [actor]
    permissions:
      - name: read
        expr: reader
";
const ACCOUNT_KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

pub(crate) struct Baby {
    pub(crate) node: EmbeddedNode,
    pub(crate) client: VeraClient,
    /// The home as anchors name it, by its genesis block and first committee,
    /// with the committees its revisions verify under.
    pub(crate) home: KeylessDeployment<Mldsa65LiveFinality>,
    /// How the parent's operators register the home.
    pub(crate) registration: DeploymentRegistration,
    pub(crate) chain_id: u64,
    _evidence: tempfile::TempDir,
}

fn loopback() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

/// A term change approved by the operator whose secret key is `secret`; the
/// account key of every baby is the public key of secret 1.
pub(crate) fn certify(change: TermChange, secret: u8) -> TermCertificate {
    let mut bytes = [0u8; 32];
    bytes[31] = secret;
    let key = vera_client::Secp256k1SigningKey::from_bytes((&bytes).into()).unwrap();
    TermCertificate::by_operators(
        change,
        vec![vera_client::term::approve_term(&change, 0, &key).unwrap()],
    )
}

/// The operator policy of every baby: its owner's account key.
pub(crate) fn operators() -> OperatorPolicy {
    OperatorPolicy {
        threshold: 1,
        keys: vec![ACCOUNT_KEY.into()],
    }
}

/// The identity of a new home, which the device that opens it creates.
pub(crate) fn deal(chain_id: u64) -> SoloGenesis {
    SoloGenesis {
        blocks_per_epoch: vera_node::SOLO_BLOCKS_PER_EPOCH,
        sealed_bulletin: false,
        policies: Vec::new(),
        devices: Vec::new(),
        chain_id,
        operators: operators(),
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    }
}

impl Baby {
    /// Open the home `identity` names in `directory`, creating it there.
    /// `continuous` proposes at the daemon's cadence instead of waiting for
    /// requests, so the chain grows on its own.
    pub(crate) async fn open(directory: &Path, identity: SoloGenesis, continuous: bool) -> Self {
        let chain_id = identity.chain_id;
        let mut config = EmbeddedConfig::new(directory, identity, loopback());
        config.rpc_listen = Some(loopback());
        if continuous {
            config.pacing = None;
        }
        let node = EmbeddedNode::start(config).await.unwrap();
        let url = format!("http://{}", node.rpc_addr().unwrap());
        let root = vera_node::home_trust_root(&node.record().unwrap(), node.genesis_id())
            .unwrap()
            .expect("an embedded node runs a home");
        let (registration, deployment) = root.anchor_registration(operators());
        let evidence = tempfile::tempdir().unwrap();
        let store = Mldsa65EvidenceStore::new(evidence.path())
            .with_home_terms(node.accepted_home_terms().unwrap());
        store
            .store_genesis_activation(&root.anchor, &root.committee)
            .unwrap();
        let schedule = store.restore(&root.anchor, 0).unwrap();
        let finality = Mldsa65LiveFinality::new(schedule, Arc::new(VeraClient::new(&url)), store);
        Self {
            node,
            client: VeraClient::new(url),
            home: KeylessDeployment {
                deployment,
                finality,
            },
            registration,
            chain_id,
            _evidence: evidence,
        }
    }

    /// The deployment's identifier, as its anchors carry it.
    pub(crate) const fn id(&self) -> B256 {
        self.home.deployment
    }

    /// Verify the committees through the epoch of `height`.
    pub(crate) async fn trust_through(&self, height: u64) {
        assert!(
            self.home
                .finality
                .refresh_through(height / SOLO_BLOCKS_PER_EPOCH)
                .await
                .unwrap(),
            "the home serves its committees through height {height}"
        );
    }

    /// Create the policy, register `notes` under it and grant `reader` read access.
    pub(crate) async fn share_notes(&self, author: &BlsSigner, reader: &str) -> String {
        let created = self
            .client
            .native_create_policy(
                author,
                POLICY,
                vera_client::PolicyMarshalingType::ShortYaml,
                vera_client::random_policy_nonce(),
            )
            .await
            .unwrap()
            .receipt;
        assert!(created.success);
        let policy = self.client.get_policy_ids().await.unwrap().remove(0);
        let id = vera_client::parse_policy_id(&policy).unwrap();
        let registered = self
            .client
            .native_register_object(author, id, "notes", "collection")
            .await
            .unwrap();
        assert!(registered.success);
        self.grant(author, &policy, reader).await;
        policy
    }

    pub(crate) async fn grant(&self, author: &BlsSigner, policy: &str, reader: &str) {
        let id = vera_client::parse_policy_id(policy).unwrap();
        let granted = self
            .client
            .native_set_relationship(author, id, "collection", "notes", "reader", reader)
            .await
            .unwrap();
        assert!(granted.success);
    }

    pub(crate) async fn revoke(&self, author: &BlsSigner, policy: &str, reader: &str) {
        let id = vera_client::parse_policy_id(policy).unwrap();
        let revoked = self
            .client
            .native_delete_relationship(author, id, "collection", "notes", "reader", reader)
            .await
            .unwrap();
        assert!(revoked.success);
    }

    /// Wait until the deployment has finalized `height`, then return that revision.
    pub(crate) async fn revision_at(&self, height: u64) -> LightBlock {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
        loop {
            let reached = self
                .client
                .node_status()
                .await
                .unwrap()
                .finalized_height
                .unwrap_or(0);
            if reached >= height {
                self.trust_through(height).await;
                return self
                    .client
                    .read_finalized_revision_with_trust(height, &self.home)
                    .await
                    .unwrap();
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "baby stalled at height {reached}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// Copy the directory of a stopped device: the copy is the same device, its
/// voter key included, and finalizes a history of its own once both run.
pub(crate) fn copy_device(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_device(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// The identifier of a revision's block, as an anchor records it.
pub(crate) fn block_hash(revision: &LightBlock) -> B256 {
    alloy_primitives::keccak256(revision.artifacts().unwrap().block)
}
