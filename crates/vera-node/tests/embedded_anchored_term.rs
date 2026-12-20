//! A deployment switches its active device while another deployment anchors
//! it: the new term's blocks are anchored only under the term certificate,
//! and the chain of anchors continues from the certificate's cut.

#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/devices.rs"]
mod devices;
#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/short_epochs.rs"]
mod short_epochs;
#[allow(
    dead_code,
    reason = "shared with tests that write through the method table"
)]
mod support;

use std::{net::SocketAddr, time::Duration};

use alloy_primitives::B256;
use devices::{certify, pair};
use vera_client::administration::{
    AdministrativeCommand, AdministrativeRequest, OperatorPolicy, SignedAdministrativeRequest,
    approve_administration,
};
use vera_client::{
    BlsSigner, ClientError, RefusalKind, VeraClient,
    anchoring::{AnchorSubmitterGrant, AnchoringError, DeploymentRegistration, KeylessDeployment},
};
use vera_node::{EmbedError, EmbeddedNode, TermRefusal};

use support::HomeTrust;

/// A home as anchors name it: by its genesis block and first committee.
type Home = KeylessDeployment<HomeTrust>;

const DEADLINE: Duration = Duration::from_secs(60);
const ACCOUNT_KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn loopback() -> Option<SocketAddr> {
    Some(SocketAddr::from(([127, 0, 0, 1], 0)))
}

fn client(node: &EmbeddedNode) -> VeraClient {
    VeraClient::new(format!("http://{}", node.rpc_addr().unwrap()))
}

async fn height(client: &VeraClient) -> u64 {
    client
        .node_status()
        .await
        .unwrap()
        .finalized_height
        .unwrap_or(0)
}

async fn reach(client: &VeraClient, target: u64) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    while height(client).await < target {
        assert!(
            tokio::time::Instant::now() < deadline,
            "stalled below {target}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The anchoring deployment and the relay its operators admit.
struct Anchoring {
    client: VeraClient,
    genesis: B256,
    trust: HomeTrust,
    relay: BlsSigner,
}

impl Anchoring {
    /// Register the home `registration` names as `deployment` and grant the relay.
    async fn admit(&self, registration: DeploymentRegistration, deployment: B256) {
        let mut secret = [0u8; 32];
        secret[31] = 1;
        let account = vera_client::Secp256k1SigningKey::from_bytes((&secret).into()).unwrap();
        let operator = BlsSigner::random(self.client.chain_id().await.unwrap()).unwrap();
        let commands = [
            AdministrativeCommand::RegisterDeployment(registration),
            AdministrativeCommand::SetAnchorSubmitter(AnchorSubmitterGrant {
                deployment: deployment.0,
                submitter: self.relay.did().to_owned(),
                quota: 16,
            }),
        ];
        for (sequence, command) in (0..).zip(commands) {
            let request = AdministrativeRequest {
                genesis_id: self.genesis.0,
                sequence,
                expires_at: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
                    + 300,
                command,
            };
            let approvals = vec![approve_administration(&request, 0, &account).unwrap()];
            let receipt = self
                .client
                .native_apply_administration(
                    &operator,
                    &SignedAdministrativeRequest { request, approvals },
                )
                .await
                .unwrap();
            assert!(receipt.success);
        }
    }

    /// Anchor the revision of `device` at `height` and return the refusal, if any.
    async fn anchor(
        &self,
        device: &VeraClient,
        owner: &Home,
        height: u64,
    ) -> Result<(), RefusalKind> {
        let revision = device
            .read_finalized_revision_with_trust(height, &owner.finality)
            .await
            .unwrap();
        let lineage = self
            .client
            .read_anchor_lineage(&owner.deployment, 0, &self.trust)
            .await
            .unwrap();
        let proof = device.anchor_proof(lineage.tip(), height).await.unwrap();
        let submission = self
            .client
            .submit_anchor(&self.relay, &revision, &owner.deployment, proof.as_ref())
            .await
            .unwrap();
        self.outcome(submission).await
    }

    async fn outcome(&self, submission: B256) -> Result<(), RefusalKind> {
        match self
            .client
            .await_anchor(submission, &self.trust, DEADLINE)
            .await
        {
            Ok(_) => Ok(()),
            Err(ClientError::Anchoring(AnchoringError::Refused(refusal))) => Err(refusal.kind),
            Err(error) => panic!("neither recorded nor refused: {error}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_switch_is_anchored_under_its_certificate_and_continues_from_its_cut() {
    let directories = [(); 3].map(|()| tempfile::tempdir().unwrap());
    let mut anchoring_config = support::config(directories[2].path(), 9_441);
    anchoring_config.rpc_listen = loopback();
    let anchoring_node = EmbeddedNode::start(anchoring_config).await.unwrap();

    let dealt = short_epochs::deployment(9_442, 93);
    let [mut first, mut second] = pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        Duration::from_secs(30),
    );
    first.active.rpc_listen = loopback();
    second.backup.rpc_listen = loopback();
    let mut laptop = EmbeddedNode::start(first.active.clone()).await.unwrap();
    let mut phone = EmbeddedNode::start(second.backup.clone()).await.unwrap();
    let (registration, deployment) =
        vera_node::home_trust_root(&laptop.record().unwrap(), laptop.genesis_id())
            .unwrap()
            .expect("an embedded node runs a home")
            .anchor_registration(OperatorPolicy {
                threshold: 1,
                keys: vec![ACCOUNT_KEY.into()],
            });
    let owner = KeylessDeployment {
        deployment,
        finality: HomeTrust::of(&laptop),
    };
    let (laptop_client, phone_client) = (client(&laptop), client(&phone));

    let anchoring = Anchoring {
        client: client(&anchoring_node),
        genesis: anchoring_node.genesis_id(),
        trust: HomeTrust::of(&anchoring_node),
        relay: BlsSigner::random(9_441).unwrap(),
    };
    anchoring.admit(registration, deployment).await;

    // Term 0: the laptop's chain is anchored.
    let anchored = height(&laptop_client).await.max(2);
    reach(&laptop_client, anchored).await;
    anchoring
        .anchor(&laptop_client, &owner, anchored)
        .await
        .unwrap();

    // The laptop hands over to the phone, and the account's operator certifies it.
    let change = loop {
        match laptop.hand_over(&second.key.public_key()).await {
            Ok(change) => break change,
            Err(EmbedError::Term(
                TermRefusal::Unsettled | TermRefusal::SuccessorNotCurrent { .. },
            )) => tokio::time::sleep(Duration::from_secs(1)).await,
            Err(error) => panic!("{error}"),
        }
    };
    let cut = change.cut.height;
    assert!(cut >= anchored);
    let certificate = certify(change);
    phone.take_over(certificate.clone()).await.unwrap();
    laptop.follow(certificate.clone()).await.unwrap();
    let phone_client = {
        drop(phone_client);
        client(&phone)
    };
    reach(&phone_client, cut + 2).await;

    // The relay must learn the switch independently of the anchoring deployment.
    assert!(matches!(
        phone_client
            .read_finalized_revision_with_trust(cut + 2, &owner.finality)
            .await,
        Err(ClientError::Finalization(
            vera_domain::LightBlockError::TermNotCertified {
                term: 1,
                certified: 0
            }
        ))
    ));
    let owner = KeylessDeployment {
        deployment,
        finality: HomeTrust::of(&phone),
    };

    // The phone's block is in term 1 and does descend from the anchor, but the
    // anchoring deployment holds no certificate of that term yet.
    assert_eq!(
        anchoring.anchor(&phone_client, &owner, cut + 2).await,
        Err(RefusalKind::Unauthorized)
    );
    let submission = anchoring
        .client
        .submit_term_change(&anchoring.relay, &deployment, &certificate)
        .await
        .unwrap();
    anchoring.outcome(submission).await.unwrap();

    let lineage = anchoring
        .client
        .read_anchor_lineage(&deployment, 0, &anchoring.trust)
        .await
        .unwrap();
    assert_eq!(lineage.certified_term(), 1);
    assert_eq!(lineage.tip(), Some((cut, certificate.change.cut.block)));
    let first_anchor = lineage
        .latest
        .clone()
        .expect("the term-0 anchor is the latest");
    assert_eq!((first_anchor.sequence, first_anchor.term), (1, 0));

    // The term's first anchor proves the cut.
    anchoring
        .anchor(&phone_client, &owner, cut + 2)
        .await
        .unwrap();
    let latest = anchoring
        .client
        .read_latest_anchor(&deployment, 0, &anchoring.trust)
        .await
        .unwrap()
        .record
        .unwrap();
    assert_eq!(
        (latest.sequence, latest.height, latest.term),
        (2, cut + 2, 1)
    );

    // The handover lost no block, so the term voids no anchor.
    let terms = anchoring
        .client
        .read_anchor_terms(&deployment, 0, 128, 0, &anchoring.trust)
        .await
        .unwrap()
        .entries;
    assert_eq!(terms.len(), 1);
    for anchor in [&first_anchor, &latest] {
        assert!(!terms[0].supersedes(anchor.sequence, anchor.height, &anchor.block_hash));
    }

    for node in [laptop, phone, anchoring_node] {
        node.stop().await.unwrap();
    }
}
