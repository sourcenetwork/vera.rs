//! Create a certified ring before the validator keys change. Participants
//! attest fixture keys here. The Orbis integration suite runs the DKG.

mod rpc_failure;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alloy_primitives::{B256, Bytes};
use vera_client::{
    BlsSigner, ClientError, DelegationScope, PolicyMarshalingType, Secp256k1SigningKey,
    VERA_ADDRESS, VeraClient, create_scoped_bearer_token,
    nodes::{NodeCommand, NodeInfo, NodeRequest, encode_node_request, sign_node_request},
    rings::{
        RingCommand, RingConfig, RingParticipantCommand, RingParticipantRequest, RingPublicKeys,
        RingRecord, RingState, encode_ring_command, encode_ring_participant_request,
        sign_ring_participant_request,
    },
};
use vera_domain::ConsensusPublicKey;

const POLICY: &str = "name: rotation
resources:
  - name: ring_policy
    relations:
      - name: creator
    permissions:
      - name: create_ring
        expr: creator
  - name: ring
";

pub(super) async fn create(
    client: &VeraClient,
    deployment: u64,
    root: B256,
    trusted: &ConsensusPublicKey,
) -> RingRecord {
    let worker = BlsSigner::new(7u64.into(), deployment).unwrap();
    let issuer = Secp256k1SigningKey::from_slice(&[30; 32]).unwrap();
    let actor = vera_crypto::secp256k1::did_from_secp256k1_pubkey(
        issuer.verifying_key().to_sec1_bytes().as_ref(),
    )
    .unwrap();
    let policy = client
        .native_create_policy(
            &worker,
            POLICY,
            PolicyMarshalingType::ShortYaml,
            Default::default(),
        )
        .await
        .unwrap()
        .policy_id;
    let policy_id = hex::encode(policy);
    client
        .native_register_object(&worker, policy, &policy_id, "ring_policy")
        .await
        .unwrap();
    client
        .native_set_relationship(
            &worker,
            policy,
            "ring_policy",
            &policy_id,
            "creator",
            &actor,
        )
        .await
        .unwrap();

    let submit = async |call: Bytes| {
        let wire = worker.sign_native_tx(VERA_ADDRESS, call).unwrap();
        let id = client.send_native_tx(&wire).await.unwrap();
        let proof = super::receipt::wait_for_proof(client, id, trusted).await;
        assert!(proof.verify(id, trusted).unwrap().success());
        proof.revision.height
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expires_at = now + 300;
    let members = [31, 32, 33].map(|seed| Secp256k1SigningKey::from_slice(&[seed; 32]).unwrap());
    let public = |key: &Secp256k1SigningKey| hex::encode(key.verifying_key().to_sec1_bytes());
    for key in &members {
        let request = sign_node_request(
            NodeRequest {
                deployment_root: root.0,
                deployment_id: deployment,
                node_key: public(key),
                sequence: 0,
                expires_at,
                command: NodeCommand::Register(NodeInfo {
                    peer_id: public(key),
                    controller_key: public(key),
                    allowed_policy_ids: vec![policy_id.clone()],
                    allowed_ring_ids: vec![],
                }),
            },
            key,
        )
        .unwrap();
        submit(encode_node_request(&request).unwrap()).await;
    }
    let mut peers: Vec<_> = members.iter().map(public).collect();
    peers.sort();
    let config = RingConfig {
        policy_id,
        peer_node_keys: peers,
        threshold: 2,
        pss_interval: 86400,
        current_version: 0,
        requires_pet: true,
        nonce: [1; 32],
        trusted_auth_relay_dids: None,
        pre_share_endpoints: vec![],
        reporting: Default::default(),
    };
    let ring = config.id().unwrap();
    let token = create_scoped_bearer_token(
        &issuer,
        worker.did(),
        deployment,
        now,
        expires_at,
        DelegationScope::ManageRings,
    )
    .unwrap();
    let mut height =
        submit(encode_ring_command(&RingCommand::Create(config), &token).unwrap()).await;
    let fixture_key = |seed| {
        hex::encode(
            blst::min_pk::SecretKey::key_gen(&[seed; 32], &[])
                .unwrap()
                .sk_to_pk()
                .to_bytes(),
        )
    };
    let keys = RingPublicKeys {
        public_key: fixture_key(42),
        pet_public_key: Some(fixture_key(43)),
    };
    for key in &members {
        let request = sign_ring_participant_request(
            RingParticipantRequest {
                deployment_root: root.0,
                deployment_id: deployment,
                ring_id: ring.clone(),
                node_key: public(key),
                command: RingParticipantCommand::Confirm(keys.clone()),
                expires_at,
            },
            key,
        )
        .unwrap();
        height = submit(encode_ring_participant_request(&request).unwrap()).await;
    }
    let record = client
        .read_threshold_ring(&ring, height, trusted)
        .await
        .unwrap()
        .record
        .unwrap();
    assert_eq!(record.state, RingState::Active { keys });
    record
}

// The server may still be publishing the proof for the newly installed revision.
// Only retry explicit capacity or finality signals, never a failed proof.
async fn read_certified<T>(
    mut read: impl AsyncFnMut() -> Result<T, ClientError>,
) -> Result<T, ClientError> {
    for _ in 0..2 {
        match read().await {
            Err(ClientError::ResourceBusy(_) | ClientError::FinalityPending(_)) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            result => return result,
        }
    }
    read().await
}

/// Require the snapshot schedule to reject a newer ring proof. The head can
/// advance again during the read, so authenticate each missing committee
/// from the joining validator's archive before asking again.
pub(super) async fn check_snapshot(
    client: &VeraClient,
    expected: &RingRecord,
    minimum: u64,
    snapshot: &vera_domain::Mldsa65TransitionTrust,
    store: &vera_client::administration::Mldsa65EvidenceStore,
    anchor: &vera_client::administration::Mldsa65ScheduleAnchor,
) {
    use vera_domain::LightBlockError::UntrustedFinalityEpoch;
    use vera_permission::PermissionError::Finalization;

    assert!(minimum / anchor.epoch_length > snapshot.latest_epoch());
    let mut trust = snapshot.clone();
    let deadline = tokio::time::Instant::now() + vera_e2e::readiness_deadline();
    loop {
        let result = read_certified(async || {
            client
                .read_threshold_ring_with_trust(&expected.id, minimum, &trust)
                .await
        })
        .await;
        match result {
            Ok(read) => {
                assert!(
                    trust.latest_epoch() > snapshot.latest_epoch(),
                    "the snapshot committee accepted a successor proof"
                );
                assert!(read.revision >= minimum);
                assert_eq!(read.record.as_ref(), Some(expected));
                return;
            }
            Err(ClientError::Permission(Finalization(UntrustedFinalityEpoch(epoch))))
                if epoch > trust.latest_epoch() && tokio::time::Instant::now() < deadline =>
            {
                trust = store
                    .restore_for_startup(anchor, snapshot.activation_epoch(), epoch)
                    .expect("authenticate the joining validator's successor committees")
                    .expect("the activation proof must be present after import");
            }
            Err(error) => panic!(
                "recovery_rpc_failure phase=ring-snapshot kind={} replica=0",
                rpc_failure::rpc_failure_kind(&error)
            ),
        }
    }
}

pub(super) async fn check(
    client: &VeraClient,
    expected: &RingRecord,
    minimum: u64,
    trust: &(impl vera_domain::FinalityTrust + Sync),
    phase: &'static str,
    replica: usize,
) {
    let read = read_certified(async || {
        client
            .read_threshold_ring_with_trust(&expected.id, minimum, trust)
            .await
    })
    .await
    .unwrap_or_else(|error| {
        panic!(
            "recovery_rpc_failure phase={phase} kind={} replica={replica}",
            rpc_failure::rpc_failure_kind(&error)
        );
    });
    assert!(read.revision >= minimum);
    assert_eq!(read.record.as_ref(), Some(expected));
}

/// A separate service receives public proofs while its verifier stays open.
pub(super) struct RingReader {
    directory: tempfile::TempDir,
    pub(super) trust: vera_client::service_finality::ServiceFinality,
}

impl RingReader {
    pub(super) fn open(
        anchor: &vera_client::administration::Mldsa65ScheduleAnchor,
        pin: &[u8],
        activation: u64,
        archive: &std::path::Path,
    ) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let config = serde_json::json!({
            "genesis": anchor.genesis.0,
            "epoch_length": anchor.epoch_length,
            "historical_key": vera_domain::encode_consensus_key(&anchor.historical_key),
            "required_through": activation,
        });
        std::fs::write(root.join("anchor.json"), config.to_string()).unwrap();
        std::fs::write(root.join("mldsa65-activation.json"), pin).unwrap();
        std::fs::create_dir(root.join("evidence")).unwrap();
        std::fs::copy(
            archive.join("activation.json"),
            root.join("evidence/activation.json"),
        )
        .unwrap();
        let trust = vera_client::service_finality::ServiceFinality::load(root).unwrap();
        trust
            .check(&anchor.historical_key, Some(anchor.genesis))
            .unwrap();
        Self { directory, trust }
    }

    pub(super) fn stage(&self, archive: &std::path::Path, epoch: u64) {
        let file = format!("epoch-{epoch:020}.json");
        std::fs::copy(
            archive.join(&file),
            self.directory.path().join("evidence").join(file),
        )
        .unwrap();
    }
}

#[tokio::test]
async fn only_retry_temporary_proof_unavailability() {
    let mut replies = [
        Err(ClientError::ResourceBusy("publishing".into())),
        Err(ClientError::FinalityPending("pending".into())),
        Ok(42),
    ]
    .into_iter();
    assert_eq!(
        read_certified(async || replies.next().unwrap())
            .await
            .unwrap(),
        42
    );

    let mut attempts = 0;
    let result = read_certified(async || {
        attempts += 1;
        Err::<(), _>(ClientError::ResourceBusy("busy".into()))
    })
    .await;
    assert!(matches!(result, Err(ClientError::ResourceBusy(_))));
    assert_eq!(attempts, 3);

    let mut attempts = 0;
    let result = read_certified(async || {
        attempts += 1;
        Err::<(), _>(ClientError::Permission(
            vera_permission::PermissionError::Finalization(
                vera_domain::LightBlockError::UntrustedFinalityEpoch(7),
            ),
        ))
    })
    .await;
    assert_eq!(
        rpc_failure::rpc_failure_kind(&result.unwrap_err()),
        "untrusted-epoch"
    );
    assert_eq!(attempts, 1);
}
