//! Create a certified ring before the validator keys change. Participants
//! attest fixture keys here. The Orbis integration suite runs the DKG.

use std::time::{SystemTime, UNIX_EPOCH};

use alloy_primitives::{B256, Bytes};
use vera_client::{
    BlsSigner, DelegationScope, PolicyMarshalingType, Secp256k1SigningKey, VERA_ADDRESS,
    VeraClient, create_scoped_bearer_token,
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

pub(super) async fn check(
    client: &VeraClient,
    expected: &RingRecord,
    minimum: u64,
    trust: &(impl vera_domain::FinalityTrust + Sync),
) {
    let read = client
        .read_threshold_ring_with_trust(&expected.id, minimum, trust)
        .await
        .unwrap();
    assert!(read.revision >= minimum);
    assert_eq!(read.record.as_ref(), Some(expected));
}
