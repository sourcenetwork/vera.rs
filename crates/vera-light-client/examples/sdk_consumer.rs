//! A consumer of a running deployment whose trust comes from its genesis record.
//!
//! Usage: `sdk_consumer <rpc-url> <ws-url> <genesis.json>`. Every read is
//! verified under the genesis record's consensus key, never a node's word.
//! It runs natively: `vera-client` does not build for WebAssembly.
#![cfg_attr(target_arch = "wasm32", no_main)]
#![cfg(not(target_arch = "wasm32"))]

use std::{sync::Arc, time::Duration};

use eyre::{ensure, eyre};
use vera_client::{
    AccessRequest, Actor, BlsSigner, GenesisTrust, Object, Operation, PERMISSION_LIMITS,
    PolicyMarshalingType, VeraClient, random_policy_nonce,
};
use vera_light_client::{FreshnessPolicy, HeaderChain, HttpWsTransport, ProofClient};

const POLICY: &str = "\
name: sdk-consumer
resources:
  - name: document
    relations:
      - name: reader
        types: [actor]
    permissions:
      - name: read
        expr: reader
";
const OUTSIDER: &str = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
const BUDGET: Duration = Duration::from_secs(60);

fn read_request(actor: &str) -> eyre::Result<AccessRequest> {
    Ok(AccessRequest {
        actor: Actor(actor.parse()?),
        operations: vec![Operation {
            object: Object {
                resource: "document".into(),
                id: "report".into(),
            },
            permission: "read".into(),
        }],
    })
}

#[tokio::main]
async fn main() -> eyre::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let [_, rpc, ws, genesis] = args.as_slice() else {
        return Err(eyre!(
            "usage: sdk_consumer <rpc-url> <ws-url> <genesis.json>"
        ));
    };
    let trust = GenesisTrust::read(genesis.as_ref())?;
    let client = VeraClient::new(rpc.as_str());
    ensure!(
        client.chain_id().await? == trust.chain_id,
        "node serves another chain"
    );

    let revision = client
        .wait_for_finalized_revision(1, &trust, BUDGET)
        .await?;
    println!("finality: revision {} certified", revision.height);

    let signer = BlsSigner::random(trust.chain_id)?;
    let created = client
        .native_create_policy_certified(
            &signer,
            POLICY,
            PolicyMarshalingType::ShortYaml,
            random_policy_nonce(),
            &trust,
            BUDGET,
        )
        .await?;
    println!(
        "policy: {} created at certified revision {}",
        created.policy_id, created.receipt.height
    );
    let record = client
        .read_policy(
            created.policy_id,
            created.receipt.height,
            &trust.consensus_key,
        )
        .await?;
    let stored = record
        .value
        .ok_or_else(|| eyre!("policy certified absent"))?;
    ensure!(stored.metadata.owner_did == signer.did(), "owner differs");

    let registered = client
        .native_register_object(&signer, created.policy_id, "report", "document")
        .await?;
    let registered = client.certify(&registered, &trust, BUDGET).await?;
    let policy = hex::encode(created.policy_id);
    let mut decisions = Vec::new();
    for actor in [signer.did(), OUTSIDER] {
        let (_, allowed) = client
            .verify_current_access(
                &policy,
                &read_request(actor)?,
                registered.height,
                &trust.consensus_key,
                PERMISSION_LIMITS,
            )
            .await?;
        decisions.push(allowed);
    }
    ensure!(
        decisions == [true, false],
        "unexpected decisions {decisions:?}"
    );
    println!(
        "access: owner allowed, outsider denied at or above {}",
        registered.height
    );

    let transport = Arc::new(HttpWsTransport::new(rpc, ws)?);
    let proofs = ProofClient::with_transport(transport.clone(), trust);
    let headers = HeaderChain::start(transport, proofs, FreshnessPolicy::default())?;
    let followed = headers
        .wait_for_height(registered.height + 1, BUDGET)
        .await?;
    println!(
        "headers: followed to certified revision {}",
        followed.height
    );
    println!("RESULT: PASS");
    Ok(())
}
