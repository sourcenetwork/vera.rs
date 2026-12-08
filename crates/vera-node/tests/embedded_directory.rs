//! The directory of an embedded node: free once the node stops, refused while one runs.

#[expect(
    dead_code,
    reason = "these tests take only a listen address from the shared helpers"
)]
mod support;

use std::{net::SocketAddr, path::Path, time::Duration};

use vera_jsonrpc::LocalRpcError;
use vera_modules::vera::administration::OperatorPolicy;
use vera_node::{EmbedError, EmbeddedConfig, EmbeddedNode, SoloGenesis};

const ACCOUNT_KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn config(directory: &Path) -> EmbeddedConfig {
    let genesis = SoloGenesis {
        sealed_bulletin: false,
        policies: Vec::new(),
        devices: Vec::new(),
        chain_id: 9_271,
        operators: OperatorPolicy {
            threshold: 1,
            keys: vec![ACCOUNT_KEY.into()],
        },
        timestamp: 1_800_000_000,
    };
    let listen: SocketAddr = support::listen_address();
    EmbeddedConfig::new(directory, genesis, listen)
}

async fn start(directory: &Path) -> Result<EmbeddedNode, EmbedError> {
    tokio::time::timeout(
        Duration::from_secs(60),
        EmbeddedNode::start(config(directory)),
    )
    .await
    .expect("start deadline")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_surviving_rpc_handle_does_not_hold_a_stopped_nodes_directory() {
    let directory = tempfile::tempdir().unwrap();
    let node = start(directory.path()).await.unwrap();
    let survivor = node.rpc().clone();
    let headers = survivor
        .subscribe("vera_subscribeHeaders", Vec::new(), 4)
        .await
        .unwrap();
    node.stop().await.unwrap();

    assert!(matches!(
        survivor
            .call_empty::<serde_json::Value>("vera_nodeStatus")
            .await,
        Err(LocalRpcError::Stopped)
    ));
    let restarted = start(directory.path()).await.unwrap();
    restarted.stop().await.unwrap();
    drop(headers);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directory_in_use_is_refused_instead_of_waited_for() {
    let directory = tempfile::tempdir().unwrap();
    let node = start(directory.path()).await.unwrap();

    let second = start(directory.path()).await;

    assert!(matches!(second, Err(EmbedError::DirectoryInUse(_))));
    node.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_occupied_rpc_address_fails_the_start_and_frees_the_directory() {
    let directory = tempfile::tempdir().unwrap();
    let occupant = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut occupied = config(directory.path());
    occupied.rpc_listen = Some(occupant.local_addr().unwrap());

    let refused = tokio::time::timeout(Duration::from_secs(60), EmbeddedNode::start(occupied))
        .await
        .expect("start deadline");

    let Err(EmbedError::RpcBind { address, .. }) = refused else {
        panic!("a node without its requested listener must not report a start");
    };
    assert_eq!(address, occupant.local_addr().unwrap());
    let node = start(directory.path()).await.unwrap();
    node.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn embedded_start_refuses_a_conflicting_finality_pin() -> anyhow::Result<()> {
    use std::num::NonZeroU64;

    use alloy_primitives::B256;
    use vera_node::Mldsa65ActivationPin;

    let directory = tempfile::tempdir()?;
    let mut configured = config(directory.path());
    let epoch = NonZeroU64::new(3).unwrap();
    configured.finality_pin = Some(Mldsa65ActivationPin {
        epoch,
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        commitment: B256::repeat_byte(0x87),
        archive: None,
    });
    std::fs::write(
        directory.path().join("mldsa65-activation.json"),
        serde_json::to_vec(&serde_json::json!({
            "epoch": epoch,
            "scheme": "ml-dsa-65",
            "commitment": B256::repeat_byte(0x42),
        }))?,
    )?;

    let result =
        tokio::time::timeout(Duration::from_secs(60), EmbeddedNode::start(configured)).await?;
    let Err(EmbedError::Stopped(reason)) = result else {
        anyhow::bail!("embedded startup must refuse a conflicting pin");
    };
    assert!(
        reason.contains("the embedded ML-DSA activation pin conflicts with the deployment file"),
        "{reason}"
    );
    let reopened = start(directory.path()).await?;
    reopened.stop().await?;
    Ok(())
}
