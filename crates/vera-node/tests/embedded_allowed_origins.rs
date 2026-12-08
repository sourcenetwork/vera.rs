//! A browser page on an allowed origin calls an embedded node's listener directly.

use std::{net::SocketAddr, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use vera_config::AllowedOrigins;
use vera_modules::vera::administration::OperatorPolicy;
use vera_node::{EmbeddedConfig, EmbeddedNode, SoloGenesis};

const ACCOUNT_KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn config(directory: &std::path::Path) -> EmbeddedConfig {
    let genesis = SoloGenesis {
        sealed_bulletin: false,
        policies: Vec::new(),
        devices: Vec::new(),
        chain_id: 9_431,
        operators: OperatorPolicy {
            threshold: 1,
            keys: vec![ACCOUNT_KEY.into()],
        },
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    };
    let mut config = EmbeddedConfig::new(directory, genesis, "127.0.0.1:0".parse().unwrap());
    config.rpc_listen = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    config
}

async fn preflight(address: SocketAddr, origin: &str) -> String {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut stream = TcpStream::connect(address).await.unwrap();
        let request = format!(
            "OPTIONS / HTTP/1.1\r\nHost: localhost\r\nOrigin: {origin}\r\n\
             Access-Control-Request-Method: POST\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        String::from_utf8(response).unwrap().to_ascii_lowercase()
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_listener_admits_only_the_configured_origins() {
    let directory = tempfile::tempdir().unwrap();
    let mut settings = config(directory.path());
    settings.rpc_allowed_origins = AllowedOrigins::new(["http://localhost:5173"]).unwrap();
    let node = EmbeddedNode::start(settings).await.unwrap();
    let address = node.rpc_addr().unwrap();

    let allowed = preflight(address, "http://localhost:5173").await;
    assert!(allowed.starts_with("http/1.1 204"), "{allowed}");
    assert!(allowed.contains("access-control-allow-origin: http://localhost:5173"));

    let refused = preflight(address, "https://other.example").await;
    assert!(refused.starts_with("http/1.1 405"), "{refused}");
    assert!(!refused.contains("access-control-"));
    node.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn without_origins_the_listener_refuses_every_preflight() {
    let directory = tempfile::tempdir().unwrap();
    let node = EmbeddedNode::start(config(directory.path())).await.unwrap();
    let response = preflight(node.rpc_addr().unwrap(), "http://localhost:5173").await;
    assert!(response.starts_with("http/1.1 405"), "{response}");
    assert!(!response.contains("access-control-"));
    node.stop().await.unwrap();
}
