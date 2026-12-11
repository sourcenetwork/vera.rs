use std::time::Duration;

use jsonrpsee::core::client::ClientT as _;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

use super::*;
use crate::CorsOrigins;

const APP: &str = "https://app.example";
const OTHER: &str = "https://other.example";

fn start(origins: &[&str]) -> RpcServerHandle {
    let (server, _local) = RpcServer::new(NodeState::new(1, 0, 1), "127.0.0.1:0".parse().unwrap())
        .with_allowed_origins(CorsOrigins::new(origins))
        .start_with_local(None)
        .unwrap();
    server
}

async fn exchange(address: SocketAddr, request: String) -> String {
    timeout(Duration::from_secs(5), async {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        String::from_utf8(response).unwrap().to_ascii_lowercase()
    })
    .await
    .unwrap()
}

async fn preflight(address: SocketAddr, origin: &str) -> String {
    exchange(
        address,
        format!(
            "OPTIONS / HTTP/1.1\r\nHost: localhost\r\nOrigin: {origin}\r\n\
             Access-Control-Request-Method: POST\r\n\
             Access-Control-Request-Headers: content-type\r\nConnection: close\r\n\r\n"
        ),
    )
    .await
}

async fn status_call(address: SocketAddr, origin: &str) -> String {
    let body = r#"{"jsonrpc":"2.0","method":"vera_nodeStatus","id":1}"#;
    exchange(
        address,
        format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nOrigin: {origin}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        ),
    )
    .await
}

#[tokio::test]
async fn listed_origin_passes_preflight_and_reads_the_answer() {
    let server = start(&[APP]);
    let address = server.local_addr();

    let response = preflight(address, APP).await;
    assert!(response.starts_with("http/1.1 204"), "{response}");
    assert!(response.contains(&format!("access-control-allow-origin: {APP}")));
    assert!(response.contains("vary: origin"));
    assert!(response.contains("access-control-allow-methods: post"));
    assert!(response.contains("access-control-allow-headers: content-type"));
    assert!(response.contains("access-control-max-age: 600"));
    assert!(!response.contains("access-control-allow-credentials"));

    let response = status_call(address, APP).await;
    assert!(response.starts_with("http/1.1 200"), "{response}");
    assert!(response.contains(&format!("access-control-allow-origin: {APP}")));
    assert!(response.contains("vary: origin"));
    assert!(response.contains("\"chain_id\":1") || response.contains("\"chainid\":1"));
    server.stop();
}

#[tokio::test]
async fn unlisted_origin_sees_no_cors_headers() {
    let server = start(&[APP]);
    let address = server.local_addr();

    let response = preflight(address, OTHER).await;
    assert!(response.starts_with("http/1.1 405"), "{response}");
    assert!(!response.contains("access-control-"));

    let response = status_call(address, OTHER).await;
    assert!(response.starts_with("http/1.1 200"), "{response}");
    assert!(!response.contains("access-control-"));
    server.stop();
}

#[tokio::test]
async fn without_allowed_origins_http_carries_no_cors_headers() {
    let server = start(&[]);
    let address = server.local_addr();

    let response = preflight(address, APP).await;
    assert!(response.starts_with("http/1.1 405"), "{response}");
    assert!(!response.contains("access-control-"));
    assert!(!response.contains("vary:"));

    let response = status_call(address, APP).await;
    assert!(response.starts_with("http/1.1 200"), "{response}");
    assert!(!response.contains("access-control-"));
    assert!(!response.contains("vary:"));
    server.stop();
}

async fn websocket(address: SocketAddr, origin: Option<&str>) -> Result<crate::NodeStatus, String> {
    let mut headers = http::HeaderMap::new();
    if let Some(origin) = origin {
        headers.insert(http::header::ORIGIN, origin.parse().unwrap());
    }
    timeout(Duration::from_secs(5), async {
        let client = jsonrpsee::ws_client::WsClientBuilder::default()
            .set_headers(headers)
            .build(format!("ws://{address}"))
            .await
            .map_err(|error| error.to_string())?;
        client
            .request("vera_nodeStatus", jsonrpsee::rpc_params![])
            .await
            .map_err(|error| error.to_string())
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn websocket_upgrades_check_a_browser_origin() {
    let server = start(&[APP]);
    let address = server.local_addr();
    assert_eq!(websocket(address, Some(APP)).await.unwrap().chain_id, 1);
    assert_eq!(websocket(address, None).await.unwrap().chain_id, 1);
    assert!(websocket(address, Some(OTHER)).await.is_err());
    server.stop();

    // Without listed origins every origin is unlisted; a client that sends
    // none, as non-browser clients do, is unaffected.
    let server = start(&[]);
    let address = server.local_addr();
    assert!(websocket(address, Some(OTHER)).await.is_err());
    assert!(websocket(address, Some(APP)).await.is_err());
    assert_eq!(websocket(address, None).await.unwrap().chain_id, 1);
    server.stop();
}
