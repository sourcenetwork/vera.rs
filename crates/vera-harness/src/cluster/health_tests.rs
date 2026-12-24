use super::*;

#[test]
fn readiness_requires_a_matching_successful_rpc_response() {
    for body in [
        r#"{"jsonrpc":"2.0","id":1,"result":{"chainId":0}}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{"chainId":31337,"validatorIndex":2},"error":null}"#,
    ] {
        assert!(valid_response(body.as_bytes()));
    }
    for body in [
        r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"private"}}"#,
        r#"{"jsonrpc":"2.0","id":2,"result":{"chainId":1}}"#,
        r#"{"jsonrpc":"1.0","id":1,"result":{"chainId":1}}"#,
        r#"{"id":1,"result":{"chainId":1}}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{"chainId":"0x1"}}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{"chainId":-1}}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":"0x1"}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{"chainId":1},"error":{"code":-1}}"#,
        "[]",
        "private invalid response",
    ] {
        assert!(!valid_response(body.as_bytes()));
    }
}

#[tokio::test]
async fn readiness_timeout_reports_member_positions_without_endpoints() {
    let listeners = [
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
    ];
    let urls = listeners
        .iter()
        .map(|listener| format!("http://{}", listener.local_addr().unwrap()))
        .collect::<Vec<_>>();
    let config = HealthCheckConfig {
        timeout: Duration::from_millis(20),
        poll_interval: Duration::from_millis(50),
    };
    let error = wait_all_healthy(&urls, &config).await.unwrap_err();
    assert_eq!(error.unavailable_nodes(), Some([0, 1].as_slice()));
    let text = error.to_string();
    assert!(!text.contains("127.0.0.1"));
    assert!(!text.contains("http://"));
}

#[tokio::test]
async fn deadline_during_poll_delay_preserves_the_last_health_sample() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 2048];
        assert!(stream.read(&mut request).await.unwrap() > 0);
        let body = r#"{"jsonrpc":"2.0","id":1,"result":{"chainId":1}}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    });
    let config = HealthCheckConfig {
        timeout: Duration::from_secs(1),
        poll_interval: Duration::from_secs(2),
    };
    let error = wait_all_healthy(&[url, "invalid".into()], &config)
        .await
        .unwrap_err();
    assert_eq!(error.unavailable_nodes(), Some([1].as_slice()));
    server.await.unwrap();
}
