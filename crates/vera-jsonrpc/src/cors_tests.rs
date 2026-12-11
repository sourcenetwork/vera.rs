use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use http::header::{ACCESS_CONTROL_ALLOW_CREDENTIALS, CONNECTION, SEC_WEBSOCKET_KEY, UPGRADE};

use super::*;

#[derive(Clone, Default)]
struct Inner(Arc<AtomicUsize>);

impl Service<HttpRequest<()>> for Inner {
    type Response = HttpResponse;
    type Error = BoxError;
    type Future = std::future::Ready<Result<HttpResponse, BoxError>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: HttpRequest<()>) -> Self::Future {
        self.0.fetch_add(1, Ordering::SeqCst);
        let status = if request.method() == Method::POST {
            StatusCode::OK
        } else {
            StatusCode::METHOD_NOT_ALLOWED
        };
        let mut response = HttpResponse::new(HttpBody::empty());
        *response.status_mut() = status;
        std::future::ready(Ok(response))
    }
}

fn request(method: Method, origin: Option<&str>) -> http::request::Builder {
    let builder = http::Request::builder().method(method).uri("/");
    match origin {
        Some(origin) => builder.header(ORIGIN, origin),
        None => builder,
    }
}

fn preflight_request(origin: &str) -> HttpRequest<()> {
    request(Method::OPTIONS, Some(origin))
        .header(ACCESS_CONTROL_REQUEST_METHOD, "POST")
        .header("access-control-request-headers", "content-type")
        .body(())
        .unwrap()
}

fn upgrade_request(origin: Option<&str>) -> HttpRequest<()> {
    request(Method::GET, origin)
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header("sec-websocket-version", "13")
        .header(SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .body(())
        .unwrap()
}

async fn answer(origins: &[&str], request: HttpRequest<()>) -> (HttpResponse, usize) {
    let inner = Inner::default();
    let calls = inner.0.clone();
    let mut service = CorsLayer::new(CorsOrigins::new(origins)).layer(inner);
    let response = service.call(request).await.unwrap();
    (response, calls.load(Ordering::SeqCst))
}

fn header(response: &HttpResponse, name: http::header::HeaderName) -> Option<&str> {
    response
        .headers()
        .get(name)
        .map(|value| value.to_str().unwrap())
}

const APP: &str = "https://app.example";

#[tokio::test]
async fn listed_preflight_is_answered_without_the_server() {
    let (response, calls) = answer(&[APP], preflight_request(APP)).await;
    assert_eq!(calls, 0);
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(header(&response, ACCESS_CONTROL_ALLOW_ORIGIN), Some(APP));
    assert_eq!(header(&response, VARY), Some("Origin"));
    assert_eq!(
        header(&response, ACCESS_CONTROL_ALLOW_METHODS),
        Some("POST")
    );
    assert_eq!(
        header(&response, ACCESS_CONTROL_ALLOW_HEADERS),
        Some("content-type")
    );
    assert_eq!(header(&response, ACCESS_CONTROL_MAX_AGE), Some("600"));
    assert_eq!(header(&response, ACCESS_CONTROL_ALLOW_CREDENTIALS), None);
}

#[tokio::test]
async fn unlisted_preflight_stays_refused() {
    let (response, calls) = answer(&[APP], preflight_request("https://other.example")).await;
    assert_eq!(calls, 1);
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(header(&response, ACCESS_CONTROL_ALLOW_ORIGIN), None);
    assert_eq!(header(&response, ACCESS_CONTROL_ALLOW_METHODS), None);
}

#[tokio::test]
async fn origins_match_exactly() {
    for near in [
        "https://app.example:443",
        "https://APP.example",
        "http://app.example",
    ] {
        let (response, _) = answer(&[APP], preflight_request(near)).await;
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED, "{near}");
    }
}

#[tokio::test]
async fn listed_request_carries_allow_origin() {
    let (response, calls) = answer(
        &["http://localhost:5173", APP],
        request(Method::POST, Some(APP)).body(()).unwrap(),
    )
    .await;
    assert_eq!(calls, 1);
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(header(&response, ACCESS_CONTROL_ALLOW_ORIGIN), Some(APP));
    assert_eq!(header(&response, VARY), Some("Origin"));
    assert_eq!(header(&response, ACCESS_CONTROL_ALLOW_CREDENTIALS), None);
}

#[tokio::test]
async fn unlisted_request_gets_no_allow_origin() {
    let (response, _) = answer(
        &[APP],
        request(Method::POST, Some("https://other.example"))
            .body(())
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(header(&response, ACCESS_CONTROL_ALLOW_ORIGIN), None);
    assert_eq!(header(&response, VARY), Some("Origin"));
}

#[tokio::test]
async fn any_admits_every_origin_by_echo() {
    let origin = "https://anything.example";
    let (response, calls) = answer(&["*"], preflight_request(origin)).await;
    assert_eq!(calls, 0);
    assert_eq!(header(&response, ACCESS_CONTROL_ALLOW_ORIGIN), Some(origin));
    let (response, _) = answer(&["*"], upgrade_request(Some(origin))).await;
    assert_ne!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn closed_policy_sends_no_cors_headers_over_http() {
    let (response, calls) = answer(&[], preflight_request(APP)).await;
    assert_eq!(calls, 1);
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(response.headers().is_empty());
    let (response, calls) = answer(&[], request(Method::POST, Some(APP)).body(()).unwrap()).await;
    assert_eq!(calls, 1);
    assert_eq!(header(&response, ACCESS_CONTROL_ALLOW_ORIGIN), None);
    assert!(response.headers().is_empty());
    let (response, calls) = answer(&[], request(Method::POST, None).body(()).unwrap()).await;
    assert_eq!((calls, response.status()), (1, StatusCode::OK));
}

#[tokio::test]
async fn closed_policy_refuses_a_websocket_upgrade_that_names_an_origin() {
    for origin in [APP, "http://localhost:5173", "null"] {
        let (response, calls) = answer(&[], upgrade_request(Some(origin))).await;
        assert_eq!(calls, 0, "{origin}");
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{origin}");
        assert_eq!(header(&response, ACCESS_CONTROL_ALLOW_ORIGIN), None);
    }
    let (response, calls) = answer(&[], upgrade_request(None)).await;
    assert_eq!(
        calls, 1,
        "a client that is not a browser page sends no origin"
    );
    assert!(response.headers().is_empty());
}

#[tokio::test]
async fn websocket_upgrade_checks_a_browser_origin() {
    let (response, calls) = answer(&[APP], upgrade_request(Some("https://other.example"))).await;
    assert_eq!(calls, 0);
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let (_, calls) = answer(&[APP], upgrade_request(Some(APP))).await;
    assert_eq!(calls, 1);

    let (_, calls) = answer(&[APP], upgrade_request(None)).await;
    assert_eq!(calls, 1);
}

#[tokio::test]
async fn options_without_preflight_headers_reach_the_server() {
    let (response, calls) = answer(
        &[APP],
        request(Method::OPTIONS, Some(APP)).body(()).unwrap(),
    )
    .await;
    assert_eq!(calls, 1);
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
}
