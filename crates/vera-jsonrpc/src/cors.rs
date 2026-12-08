//! Cross-origin access for browser pages that call the listener directly.
//!
//! Every answer the listener gives is public and verified by the client, so
//! the policy only decides which pages may read it. Credentials are never
//! allowed, and an origin that is not listed gets no CORS headers, a refused
//! preflight and, for a WebSocket upgrade, a refusal. With no origin
//! configured every origin is unlisted. A client that sends no `Origin`
//! header is not a browser page and is served on both transports.

use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use http::{
    HeaderMap, HeaderValue, Method, StatusCode,
    header::{
        ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
        ACCESS_CONTROL_MAX_AGE, ACCESS_CONTROL_REQUEST_METHOD, ORIGIN, VARY,
    },
};
use jsonrpsee_server::{HttpBody, HttpRequest, HttpResponse};
use tower::{Layer, Service};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Seconds a browser may reuse an allowed preflight.
pub const PREFLIGHT_MAX_AGE_SECS: u32 = 600;

/// Browser origins allowed to read the listener's answers.
///
/// Entries are compared byte for byte with the request's `Origin` header;
/// a single `"*"` entry admits every origin.
#[derive(Debug, Clone, Default)]
pub struct CorsOrigins(Policy);

#[derive(Debug, Clone, Default)]
enum Policy {
    #[default]
    Closed,
    Any,
    Listed(Vec<Vec<u8>>),
}

impl CorsOrigins {
    /// The policy for `entries`; empty keeps cross-origin calls refused.
    #[must_use]
    pub fn new<I, S>(entries: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let entries: Vec<Vec<u8>> = entries
            .into_iter()
            .map(|entry| entry.as_ref().as_bytes().to_vec())
            .collect();
        Self(match entries.as_slice() {
            [] => Policy::Closed,
            [only] if only == b"*" => Policy::Any,
            _ => Policy::Listed(entries),
        })
    }

    const fn is_closed(&self) -> bool {
        matches!(self.0, Policy::Closed)
    }

    fn admits(&self, origin: &HeaderValue) -> bool {
        match &self.0 {
            Policy::Closed => false,
            Policy::Any => true,
            Policy::Listed(entries) => entries.iter().any(|entry| entry == origin.as_bytes()),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CorsLayer(Arc<CorsOrigins>);

impl CorsLayer {
    pub(crate) fn new(origins: CorsOrigins) -> Self {
        Self(Arc::new(origins))
    }
}

impl<S> Layer<S> for CorsLayer {
    type Service = Cors<S>;

    fn layer(&self, inner: S) -> Self::Service {
        Cors {
            origins: self.0.clone(),
            inner,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Cors<S> {
    origins: Arc<CorsOrigins>,
    inner: S,
}

impl<S, B> Service<HttpRequest<B>> for Cors<S>
where
    S: Service<HttpRequest<B>, Response = HttpResponse, Error = BoxError>,
    S::Future: Send + 'static,
{
    type Response = HttpResponse;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: HttpRequest<B>) -> Self::Future {
        let has_origin = request.headers().contains_key(ORIGIN);
        if self.origins.is_closed() {
            // A browser reads an HTTP answer only with CORS headers, which a
            // closed policy never sends. A WebSocket has no such check, so
            // the upgrade a page asks for is refused here.
            if has_origin && jsonrpsee_server::ws::is_upgrade_request(&request) {
                return Box::pin(std::future::ready(Ok(refused_upgrade())));
            }
            return Box::pin(self.inner.call(request));
        }
        let allowed = request
            .headers()
            .get(ORIGIN)
            .filter(|origin| self.origins.admits(origin))
            .cloned();
        if let Some(origin) = &allowed
            && is_preflight(&request)
        {
            return Box::pin(std::future::ready(Ok(preflight(origin))));
        }
        if has_origin && allowed.is_none() && jsonrpsee_server::ws::is_upgrade_request(&request) {
            return Box::pin(std::future::ready(Ok(refused_upgrade())));
        }
        let response = self.inner.call(request);
        Box::pin(async move {
            let mut response = response.await?;
            mark(response.headers_mut(), allowed);
            Ok(response)
        })
    }
}

fn is_preflight<B>(request: &HttpRequest<B>) -> bool {
    request.method() == Method::OPTIONS
        && request
            .headers()
            .contains_key(ACCESS_CONTROL_REQUEST_METHOD)
}

fn mark(headers: &mut HeaderMap, allowed: Option<HeaderValue>) {
    headers.append(VARY, HeaderValue::from_static("Origin"));
    if let Some(origin) = allowed {
        headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    }
}

fn preflight(origin: &HeaderValue) -> HttpResponse {
    let mut response = HttpResponse::new(HttpBody::empty());
    *response.status_mut() = StatusCode::NO_CONTENT;
    let headers = response.headers_mut();
    mark(headers, Some(origin.clone()));
    headers.insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("POST"),
    );
    headers.insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("content-type"),
    );
    headers.insert(
        ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from(PREFLIGHT_MAX_AGE_SECS),
    );
    response
}

fn refused_upgrade() -> HttpResponse {
    let mut response = HttpResponse::new(HttpBody::from("origin not allowed"));
    *response.status_mut() = StatusCode::FORBIDDEN;
    response
        .headers_mut()
        .insert(VARY, HeaderValue::from_static("Origin"));
    response
}

#[cfg(test)]
#[path = "cors_tests.rs"]
mod tests;
