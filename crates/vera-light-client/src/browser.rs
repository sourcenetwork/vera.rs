//! The JavaScript host's `fetch` and `WebSocket` as an [`AcpTransport`].
//!
//! It runs wherever those globals exist: a browser page, a worker, or Node.js
//! 22 and later. It keeps the native transport's limits: a call's response is
//! refused past its byte limit, whether declared or streamed; the JSON-RPC
//! envelope is checked the same way; a call and a subscription's connection
//! and acknowledgement each have [`TRANSPORT_DEADLINE`]; and a header message
//! is limited to [`HEADER_MESSAGE_BYTES`].
//!
//! A browser cannot hold a WebSocket back. When more than
//! [`HEADER_QUEUE_LIMIT`] notifications wait unread, the subscription ends with
//! an error and header synchronization subscribes again, as natively after a
//! failure; the node then sends from its newest header on.

use std::{cell::Cell, rc::Rc};

use futures::{StreamExt as _, channel::mpsc};
use js_sys::{Reflect, Uint8Array};
use wasm_bindgen::{JsCast as _, JsValue, closure::Closure, prelude::wasm_bindgen};
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    AbortController, BinaryType, CloseEvent, Headers, MessageEvent, ReadableStreamDefaultReader,
    Request, RequestInit, Response, WebSocket,
};

use crate::{
    clock,
    header_sync::{HEADER_MESSAGE_BYTES, extract_header, subscribe_request, subscription_id},
    platform::{self, PlatformFuture},
    rpc::{decode_response, request_body},
    transport::{AcpTransport, HeaderStream, TRANSPORT_DEADLINE, TransportError},
};

/// Most header notifications a subscription holds unread before it ends.
pub const HEADER_QUEUE_LIMIT: usize = 64;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = fetch)]
    fn fetch_request(request: &Request) -> js_sys::Promise;
}

/// `fetch` for calls and a `WebSocket` for headers.
#[derive(Clone, Debug)]
pub struct BrowserTransport {
    rpc_url: String,
    ws_url: Option<String>,
}

impl BrowserTransport {
    /// Send calls to `rpc_url` and subscribe to headers at `ws_url`.
    pub fn new(rpc_url: &str, ws_url: &str) -> eyre::Result<Self> {
        Ok(Self {
            ws_url: Some(ws_url.to_string()),
            ..Self::calls_only(rpc_url)?
        })
    }

    /// A transport for calls alone; subscribing to headers fails.
    pub fn calls_only(rpc_url: &str) -> eyre::Result<Self> {
        Ok(Self {
            rpc_url: rpc_url.to_string(),
            ws_url: None,
        })
    }

    pub(crate) fn headers_only(ws_url: &str) -> Self {
        Self {
            rpc_url: String::new(),
            ws_url: Some(ws_url.to_string()),
        }
    }
}

impl AcpTransport for BrowserTransport {
    fn call(
        &self,
        method: &'static str,
        params: serde_json::Value,
        max_bytes: usize,
    ) -> PlatformFuture<'_, Result<serde_json::Value, TransportError>> {
        Box::pin(fetch_call(&self.rpc_url, method, params, max_bytes))
    }

    fn subscribe_headers(&self) -> PlatformFuture<'_, Result<HeaderStream, TransportError>> {
        Box::pin(async move {
            let ws_url = self
                .ws_url
                .as_deref()
                .ok_or_else(|| TransportError::other("transport has no header endpoint"))?;
            websocket_headers(ws_url).await
        })
    }
}

/// A JavaScript failure, described by its message where it has one.
fn js_failure(context: &str, value: &JsValue) -> TransportError {
    let detail = value
        .dyn_ref::<js_sys::Error>()
        .map(|error| String::from(error.message()))
        .or_else(|| value.as_string())
        .unwrap_or_else(|| format!("{value:?}"));
    TransportError::other(format!("{context}: {detail}"))
}

/// Aborts the request when the call ends or is dropped, so a refused or
/// abandoned response stops downloading.
struct AbortOnDrop(AbortController);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn fetch_call(
    rpc_url: &str,
    method: &'static str,
    params: serde_json::Value,
    maximum: usize,
) -> Result<serde_json::Value, TransportError> {
    let failure = |value: JsValue| js_failure(&format!("{method} request"), &value);
    let controller = AbortController::new().map_err(failure)?;
    let init = RequestInit::new();
    init.set_method("POST");
    init.set_body(&JsValue::from_str(
        &request_body(method, params).to_string(),
    ));
    let headers = Headers::new().map_err(failure)?;
    headers
        .set("content-type", "application/json")
        .map_err(failure)?;
    init.set_headers(&headers);
    init.set_signal(Some(&controller.signal()));
    let request = Request::new_with_str_and_init(rpc_url, &init).map_err(failure)?;
    let _abort = AbortOnDrop(controller);
    let exchange = async {
        let response: Response = JsFuture::from(fetch_request(&request))
            .await
            .map_err(failure)?
            .dyn_into()
            .map_err(failure)?;
        if !response.ok() {
            return Err(TransportError::other(format!(
                "HTTP status {} {} for url ({rpc_url})",
                response.status(),
                response.status_text()
            )));
        }
        let declared = response
            .headers()
            .get("content-length")
            .map_err(failure)?
            .and_then(|length| length.parse::<u64>().ok());
        if declared.is_some_and(|length| length > maximum as u64) {
            return Err(TransportError::ResponseTooLarge { method });
        }
        let bytes = match response.body() {
            Some(body) => read_bounded(body.get_reader().unchecked_into(), method, maximum).await?,
            None => Vec::new(),
        };
        decode_response(method, &bytes)
    };
    clock::before(platform::sleep(TRANSPORT_DEADLINE), exchange)
        .await
        .unwrap_or_else(|| {
            Err(TransportError::other(format!(
                "{method} request: operation timed out"
            )))
        })
}

/// Read a response body, refusing it once it passes `maximum` bytes.
async fn read_bounded(
    reader: ReadableStreamDefaultReader,
    method: &'static str,
    maximum: usize,
) -> Result<Vec<u8>, TransportError> {
    let failure = |value: JsValue| js_failure(&format!("{method} response body"), &value);
    let mut bytes = Vec::new();
    loop {
        let chunk = JsFuture::from(reader.read()).await.map_err(failure)?;
        let done = Reflect::get(&chunk, &JsValue::from_str("done"))
            .map_err(failure)?
            .as_bool()
            .unwrap_or(true);
        if done {
            return Ok(bytes);
        }
        let value: Uint8Array = Reflect::get(&chunk, &JsValue::from_str("value"))
            .map_err(failure)?
            .dyn_into()
            .map_err(failure)?;
        let length = value.length() as usize;
        if length > maximum - bytes.len() {
            let _ = reader.cancel();
            return Err(TransportError::ResponseTooLarge { method });
        }
        let start = bytes.len();
        bytes.resize(start + length, 0);
        value.copy_to(&mut bytes[start..]);
    }
}

/// What the socket's handlers report, in the order they ran.
enum SocketEvent {
    Oversized(usize),
    Open,
    Text(String),
    Binary(usize),
    Error,
    Closed { code: u16, reason: String },
    Overrun,
}

/// A `WebSocket` with its handlers, closed when dropped.
struct Socket {
    ws: WebSocket,
    events: mpsc::UnboundedReceiver<SocketEvent>,
    queued: Rc<Cell<usize>>,
    _handlers: [Closure<dyn FnMut(JsValue)>; 4],
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.ws.set_onopen(None);
        self.ws.set_onmessage(None);
        self.ws.set_onerror(None);
        self.ws.set_onclose(None);
        let _ = self.ws.close();
    }
}

impl Socket {
    fn open(url: &str) -> Result<Self, TransportError> {
        let ws = WebSocket::new(url)
            .map_err(|error| js_failure("connecting to Vera WebSocket", &error))?;
        ws.set_binary_type(BinaryType::Arraybuffer);
        let (sender, events) = mpsc::unbounded();
        let queued = Rc::new(Cell::new(0_usize));
        let handler = |convert: fn(&JsValue) -> SocketEvent| {
            let sender = sender.clone();
            let queued = queued.clone();
            let ws = ws.clone();
            Closure::<dyn FnMut(JsValue)>::new(move |event: JsValue| {
                let event = convert(&event);
                let event = if queued.get() >= HEADER_QUEUE_LIMIT {
                    if queued.get() > HEADER_QUEUE_LIMIT {
                        return;
                    }
                    let _ = ws.close();
                    SocketEvent::Overrun
                } else {
                    event
                };
                queued.set(queued.get() + 1);
                let _ = sender.unbounded_send(event);
            })
        };
        let opened = handler(|_| SocketEvent::Open);
        let message = handler(|event| {
            let data = event.unchecked_ref::<MessageEvent>().data();
            if let Some(text) = data.dyn_ref::<js_sys::JsString>() {
                // UTF-16 code units give a lower bound on the UTF-8 byte length.
                let length = text.length() as usize;
                if length > HEADER_MESSAGE_BYTES {
                    return SocketEvent::Oversized(length);
                }
            }
            data.as_string().map_or_else(
                || {
                    SocketEvent::Binary(
                        data.dyn_ref::<js_sys::ArrayBuffer>()
                            .map_or(0, |buffer| buffer.byte_length() as usize),
                    )
                },
                SocketEvent::Text,
            )
        });
        let errored = handler(|_| SocketEvent::Error);
        let closed = handler(|event| {
            let event = event.unchecked_ref::<CloseEvent>();
            SocketEvent::Closed {
                code: event.code(),
                reason: event.reason(),
            }
        });
        ws.set_onopen(Some(opened.as_ref().unchecked_ref()));
        ws.set_onmessage(Some(message.as_ref().unchecked_ref()));
        ws.set_onerror(Some(errored.as_ref().unchecked_ref()));
        ws.set_onclose(Some(closed.as_ref().unchecked_ref()));
        Ok(Self {
            ws,
            events,
            queued,
            _handlers: [opened, message, errored, closed],
        })
    }

    async fn next(&mut self) -> Option<SocketEvent> {
        let event = self.events.next().await?;
        self.queued.set(self.queued.get().saturating_sub(1));
        Some(event)
    }
}

/// What a message read from the socket means for the subscription.
enum Received {
    Text(String),
    Ignored,
    Failed(TransportError),
    Ended,
}

fn received(event: Option<SocketEvent>) -> Received {
    match event {
        Some(SocketEvent::Oversized(length)) => Received::Failed(too_long(length)),
        Some(SocketEvent::Text(text)) if text.len() > HEADER_MESSAGE_BYTES => {
            Received::Failed(too_long(text.len()))
        }
        Some(SocketEvent::Text(text)) => Received::Text(text),
        Some(SocketEvent::Binary(length)) if length > HEADER_MESSAGE_BYTES => {
            Received::Failed(too_long(length))
        }
        Some(SocketEvent::Binary(_) | SocketEvent::Open) => Received::Ignored,
        Some(SocketEvent::Error) => {
            Received::Failed(TransportError::other("websocket error: connection failed"))
        }
        Some(SocketEvent::Overrun) => Received::Failed(TransportError::other(format!(
            "websocket error: more than {HEADER_QUEUE_LIMIT} header notifications unread"
        ))),
        Some(SocketEvent::Closed { .. }) | None => Received::Ended,
    }
}

fn too_long(length: usize) -> TransportError {
    TransportError::other(format!(
        "websocket error: Space limit exceeded: Message too long: {length} > {HEADER_MESSAGE_BYTES}"
    ))
}

async fn websocket_headers(ws_url: &str) -> Result<HeaderStream, TransportError> {
    let mut socket = Socket::open(ws_url)?;
    let opened = clock::before(platform::sleep(TRANSPORT_DEADLINE), async {
        match socket.next().await {
            Some(SocketEvent::Open) => Ok(()),
            Some(SocketEvent::Closed { code, reason }) => Err(TransportError::other(format!(
                "connecting to Vera WebSocket: closed with code {code} {reason}"
            ))),
            _ => Err(TransportError::other(
                "connecting to Vera WebSocket: connection failed",
            )),
        }
    })
    .await
    .unwrap_or_else(|| {
        Err(TransportError::other(
            "header WebSocket connection timeout: deadline has elapsed",
        ))
    });
    opened?;
    socket
        .ws
        .send_with_str(&subscribe_request().to_string())
        .map_err(|error| js_failure("sending vera_subscribeHeaders", &error))?;
    let subscription = clock::before(platform::sleep(TRANSPORT_DEADLINE), async {
        loop {
            match received(socket.next().await) {
                Received::Text(text) => {
                    if let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) {
                        return subscription_id(&json);
                    }
                }
                Received::Ignored => {}
                Received::Failed(error) => return Err(error),
                Received::Ended => return Err(TransportError::other("websocket closed")),
            }
        }
    })
    .await
    .unwrap_or_else(|| {
        Err(TransportError::other(
            "header subscription acknowledgement timeout: deadline has elapsed",
        ))
    })?;
    Ok(platform::boxed_stream(futures::stream::unfold(
        Some((socket, subscription)),
        |state| async move {
            let (mut socket, subscription) = state?;
            loop {
                match received(socket.next().await) {
                    Received::Text(text) => {
                        let header = serde_json::from_str::<serde_json::Value>(&text)
                            .ok()
                            .and_then(|json| extract_header(&json, &subscription));
                        if let Some(header) = header {
                            return Some((Ok(header), Some((socket, subscription))));
                        }
                    }
                    Received::Ignored => {}
                    Received::Failed(error) => return Some((Err(error), None)),
                    Received::Ended => return None,
                }
            }
        },
    )))
}
