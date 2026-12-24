//! What differs between native and WebAssembly builds: whether futures are
//! `Send`, how a background task starts, and where time comes from.
//!
//! WebAssembly futures hold JavaScript values, which cannot leave their thread,
//! so there the light client's futures are not `Send` and its background task
//! runs on the JavaScript event loop.

use std::{future::Future, pin::Pin};

use futures::Stream;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use native::*;
#[cfg(target_arch = "wasm32")]
pub(crate) use wasm::*;

/// A boxed future: `Send` natively, local to its thread in WebAssembly.
#[cfg(not(target_arch = "wasm32"))]
pub type PlatformFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
/// A boxed future: `Send` natively, local to its thread in WebAssembly.
#[cfg(target_arch = "wasm32")]
pub type PlatformFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// A boxed stream: `Send` natively, local to its thread in WebAssembly.
#[cfg(not(target_arch = "wasm32"))]
pub type PlatformStream<'a, T> = Pin<Box<dyn Stream<Item = T> + Send + 'a>>;
/// A boxed stream: `Send` natively, local to its thread in WebAssembly.
#[cfg(target_arch = "wasm32")]
pub type PlatformStream<'a, T> = Pin<Box<dyn Stream<Item = T> + 'a>>;

/// `Send` natively; every type in WebAssembly.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + ?Sized> MaybeSend for T {}
/// `Send` natively; every type in WebAssembly.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSend for T {}

/// Box `future` as a [`PlatformFuture`].
pub fn boxed<'a, T>(future: impl Future<Output = T> + MaybeSend + 'a) -> PlatformFuture<'a, T> {
    Box::pin(future)
}

/// Box `stream` as a [`PlatformStream`].
pub fn boxed_stream<'a, T>(
    stream: impl Stream<Item = T> + MaybeSend + 'a,
) -> PlatformStream<'a, T> {
    Box::pin(stream)
}

/// A background task that stops when dropped.
pub(crate) struct Task(futures::future::AbortHandle);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::{PlatformFuture, Task};

    pub(crate) use tokio::time::Instant;

    /// Run `future` on the current Tokio runtime until the task is dropped.
    pub(crate) fn spawn(
        future: impl Future<Output = ()> + Send + 'static,
    ) -> Result<Task, tokio::runtime::TryCurrentError> {
        let runtime = tokio::runtime::Handle::try_current()?;
        let (future, abort) = futures::future::abortable(future);
        runtime.spawn(future);
        Ok(Task(abort))
    }

    pub(crate) fn unix_now() -> Option<Duration> {
        SystemTime::now().duration_since(UNIX_EPOCH).ok()
    }

    pub(crate) fn sleep(duration: Duration) -> PlatformFuture<'static, ()> {
        Box::pin(tokio::time::sleep(duration))
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use std::time::Duration;

    use wasm_bindgen::{JsValue, prelude::wasm_bindgen};
    use wasm_bindgen_futures::JsFuture;

    use super::{PlatformFuture, Task};

    #[wasm_bindgen]
    extern "C" {
        #[wasm_bindgen(js_name = setTimeout)]
        fn set_timeout(handler: &js_sys::Function, millis: i32) -> JsValue;
        #[wasm_bindgen(js_name = clearTimeout)]
        fn clear_timeout(handle: &JsValue);
        #[wasm_bindgen(js_namespace = performance, js_name = now)]
        fn performance_now() -> f64;
    }

    /// A reading of the host's monotonic clock (`performance.now`).
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Instant(f64);

    impl Instant {
        pub(crate) fn now() -> Self {
            Self(performance_now())
        }

        pub(crate) fn elapsed(self) -> Duration {
            Duration::from_secs_f64((performance_now() - self.0).max(0.0) / 1000.0)
        }
    }

    /// Run `future` on the JavaScript event loop until the task is dropped.
    pub(crate) fn spawn(future: impl Future<Output = ()> + 'static) -> Task {
        let (future, abort) = futures::future::abortable(future);
        wasm_bindgen_futures::spawn_local(async move {
            let _ = future.await;
        });
        Task(abort)
    }

    pub(crate) fn unix_now() -> Option<Duration> {
        let millis = js_sys::Date::now();
        (millis >= 0.0).then(|| Duration::from_secs_f64(millis / 1000.0))
    }

    /// A `setTimeout` timer, cleared when dropped.
    struct Timer {
        handle: JsValue,
        fired: JsFuture,
    }

    impl Drop for Timer {
        fn drop(&mut self) {
            clear_timeout(&self.handle);
        }
    }

    pub(crate) fn sleep(duration: Duration) -> PlatformFuture<'static, ()> {
        let millis = i32::try_from(duration.as_millis()).unwrap_or(i32::MAX);
        let mut handle = JsValue::UNDEFINED;
        let promise = js_sys::Promise::new(&mut |resolve, _reject| {
            handle = set_timeout(&resolve, millis);
        });
        let mut timer = Timer {
            handle,
            fired: JsFuture::from(promise),
        };
        Box::pin(async move {
            let _ = (&mut timer.fired).await;
        })
    }
}
