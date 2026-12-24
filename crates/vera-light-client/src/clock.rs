//! Time as the light client reads it.
//!
//! Freshness checks, waits and the resubscription delay read a [`Clock`], so a
//! host can supply its own, for instance a test that moves time by hand.

use std::time::Duration;

use crate::platform::{self, PlatformFuture};

/// Wall-clock and monotonic time, and timers on the monotonic clock.
pub trait Clock: Send + Sync + 'static {
    /// Wall-clock time since the Unix epoch, or `None` when the clock reads
    /// earlier than the epoch.
    fn unix_now(&self) -> Option<Duration>;

    /// Monotonic time since an origin fixed for this clock.
    ///
    /// It never decreases, whatever happens to the wall clock.
    fn monotonic(&self) -> Duration;

    /// Complete once `duration` of monotonic time has passed.
    fn sleep(&self, duration: Duration) -> PlatformFuture<'static, ()>;
}

/// The platform's clocks: the operating system's natively, the JavaScript
/// host's (`Date.now`, `performance.now`, `setTimeout`) in WebAssembly.
///
/// Natively, monotonic time and timers follow Tokio's clock, so Tokio's paused
/// test time moves them.
#[derive(Debug)]
pub struct SystemClock {
    origin: platform::Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        Self {
            origin: platform::Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn unix_now(&self) -> Option<Duration> {
        platform::unix_now()
    }

    fn monotonic(&self) -> Duration {
        self.origin.elapsed()
    }

    fn sleep(&self, duration: Duration) -> PlatformFuture<'static, ()> {
        platform::sleep(duration)
    }
}

/// `future`'s output, or `None` once `duration` has passed on `clock`.
pub(crate) async fn timeout<T>(
    clock: &dyn Clock,
    duration: Duration,
    future: impl std::future::Future<Output = T>,
) -> Option<T> {
    before(clock.sleep(duration), future).await
}

/// `future`'s output, or `None` if `timer` completes first.
pub(crate) async fn before<T>(
    timer: PlatformFuture<'_, ()>,
    future: impl std::future::Future<Output = T>,
) -> Option<T> {
    use futures::FutureExt as _;
    let future = future.fuse();
    let timer = timer.fuse();
    futures::pin_mut!(future, timer);
    futures::select_biased! {
        output = future => Some(output),
        () = timer => None,
    }
}
