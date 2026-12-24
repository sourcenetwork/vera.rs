//! TCP relays that tests open, close and drop to cut two devices off from each other.

use std::{
    io::{Read as _, Write as _},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

/// Relays connections to `target` while open. Closing it cuts the
/// connections it relays and refuses new ones.
pub(crate) struct Relay {
    address: SocketAddr,
    open: Arc<AtomicBool>,
    live: Arc<Mutex<Vec<TcpStream>>>,
    accepted: Arc<AtomicUsize>,
}

impl Relay {
    pub(crate) fn new(target: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let open = Arc::new(AtomicBool::new(true));
        let live = Arc::new(Mutex::new(Vec::new()));
        let accepted = Arc::new(AtomicUsize::new(0));
        let (accepting, tracked, count) = (open.clone(), live.clone(), accepted.clone());
        std::thread::spawn(move || {
            for inbound in listener.incoming() {
                let Ok(inbound) = inbound else { continue };
                if !accepting.load(Ordering::Acquire) {
                    let _ = inbound.shutdown(Shutdown::Both);
                    continue;
                }
                let Ok(outbound) = TcpStream::connect_timeout(&target, Duration::from_secs(1))
                else {
                    let _ = inbound.shutdown(Shutdown::Both);
                    continue;
                };
                let mut live = tracked.lock().unwrap();
                live.push(inbound.try_clone().unwrap());
                live.push(outbound.try_clone().unwrap());
                drop(live);
                count.fetch_add(1, Ordering::Release);
                pump(inbound.try_clone().unwrap(), outbound.try_clone().unwrap());
                pump(outbound, inbound);
            }
        });
        Self {
            address,
            open,
            live,
            accepted,
        }
    }

    /// The address devices dial instead of the target's.
    pub(crate) const fn address(&self) -> SocketAddr {
        self.address
    }

    /// Number of connections this relay has established to its target.
    pub(crate) fn accepted(&self) -> usize {
        self.accepted.load(Ordering::Acquire)
    }

    pub(crate) fn close(&self) {
        self.open.store(false, Ordering::Release);
        for stream in self.live.lock().unwrap().drain(..) {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    pub(crate) fn open(&self) {
        self.open.store(true, Ordering::Release);
    }
}

/// A local forwarder, as a host runs on each device to reach another:
/// it listens on its own port and relays every connection to its target.
/// Dropping it closes the port and cuts what it relayed.
pub(crate) struct Forwarder {
    address: SocketAddr,
    target: Arc<Mutex<Option<SocketAddr>>>,
    running: Arc<AtomicBool>,
    live: Arc<Mutex<Vec<TcpStream>>>,
    accepting: Option<std::thread::JoinHandle<()>>,
}

impl Forwarder {
    /// Forward to `target` from a free port outside the system's ephemeral
    /// range, so that no outgoing connection takes it while a test has
    /// dropped the forwarder and means to open it again.
    pub(crate) fn new(target: SocketAddr) -> Self {
        Self::listen(super::support::listen_address(), Some(target))
    }

    /// Hold such a port and refuse connections until [`Self::retarget`]
    /// names the listener to forward to, as for a node that binds its own
    /// port when it starts.
    pub(crate) fn pending() -> Self {
        Self::listen(super::support::listen_address(), None)
    }

    /// Forward from `address`, which an earlier forwarder may have held.
    pub(crate) fn at(address: SocketAddr, target: SocketAddr) -> Self {
        Self::listen(address, Some(target))
    }

    /// Forward the connections accepted from now on to `target`.
    pub(crate) fn retarget(&self, target: SocketAddr) {
        *self.target.lock().unwrap() = Some(target);
    }

    fn listen(address: SocketAddr, target: Option<SocketAddr>) -> Self {
        let listener = TcpListener::bind(address).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let target = Arc::new(Mutex::new(target));
        let running = Arc::new(AtomicBool::new(true));
        let live = Arc::new(Mutex::new(Vec::new()));
        let (accepting, tracked, forwarded) = (running.clone(), live.clone(), target.clone());
        let accepting = std::thread::spawn(move || {
            while accepting.load(Ordering::Acquire) {
                let inbound = match listener.accept() {
                    Ok((inbound, _)) => inbound,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(_) => continue,
                };
                inbound.set_nonblocking(false).unwrap();
                let target = *forwarded.lock().unwrap();
                let Some(Ok(outbound)) = target
                    .map(|target| TcpStream::connect_timeout(&target, Duration::from_secs(1)))
                else {
                    let _ = inbound.shutdown(Shutdown::Both);
                    continue;
                };
                let mut live = tracked.lock().unwrap();
                live.push(inbound.try_clone().unwrap());
                live.push(outbound.try_clone().unwrap());
                drop(live);
                pump(inbound.try_clone().unwrap(), outbound.try_clone().unwrap());
                pump(outbound, inbound);
            }
        });
        Self {
            address,
            target,
            running,
            live,
            accepting: Some(accepting),
        }
    }

    /// The address the other device dials.
    pub(crate) const fn address(&self) -> SocketAddr {
        self.address
    }
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Release);
        if let Some(accepting) = self.accepting.take() {
            let _ = accepting.join();
        }
        for stream in self.live.lock().unwrap().drain(..) {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

fn pump(mut from: TcpStream, mut to: TcpStream) {
    std::thread::spawn(move || {
        let mut buffer = [0u8; 16 * 1024];
        loop {
            match from.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if to.write_all(&buffer[..read]).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = to.shutdown(Shutdown::Both);
    });
}
