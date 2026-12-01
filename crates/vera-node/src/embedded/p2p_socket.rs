//! The consensus listener's address of an embedded node.

use std::net::{SocketAddr, TcpListener};

use super::EmbedError;

/// The consensus listener's address, held until the node binds it.
///
/// Commonware's network binds its listener itself and does not report the
/// address it bound, so the node chooses the port: binding here takes the
/// port the system chooses for port 0 and refuses an address in use. The
/// port is free from the moment the node releases it to bind until it has.
#[derive(Debug)]
pub(super) struct P2pReservation {
    listener: TcpListener,
    address: SocketAddr,
}

impl P2pReservation {
    /// Bind `address`; port 0 takes a port the system chooses.
    pub(super) fn bind(address: SocketAddr) -> Result<Self, EmbedError> {
        let bound = |source| EmbedError::P2pBind { address, source };
        let listener = TcpListener::bind(address).map_err(bound)?;
        let address = listener.local_addr().map_err(bound)?;
        Ok(Self { listener, address })
    }

    pub(super) const fn address(&self) -> SocketAddr {
        self.address
    }

    /// Free the port for the node's own listener.
    pub(super) fn release(self) {
        drop(self.listener);
    }
}
