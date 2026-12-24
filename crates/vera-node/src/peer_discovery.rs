//! The consensus listener's discovery configuration.

use std::{net::SocketAddr, num::NonZeroUsize, time::Duration};

#[cfg(test)]
use commonware_cryptography::ed25519::PrivateKey;
use commonware_p2p::authenticated::discovery::{Bootstrapper, Config};
use commonware_runtime::Quota;
use vera_config::{DiscoveryConfig, DiscoveryConfigError, HandshakeRate};
use vera_domain::PublicKey;

use crate::{
    MAILBOX_SIZE, MAX_MESSAGE_SIZE, NAMESPACE, P2P_SUFFIX, validator_transport::ValidatorUpgrader,
};

/// Handshake and discovery configuration of a validator's listener.
pub(crate) type PeerDiscovery = Config<ValidatorUpgrader>;

/// Commonware's recommended profile with the settings the node states applied.
#[cfg(test)]
pub(crate) fn config(
    signer: PrivateKey,
    listen: SocketAddr,
    dialable: SocketAddr,
    bootstrappers: Vec<Bootstrapper<PublicKey, crate::transport_suites::PeerSuite>>,
    max_peers_per_set: NonZeroUsize,
    stated: &DiscoveryConfig,
) -> Result<PeerDiscovery, DiscoveryConfigError> {
    with_upgrader(
        ValidatorUpgrader::new(
            signer,
            crate::validator_transport::TransportScope::Runtime(vera_domain::BlockId(
                alloy_primitives::B256::ZERO,
            )),
        ),
        listen,
        dialable,
        bootstrappers,
        max_peers_per_set,
        stated,
    )
}

pub(crate) fn with_upgrader(
    upgrader: ValidatorUpgrader,
    listen: SocketAddr,
    dialable: SocketAddr,
    bootstrappers: Vec<Bootstrapper<PublicKey, crate::transport_suites::PeerSuite>>,
    max_peers_per_set: NonZeroUsize,
    stated: &DiscoveryConfig,
) -> Result<PeerDiscovery, DiscoveryConfigError> {
    let namespace = upgrader
        .scope()
        .namespace(&[NAMESPACE, P2P_SUFFIX].concat());
    let mut config = Config::recommended(
        upgrader,
        &namespace,
        listen,
        dialable,
        bootstrappers,
        max_peers_per_set,
        MAX_MESSAGE_SIZE,
        MAILBOX_SIZE,
    );
    apply(&mut config, stated)?;
    Ok(config)
}

fn quota(name: &'static str, rate: HandshakeRate) -> Result<Quota, DiscoveryConfigError> {
    let invalid = DiscoveryConfigError::Rate(name);
    let burst = std::num::NonZeroU32::new(rate.count).ok_or(invalid)?;
    let quota = rate
        .replenish_interval()
        .and_then(Quota::with_period)
        .ok_or(invalid)?;
    Ok(quota.allow_burst(burst))
}

fn apply(config: &mut PeerDiscovery, stated: &DiscoveryConfig) -> Result<(), DiscoveryConfigError> {
    stated.validate()?;
    if let Some(allow) = stated.allow_private_ips {
        config.allow_private_ips = allow;
    }
    if let Some(cooldown) = stated.reconnect_cooldown_ms {
        config.peer_connection_cooldown = Duration::from_millis(cooldown);
    }
    if let Some(limit) = stated.max_concurrent_handshakes {
        config.max_concurrent_handshakes = std::num::NonZeroU32::new(limit)
            .ok_or(DiscoveryConfigError::Zero("max_concurrent_handshakes"))?;
    }
    if let Some(rate) = stated.handshakes_per_ip {
        config.allowed_handshake_rate_per_ip = quota("handshakes_per_ip", rate)?;
    }
    if let Some(rate) = stated.handshakes_per_subnet {
        config.allowed_handshake_rate_per_subnet = quota("handshakes_per_subnet", rate)?;
    }
    if let Some(interval) = stated.dial_interval_ms {
        config.dial_frequency =
            commonware_utils::NonZeroDuration::new(Duration::from_millis(interval))
                .ok_or(DiscoveryConfigError::Zero("dial_interval_ms"))?;
    }
    if let Some(failures) = stated.dial_failures_before_refresh {
        config.dial_fail_limit = failures as usize;
    }
    if let Some(interval) = stated.peer_gossip_interval_ms {
        config.gossip_bit_vec_frequency =
            commonware_utils::NonZeroDuration::new(Duration::from_millis(interval))
                .ok_or(DiscoveryConfigError::Zero("peer_gossip_interval_ms"))?;
    }
    if let Some(duration) = stated.block_duration_seconds {
        config.block_duration = Duration::from_secs(duration);
    }
    Ok(())
}

#[cfg(test)]
#[path = "peer_discovery_tests.rs"]
mod tests;
