//! Up-front allocations a host may size for its deployment.

use std::num::{NonZeroU32, NonZeroUsize};

use commonware_runtime::Quota;
use commonware_utils::{NZU32, NZUsize};

use crate::consts::{MESSAGE_RATE, PAGE_CACHE_SIZE};

/// Requests a state transfer keeps outstanding for each database.
pub(crate) const TRANSFER_REQUESTS: NonZeroU32 = NZU32!(8);

/// Minimum burst for consensus and term channels on a node with peers.
///
/// On a solo validator with a backup (quorum 1), Simplex emits a notarization
/// certificate and its finalization certificate microseconds apart on the
/// certificate channel, and votes, resolver traffic, block broadcasts and term
/// exchanges arrive in sub-millisecond bursts. A burst of one drops the second
/// message in the same millisecond window.
pub(crate) const CONSENSUS_BURST: NonZeroU32 = NZU32!(8);

/// Messages a device catching up and the device it asks exchange at once
/// on the epoch probe: the latest finalization, the epoch's boundary
/// finalization and its block.
pub(crate) const PROBE_MESSAGES: NonZeroU32 = NZU32!(4);

/// Sizes of the allocations a node makes when it starts, before any request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeSizing {
    /// Burst of each peer channel's rate limit.
    ///
    /// Commonware allocates every channel's inbound queue at tracked peers
    /// times this burst, and the router's at their sum, whether or not a peer
    /// ever connects.
    pub channel_burst: NonZeroU32,
    /// Pages of the cache shared by the state and consensus journals, 4 KiB each, allocated at start.
    pub page_cache_pages: NonZeroUsize,
}

impl NodeSizing {
    /// The standalone daemon's sizes.
    pub const DAEMON: Self = Self {
        channel_burst: MESSAGE_RATE.burst_size(),
        page_cache_pages: PAGE_CACHE_SIZE,
    };

    /// Sizes for a validator with no peers. A deployment that gains validators needs [`Self::DAEMON`].
    pub const EMBEDDED: Self = Self {
        channel_burst: NZU32!(1),
        page_cache_pages: NZUsize!(256),
    };

    pub(crate) const fn channel_rate(self) -> Quota {
        MESSAGE_RATE.allow_burst(self.channel_burst)
    }

    /// The rate of the channel marshal fetches finalized blocks and
    /// certificates on, for a node with peers.
    ///
    /// A device catching up asks for many heights at once, and a burst of one
    /// drops all but one of the answers, so it advances by one fetch timeout
    /// per block. This channel keeps the daemon's burst at least.
    pub(crate) fn backfill_rate(self) -> Quota {
        MESSAGE_RATE.allow_burst(self.channel_burst.max(MESSAGE_RATE.burst_size()))
    }

    /// The rate of the channels a device catching up transfers state and
    /// history on, for a node with peers.
    ///
    /// A state transfer keeps [`TRANSFER_REQUESTS`] requests outstanding per
    /// database, and a burst below that drops the requests and answers past
    /// it, each of which then waits out a fetch timeout.
    pub(crate) fn transfer_rate(self) -> Quota {
        MESSAGE_RATE.allow_burst(self.channel_burst.max(TRANSFER_REQUESTS))
    }

    /// The rate of the epoch probe channel, for a node with peers.
    ///
    /// A device catching up asks for its epoch's boundary finalization and,
    /// once it has one, at once for the boundary block. With a burst of one
    /// the second request arrives within the millisecond the rate allows
    /// one message in and is dropped, and the probe asks again half a
    /// second later, until a request happens to arrive later than that.
    pub(crate) fn probe_rate(self) -> Quota {
        MESSAGE_RATE.allow_burst(self.channel_burst.max(PROBE_MESSAGES))
    }

    /// The rate of the consensus and term channels, for a node with peers.
    pub(crate) fn consensus_rate(self) -> Quota {
        MESSAGE_RATE.allow_burst(self.channel_burst.max(CONSENSUS_BURST))
    }

    /// The per-peer rate limit for `channel`, sized for whether this node has peers.
    pub(crate) fn channel_rate_for(self, channel: u64, has_peers: bool) -> Quota {
        if !has_peers {
            return self.channel_rate();
        }
        match channel {
            crate::BACKFILL_CHANNEL => self.backfill_rate(),
            crate::HISTORY_CHANNEL => self.transfer_rate(),
            ch if crate::QMDB_CHANNELS.contains(&ch) => self.transfer_rate(),
            crate::DKG_PROBE_CHANNEL => self.probe_rate(),
            crate::VOTE_CHANNEL
            | crate::CERTIFICATE_CHANNEL
            | crate::RESOLVER_CHANNEL
            | crate::BROADCAST_CHANNEL
            | crate::TERM_CHANNEL
            | crate::COMMITTEE_CHANNEL => self.consensus_rate(),
            _ => self.channel_rate(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CONSENSUS_BURST, NodeSizing, PROBE_MESSAGES, TRANSFER_REQUESTS};

    #[test]
    fn a_transfer_burst_covers_the_requests_a_transfer_keeps_outstanding() {
        assert_eq!(
            NodeSizing::EMBEDDED.transfer_rate().burst_size(),
            TRANSFER_REQUESTS
        );
        assert_eq!(
            NodeSizing::DAEMON.transfer_rate().burst_size(),
            NodeSizing::DAEMON.channel_burst
        );
    }

    #[test]
    fn a_probe_burst_covers_the_messages_a_probe_exchanges_at_once() {
        assert_eq!(
            NodeSizing::EMBEDDED.probe_rate().burst_size(),
            PROBE_MESSAGES
        );
        assert_eq!(
            NodeSizing::DAEMON.probe_rate().burst_size(),
            NodeSizing::DAEMON.channel_burst
        );
    }

    #[test]
    fn peer_consensus_and_term_channels_never_use_burst_one_when_peers_exist() {
        let consensus_and_term = [
            crate::VOTE_CHANNEL,
            crate::CERTIFICATE_CHANNEL,
            crate::RESOLVER_CHANNEL,
            crate::BROADCAST_CHANNEL,
            crate::TERM_CHANNEL,
            crate::COMMITTEE_CHANNEL,
        ];
        for channel in consensus_and_term {
            let rate = NodeSizing::EMBEDDED.channel_rate_for(channel, true);
            assert_eq!(rate.burst_size(), CONSENSUS_BURST);
            assert!(rate.burst_size().get() >= 8);
            assert!(rate.burst_size().get() >= crate::evidence_frames::MAX_FRAMES);
            assert_eq!(
                NodeSizing::EMBEDDED
                    .channel_rate_for(channel, false)
                    .burst_size(),
                NodeSizing::EMBEDDED.channel_burst
            );
            assert_eq!(
                NodeSizing::DAEMON
                    .channel_rate_for(channel, true)
                    .burst_size(),
                NodeSizing::DAEMON.channel_burst
            );
        }
        assert_eq!(
            NodeSizing::EMBEDDED
                .channel_rate_for(crate::BACKFILL_CHANNEL, true)
                .burst_size(),
            NodeSizing::DAEMON.channel_burst
        );
        for channel in [
            crate::HISTORY_CHANNEL,
            crate::QMDB_CHANNELS[0],
            crate::QMDB_CHANNELS[1],
            crate::QMDB_CHANNELS[2],
            crate::QMDB_CHANNELS[3],
        ] {
            assert_eq!(
                NodeSizing::EMBEDDED
                    .channel_rate_for(channel, true)
                    .burst_size(),
                TRANSFER_REQUESTS
            );
        }
        assert_eq!(
            NodeSizing::EMBEDDED
                .channel_rate_for(crate::DKG_PROBE_CHANNEL, true)
                .burst_size(),
            PROBE_MESSAGES
        );
    }
}
