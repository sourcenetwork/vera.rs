//! Fragmented transfer of term and committee evidence over ordinary P2P frames.

use std::{collections::HashMap, sync::Arc, time::Duration};

use commonware_cryptography::{Hasher as _, Sha256};
use commonware_p2p::{Recipients, Sender};
use commonware_runtime::{IoBuf, IoBufs};
use tokio::time::Instant;
use vera_domain::PublicKey;

const FRAME_BYTES: usize = crate::MAX_MESSAGE_SIZE as usize;
// The first byte cannot begin a JSON message.
const MAGIC: [u8; 4] = [0xff, b'V', b'E', 1];
const HEADER_BYTES: usize = 4 + 4 + 4 + 32;
const PAYLOAD_BYTES: usize = FRAME_BYTES - HEADER_BYTES;
const ASSEMBLY_TTL: Duration = Duration::from_secs(10);

/// Maximum number of frames one evidence message needs in a single burst.
pub(crate) const MAX_FRAMES: u32 = crate::committee_peer::MAX_BYTES.div_ceil(PAYLOAD_BYTES) as u32;

pub(crate) fn is_fragment(bytes: &[u8]) -> bool {
    bytes.starts_with(&MAGIC)
}

pub(crate) fn first_payload(bytes: &[u8]) -> Option<&[u8]> {
    (is_fragment(bytes) && bytes.get(8..12)? == [0; 4]).then_some(bytes.get(HEADER_BYTES..)?)
}

pub(crate) struct Frames(Vec<IoBufs>);

impl Frames {
    pub(crate) fn prepare(message: Vec<u8>, maximum: usize) -> Option<Self> {
        if message.len() > maximum {
            return None;
        }
        let message = IoBuf::from(message);
        if message.len() <= FRAME_BYTES {
            return Some(Self(vec![message.into()]));
        }
        let total = u32::try_from(message.len()).ok()?.to_be_bytes();
        let digest = Sha256::hash(&[message.as_ref()]);
        let mut frames = Vec::with_capacity(message.len().div_ceil(PAYLOAD_BYTES));
        for offset in (0..message.len()).step_by(PAYLOAD_BYTES) {
            let mut header = Vec::with_capacity(HEADER_BYTES);
            header.extend_from_slice(&MAGIC);
            header.extend_from_slice(&total);
            header.extend_from_slice(&(offset as u32).to_be_bytes());
            header.extend_from_slice(&digest.0);
            let end = (offset + PAYLOAD_BYTES).min(message.len());
            frames.push(IoBufs::from([header.into(), message.slice(offset..end)]));
        }
        Some(Self(frames))
    }

    #[cfg(test)]
    pub(crate) fn coalesced(&self) -> impl Iterator<Item = IoBuf> + '_ {
        self.0.iter().cloned().map(IoBufs::coalesce)
    }

    pub(crate) fn send(
        &self,
        sender: &mut impl Sender<Name = PublicKey>,
        peer: &PublicKey,
        priority: bool,
    ) -> bool {
        self.0.iter().all(|frame| {
            sender
                .send(Recipients::One(peer.clone()), frame.clone(), priority)
                .contains(peer)
        })
    }
}

struct Partial {
    started: Instant,
    total: usize,
    digest: [u8; 32],
    received: usize,
    chunks: Vec<IoBuf>,
}

/// At most one unfinished message per peer and connection. Its declared size
/// reserves part of the shared budget until it finishes or expires.
#[derive(Clone)]
pub(crate) struct Pool(Arc<parking_lot::Mutex<Assemblies>>);

struct Assemblies {
    maximum: usize,
    budget: usize,
    next: u64,
    partials: HashMap<(u64, PublicKey), Partial>,
}

impl Pool {
    pub(crate) fn new(maximum: usize, concurrent: usize) -> Self {
        Self(Arc::new(parking_lot::Mutex::new(Assemblies {
            maximum,
            budget: maximum * concurrent,
            next: 0,
            partials: HashMap::new(),
        })))
    }

    pub(crate) fn clear(&self) {
        self.0.lock().partials.clear();
    }

    pub(crate) fn stream(&self) -> Reassembly {
        let mut assemblies = self.0.lock();
        let scope = assemblies.next;
        assemblies.next = scope.checked_add(1).expect("evidence scope exhausted");
        Reassembly {
            pool: self.clone(),
            scope,
        }
    }
}

impl Assemblies {
    fn expire(&mut self, now: Instant) {
        self.partials
            .retain(|_, partial| now.saturating_duration_since(partial.started) < ASSEMBLY_TTL);
    }
}

pub(crate) struct Reassembly {
    pool: Pool,
    scope: u64,
}

impl Reassembly {
    pub(crate) fn new(maximum: usize, concurrent: usize) -> Self {
        Pool::new(maximum, concurrent).stream()
    }

    pub(crate) fn expire(&mut self, now: Instant) {
        self.pool.0.lock().expire(now);
    }

    pub(crate) fn clear(&mut self) {
        self.pool
            .0
            .lock()
            .partials
            .retain(|(scope, _), _| *scope != self.scope);
    }

    /// Receive a whole JSON message or one fragment. Only the followed holder
    /// (or the successor being confirmed) may displace other partial messages.
    pub(crate) fn receive(
        &mut self,
        peer: &PublicKey,
        frame: IoBuf,
        preferred: bool,
        now: Instant,
    ) -> Option<IoBuf> {
        let mut assemblies = self.pool.0.lock();
        assemblies.expire(now);
        let key = (self.scope, peer.clone());
        if frame.len() > FRAME_BYTES {
            return None;
        }
        let bytes = frame.as_ref();
        if !is_fragment(bytes) {
            return (frame.len() <= assemblies.maximum).then_some(frame);
        }
        let total = u32::from_be_bytes(bytes.get(4..8)?.try_into().ok()?) as usize;
        let offset = u32::from_be_bytes(bytes.get(8..12)?.try_into().ok()?) as usize;
        let digest: [u8; 32] = bytes.get(12..HEADER_BYTES)?.try_into().ok()?;
        if total <= FRAME_BYTES
            || total > assemblies.maximum
            || offset >= total
            || !offset.is_multiple_of(PAYLOAD_BYTES)
            || frame.len() != HEADER_BYTES + (total - offset).min(PAYLOAD_BYTES)
        {
            return None;
        }
        let same = assemblies
            .partials
            .get(&key)
            .is_some_and(|partial| partial.total == total && partial.digest == digest);
        if offset == 0 && !same {
            let started = assemblies
                .partials
                .remove(&key)
                .map_or(now, |partial| partial.started);
            if total > assemblies.budget {
                return None;
            }
            while assemblies
                .partials
                .values()
                .map(|partial| partial.total)
                .sum::<usize>()
                + total
                > assemblies.budget
            {
                if !preferred {
                    return None;
                }
                let oldest = assemblies
                    .partials
                    .iter()
                    .min_by(|(left, a), (right, b)| (a.started, *left).cmp(&(b.started, *right)))
                    .map(|(key, _)| key.clone())?;
                assemblies.partials.remove(&oldest);
            }
            assemblies.partials.insert(
                key.clone(),
                Partial {
                    started,
                    total,
                    digest,
                    received: 0,
                    chunks: Vec::with_capacity(total.div_ceil(PAYLOAD_BYTES)),
                },
            );
        }
        let partial = assemblies.partials.get_mut(&key)?;
        if partial.total != total || partial.digest != digest || offset != partial.received {
            return None;
        }
        // Duplicates and out-of-order fragments leave earlier bytes intact.
        partial.received += frame.len() - HEADER_BYTES;
        partial.chunks.push(frame.slice(HEADER_BYTES..));
        if partial.received < total {
            return None;
        }
        let partial = assemblies.partials.remove(&key)?;
        drop(assemblies);
        let mut message = Vec::with_capacity(total);
        for chunk in partial.chunks {
            message.extend_from_slice(chunk.as_ref());
        }
        (Sha256::hash(&[&message]).0 == digest).then(|| message.into())
    }
}

impl Drop for Reassembly {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
#[path = "evidence_frames_tests.rs"]
mod tests;
