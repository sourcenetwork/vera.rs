//! A validator can miss an epoch boundary that peers have pruned from marshal
//! but still hold in finalized history. Return the same wire pair to marshal;
//! it verifies the certificate and repairs the chain as for any other peer.

use std::sync::Arc;

use bytes::Bytes;
use commonware_consensus::simplex::{
    marshal::resolver::handler::{self, Key},
    types::Finalization,
};
use commonware_cryptography::Digestible as _;
use commonware_resolver::p2p::Producer;
use commonware_utils::channel::oneshot;
use tokio::sync::Semaphore;
use vera_domain::ConsensusDigest;

use super::*;
use crate::runtime_scheme::{RuntimeCertificateConfig, RuntimeScheme};

#[derive(Clone)]
pub(crate) struct BackfillProducer {
    marshal: handler::Handler<ConsensusDigest>,
    history: Option<Arc<FinalizedHistory>>,
    codec: RuntimeCertificateConfig,
    reads: Arc<Semaphore>,
}

impl BackfillProducer {
    pub(crate) fn new(
        marshal: handler::Handler<ConsensusDigest>,
        history: Option<Arc<FinalizedHistory>>,
        codec: RuntimeCertificateConfig,
    ) -> Self {
        Self {
            marshal,
            history,
            codec,
            reads: Arc::new(Semaphore::new(2)),
        }
    }
}

impl Producer for BackfillProducer {
    type Key = Key<ConsensusDigest>;

    fn produce(&mut self, key: Self::Key) -> oneshot::Receiver<Bytes> {
        let response = self.marshal.produce(key);
        let Some(history) = &self.history else {
            return response;
        };
        if matches!(key, Key::Notarized { .. }) {
            return response;
        }
        let Ok(permit) = self.reads.clone().try_acquire_owned() else {
            return response;
        };
        let history = history.clone();
        let codec = self.codec.clone();
        let (answer, receiver) = oneshot::channel();
        tokio::spawn(async move {
            if let Ok(bytes) = response.await {
                let _ = answer.send(bytes);
            } else if !answer.is_closed() {
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    match history.db.snapshot().marshal_reply(key, &codec) {
                        Ok(Some(bytes)) => {
                            let _ = answer.send(bytes);
                        }
                        Ok(None) => {}
                        Err(error) => tracing::warn!(%key, %error, "cannot read finalized block"),
                    }
                });
            }
        });
        receiver
    }
}

impl regolith_store::Snapshot {
    fn marshal_reply(
        &self,
        request: Key<ConsensusDigest>,
        codec: &RuntimeCertificateConfig,
    ) -> Result<Option<Bytes>> {
        if self.get(transfer::IMPORT)?.is_some() {
            return Ok(None);
        }
        let Some(head) = self.get(HEAD)? else {
            return Ok(None);
        };
        if query::indexed_head(self.get(QUERY_HEAD)?.as_deref()) != Some(head.as_slice()) {
            return Ok(None);
        }
        let (head, _): (u64, [u8; 32]) = borsh::from_slice(&head)?;
        let height = match request {
            Key::Finalized { height } => height.get(),
            Key::Block(digest) => {
                let Some(height) = self.indexed_height(query::hash_key(BLOCK_DIGEST, &digest.0))?
                else {
                    return Ok(None);
                };
                height
            }
            Key::Notarized { .. } => return Ok(None),
        };
        if height == 0
            || height > head
            || height < floor::floor_height(self.get(FLOOR)?.as_deref())?
        {
            return Ok(None);
        }
        let block = self
            .held_block(height)?
            .context("missing finalized block")?;
        ensure!(block.height == height, "finalized block height mismatch");
        if let Key::Block(digest) = request {
            ensure!(block.digest() == digest, "finalized block digest mismatch");
            return Ok(Some(block.encode()));
        }
        let Some(bytes) = self.finalization(height)? else {
            return Ok(None);
        };
        let certificate = Finalization::<RuntimeScheme, ConsensusDigest>::decode_cfg(
            commonware_codec::Copying(bytes.as_slice()),
            codec,
        )?;
        ensure!(
            block.digest() == certificate.proposal.payload,
            "finalization does not name the requested block"
        );
        Ok(Some((certificate, block).encode()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::retention::fixture::{chain_with, epoch_length};

    fn finalized(height: u64) -> Key<ConsensusDigest> {
        Key::Finalized {
            height: commonware_consensus::types::Height::new(height),
        }
    }

    #[tokio::test]
    async fn recovery_rebuilds_id_mappings_without_changing_the_chain() {
        let chain = chain_with(2, true);
        let db = &chain.history.db;
        let id = chain.block(1).id();
        let record = db.get(key(RECORD, 1)).unwrap();
        let certificate = db.get(key(CERTIFICATE, 1)).unwrap();
        let old_key = query::hash_key(BLOCK_DIGEST, &id.0.0);
        let mut legacy = WriteBatch::default();
        legacy.delete_range([BLOCK_DIGEST], [BLOCK_DIGEST + 1]);
        legacy.put(old_key, 1_u64.to_be_bytes());
        legacy.put(QUERY_HEAD, db.get(HEAD).unwrap().unwrap());
        db.write_sync(legacy).unwrap();

        let chain = chain.reopen();
        let db = &chain.history.db;
        let request = Key::Block(id.digest());
        let codec = crate::multi::Config::Left(());
        assert!(
            db.snapshot()
                .marshal_reply(request, &codec)
                .unwrap()
                .is_none()
        );
        chain.recover(chain.head()).await.unwrap();
        assert!(db.get(old_key).unwrap().is_none());
        assert_eq!(
            db.get(QUERY_HEAD).unwrap().unwrap(),
            query::marker(&db.get(HEAD).unwrap().unwrap())
        );
        assert_eq!(db.get(key(RECORD, 1)).unwrap(), record);
        assert_eq!(db.get(key(CERTIFICATE, 1)).unwrap(), certificate);
        assert_eq!(
            chain
                .history
                .execution_by_hash(id.0)
                .unwrap()
                .unwrap()
                .block,
            *chain.block(1)
        );
        assert_eq!(
            db.snapshot()
                .marshal_reply(request, &codec)
                .unwrap()
                .unwrap(),
            chain.block(1).encode()
        );
    }

    #[test]
    fn backfill_serves_only_published_and_retained_pairs() {
        let chain = chain_with(16, true);
        let db = &chain.history.db;
        let codec = crate::multi::Config::Left(());
        let reply = |height| {
            db.snapshot()
                .marshal_reply(finalized(height), &codec)
                .unwrap()
        };
        let mut expected = chain.history.finalization(7).unwrap().unwrap();
        expected.extend_from_slice(&chain.block(7).encode());
        assert_eq!(reply(7).unwrap(), expected);
        assert!(reply(0).is_none());
        assert!(reply(17).is_none());
        db.put(transfer::IMPORT, [1]).unwrap();
        assert!(reply(7).is_none());
        db.delete(transfer::IMPORT).unwrap();
        chain.history.prune_below(8, epoch_length()).unwrap();
        assert!(reply(7).is_none());
        assert!(reply(8).is_some());
    }

    #[test]
    fn backfill_never_substitutes_a_descendant_certificate() {
        let chain = chain_with(2, true);
        let db = &chain.history.db;
        let codec = crate::multi::Config::Left(());
        db.delete(key(CERTIFICATE, 1)).unwrap();
        assert!(
            db.snapshot()
                .marshal_reply(finalized(1), &codec)
                .unwrap()
                .is_none()
        );
        let request = Key::Block(chain.block(1).digest());
        assert_eq!(
            db.snapshot()
                .marshal_reply(request, &codec)
                .unwrap()
                .unwrap(),
            chain.block(1).encode()
        );
        let wrong = db.get(key(CERTIFICATE, 2)).unwrap().unwrap();
        db.put(key(CERTIFICATE, 1), wrong).unwrap();
        assert!(db.snapshot().marshal_reply(finalized(1), &codec).is_err());
        db.put(
            query::hash_key(BLOCK_DIGEST, &chain.block(1).digest().0),
            2_u64.to_be_bytes(),
        )
        .unwrap();
        assert!(db.snapshot().marshal_reply(request, &codec).is_err());
    }
}
