//! Importing the records below a floor that an import deferred.

use super::*;
use crate::history::retention::fixture::{
    Chain, PRUNED_TWICE, SIGNER, chain, chain_with, epoch_length, pruned, revision, submission,
};
use commonware_cryptography::Signer as _;

const LIMITS: HistoryLimits = HistoryLimits {
    record_bytes: 1 << 20,
    logs: 100,
};

/// The record at `height` and its finality proof, as a peer serves them.
fn fetch(source: &FinalizedHistory, height: u64) -> Result<(Vec<u8>, LightBlock)> {
    // A node holds the genesis epoch's material from its start.
    let epochs = LightBlockIndex::new(epoch_length());
    let public = commonware_cryptography::ed25519::PrivateKey::from_seed(SIGNER).public_key();
    let info = crate::trusted_setup(SIGNER, [public]).unwrap().0;
    let material = EpochMaterial::new(info.output.players().clone(), info.output.public().clone());
    epochs.insert_epoch_material(
        0,
        StoredEpochMaterial {
            bytes: material.encode().into(),
        },
    );
    let mut bytes = Vec::new();
    loop {
        let chunk = source.record_chunk(height, bytes.len() as u64, HISTORY_CHUNK_BYTES)?;
        bytes.extend(chunk.bytes);
        if bytes.len() as u64 == chunk.total {
            break;
        }
    }
    Ok((bytes, source.light_block_for_import(height, &epochs)?))
}

/// An empty store that imported `source` through `anchor` down to the
/// anchor's epoch, deferred the rest and recovered at the anchor.
async fn deferred(source: &Chain, anchor: u64) -> Chain {
    let destination = chain(0);
    let epochs = LightBlockIndex::new(epoch_length());
    let selected = source
        .history
        .light_block_for_import(anchor, &epochs)
        .unwrap();
    let (_, trusted) = transfer::tests::certify(&revision(1, BlockId(B256::ZERO)).0, SIGNER);
    destination
        .history
        .begin_import(&selected, &trusted)
        .unwrap();
    let floor = anchor - anchor % epoch_length().get();
    while let Some((height, _)) = destination.history.import_next().unwrap() {
        if height + 1 < floor {
            break;
        }
        let (bytes, proof) = fetch(&source.history, height).unwrap();
        destination
            .history
            .import_record(&bytes, LIMITS, &proof)
            .unwrap();
    }
    assert_eq!(
        destination
            .history
            .defer_import_at_floor(epoch_length())
            .unwrap(),
        floor
    );
    destination.recover(source.block(anchor)).await.unwrap();
    destination
}

/// Stage records from `source` until the backfill ends, the peer refuses
/// one or `records` are staged. Returns the floors it reported.
fn backfill(source: &FinalizedHistory, destination: &FinalizedHistory, records: usize) -> Vec<u64> {
    let mut floors = Vec::new();
    for _ in 0..records {
        let Some((height, _)) = destination.backfill_next(0, epoch_length()).unwrap() else {
            break;
        };
        let (bytes, proof) = match fetch(source, height) {
            Ok(fetched) => fetched,
            Err(error) if pruned(&error).is_some() => {
                destination.finish_backfill().unwrap();
                break;
            }
            Err(error) => panic!("{error:#}"),
        };
        let floor = destination
            .backfill_record(&bytes, LIMITS, &proof, epoch_length())
            .unwrap()
            .unwrap();
        if floors.last() != Some(&floor) {
            floors.push(floor);
        }
    }
    floors
}

#[tokio::test]
async fn a_deferred_import_serves_from_its_epoch_and_backfills_to_genesis() {
    let source = chain_with(60, true);
    let destination = deferred(&source, 60).await;
    assert_eq!(destination.history.floor_height().unwrap(), 56);
    assert_eq!(destination.history.head_height(), 60);
    let epochs = LightBlockIndex::new(epoch_length());
    let error = destination.history.light_block(50, &epochs).unwrap_err();
    assert_eq!(pruned(&error).map(|pruned| pruned.floor), Some(56));
    // A start reads the floor epoch's verifier material from the floor's parent.
    assert_eq!(
        destination.history.boundary_block(55).unwrap(),
        Some(source.block(55).clone())
    );
    assert!(destination.history.stored_block(55).is_err());
    assert!(destination.history.boundary_block(54).is_err());
    assert!(
        destination
            .history
            .execution_by_submission(submission(50))
            .unwrap()
            .is_none()
    );

    let floors = backfill(&source.history, &destination.history, usize::MAX);
    assert_eq!(floors, [56, 48, 40, 32, 24, 16, 8, 1]);
    assert!(
        destination
            .history
            .backfill_next(0, epoch_length())
            .unwrap()
            .is_none()
    );
    assert_eq!(destination.history.floor().unwrap(), None);
    for height in 1..=60 {
        assert!(destination.holds(RECORD, height), "record {height}");
        assert!(
            destination.history.light_block(height, &epochs).is_ok(),
            "proof {height}"
        );
    }
    for height in [1, 8, 50, 55] {
        let found = destination
            .history
            .execution_by_submission(submission(height));
        assert_eq!(found.unwrap().unwrap().block.height, height);
    }
    // A hash two revisions carry maps to the later one.
    assert_eq!(destination.submission_height(PRUNED_TWICE), Some(7));
    // The lowered floors leave a chain a full check accepts.
    let destination = destination.reopen();
    destination.history.db.delete(VALIDATED).unwrap();
    destination.recover(source.block(60)).await.unwrap();
    assert_eq!(destination.submission_height(submission(20)), Some(20));
}

#[tokio::test]
async fn a_backfill_resumes_after_a_restart_and_ends_where_its_peer_prunes() {
    let source = chain_with(60, true);
    assert_eq!(source.history.prune_below(42, epoch_length()).unwrap(), 40);
    let destination = deferred(&source, 60).await;
    assert_eq!(backfill(&source.history, &destination.history, 5), [56]);
    let destination = destination.reopen();
    assert_eq!(
        destination
            .history
            .backfill_next(0, epoch_length())
            .unwrap(),
        Some((49, source.block(49).id()))
    );
    assert_eq!(
        backfill(&source.history, &destination.history, usize::MAX),
        [56, 48, 40]
    );
    assert!(destination.history.db.get(BACKFILL).unwrap().is_none());
    assert_eq!(destination.history.floor_height().unwrap(), 40);
    for height in 1..=60 {
        assert_eq!(
            destination.holds(RECORD, height),
            height >= 39,
            "record {height}"
        );
    }
    let destination = destination.reopen();
    destination.history.db.delete(VALIDATED).unwrap();
    destination.recover(source.block(60)).await.unwrap();
}

#[tokio::test]
async fn retention_ends_a_backfill_and_sweeps_what_it_staged() {
    let source = chain_with(72, true);
    let destination = deferred(&source, 60).await;
    assert_eq!(backfill(&source.history, &destination.history, 5), [56]);
    assert!(destination.holds(RECORD, 50));
    for height in 61..=72 {
        let (block, receipt) = (source.block(height), destination_receipt(height));
        destination
            .history
            .append_finalized(block, &[receipt], 100, None)
            .unwrap();
    }
    // No epoch lies above the floor retention keeps.
    assert!(
        destination
            .history
            .backfill_next(64, epoch_length())
            .unwrap()
            .is_none()
    );
    assert!(!destination.holds(RECORD, 50));
    assert_eq!(destination.history.floor_height().unwrap(), 56);

    let destination = deferred(&source, 60).await;
    backfill(&source.history, &destination.history, 5);
    for height in 61..=72 {
        destination
            .history
            .append_finalized(
                source.block(height),
                &[destination_receipt(height)],
                100,
                None,
            )
            .unwrap();
    }
    assert_eq!(
        destination.history.prune_below(66, epoch_length()).unwrap(),
        64
    );
    assert!(
        destination
            .history
            .backfill_next(0, epoch_length())
            .unwrap()
            .is_none()
    );
    for height in 1..=72 {
        assert_eq!(
            destination.holds(RECORD, height),
            height >= 63,
            "record {height}"
        );
    }
}

fn destination_receipt(height: u64) -> ExecutionReceipt {
    revision(height, BlockId(B256::ZERO)).1
}
