use super::*;
use commonware_consensus::simplex::types::{Finalization, Finalize, Proposal};
use commonware_cryptography::{Digestible as _, Signer as _, ed25519};
use commonware_parallel::Sequential;
use commonware_utils::non_empty;
use std::sync::Arc;
use vera_app::ConsensusScheme;
use vera_domain::{DbTarget, Tx, verify_finalized_block};

pub(in crate::history) fn certify(block: &Block, seed: u64) -> (LightBlock, ConsensusPublicKey) {
    let public = ed25519::PrivateKey::from_seed(seed).public_key();
    let (info, shares) = crate::trusted_setup(seed, [public.clone()]).unwrap();
    let material = EpochMaterial::new(info.output.players().clone(), info.output.public().clone());
    let signer = ConsensusScheme::signer(
        crate::NAMESPACE,
        material.participants.clone(),
        material.sharing.clone(),
        shares.get_value(&public).unwrap().clone(),
    )
    .unwrap();
    let vote = Finalize::sign(
        &signer,
        Proposal::new(block.context.round, block.context.parent.0, block.digest()),
    )
    .unwrap();
    let finalization =
        Finalization::from_finalizes(&signer, non_empty![&vote], &Sequential).unwrap();
    (
        LightBlock::from_parts(block, &finalization.encode(), &material.encode()),
        *material.sharing.public(),
    )
}

pub(in crate::history) fn revision(height: u64, parent: BlockId) -> (Block, Vec<ExecutionReceipt>) {
    let mut block = super::super::tests::block(height, parent);
    let receipts = if height == 0 {
        vec![]
    } else {
        block
            .txs
            .push(Tx::new(vec![height as u8; HISTORY_CHUNK_BYTES].into()));
        vec![ExecutionReceipt::new(
            block.txs[0].id().0,
            true,
            10,
            10,
            vec![Log::new_unchecked(
                alloy_primitives::Address::ZERO,
                vec![B256::ZERO],
                vec![7; HISTORY_CHUNK_BYTES + 1].into(),
            )],
        )]
    };
    block.native_targets = [DbTarget::default(); 4];
    block.receipt_commitment = vera_executor::receipt_commitment(100, &receipts);
    (block, receipts)
}

fn collect(history: &FinalizedHistory, height: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let chunk = history
            .record_chunk(height, bytes.len() as u64, HISTORY_CHUNK_BYTES)
            .unwrap();
        assert_eq!(chunk.offset, bytes.len() as u64);
        assert!(chunk.bytes.len() <= HISTORY_CHUNK_BYTES);
        bytes.extend(chunk.bytes);
        if bytes.len() as u64 == chunk.total {
            return bytes;
        }
    }
}

#[tokio::test]
async fn authenticated_reverse_import_resumes_and_requires_matching_state_recovery() {
    let source_dir = tempfile::tempdir().unwrap();
    let target_dir = tempfile::tempdir().unwrap();
    let (genesis, _) = revision(0, BlockId(B256::ZERO));
    let (first, first_receipts) = revision(1, genesis.id());
    let (second, second_receipts) = revision(2, first.id());
    let (third, third_receipts) = revision(3, second.id());
    let source = FinalizedHistory::open(source_dir.path(), &genesis).unwrap();
    for (block, receipts) in [
        (&first, &first_receipts),
        (&second, &second_receipts),
        (&third, &third_receipts),
    ] {
        source.append(block, receipts, 100).unwrap();
    }
    let third_bytes = collect(&source, 3);
    let second_bytes = collect(&source, 2);
    assert!(third_bytes.len() > HISTORY_CHUNK_BYTES);
    assert!(source.record_chunk(0, 0, 1).is_err());
    assert!(source.record_chunk(4, 0, 1).is_err());
    assert!(source.record_chunk(1, u64::MAX, 1).is_err());
    assert!(source.record_chunk(1, 0, 0).is_err());
    assert!(source.record_chunk(1, 0, HISTORY_CHUNK_BYTES + 1).is_err());
    let limits = HistoryLimits {
        record_bytes: third_bytes.len(),
        logs: 1,
    };
    let (light, trusted) = certify(&third, 7);
    let (_, wrong_key) = certify(&third, 8);
    {
        let target = FinalizedHistory::open(target_dir.path(), &genesis).unwrap();
        target.append(&first, &first_receipts, 100).unwrap();
        assert!(target.begin_import(&light, &wrong_key).is_err());
        assert!(target.db.get(IMPORT).unwrap().is_none());
        target.begin_import(&light, &trusted).unwrap();
        assert_eq!(target.db.get(FORMAT).unwrap().unwrap(), FORMAT_IMPORTED);
        assert!(target.append(&second, &second_receipts, 100).is_err());
        let mut changed: Record = borsh::from_slice(&third_bytes).unwrap();
        changed.gas_limit += 1;
        assert!(
            target
                .import_record(&borsh::to_vec(&changed).unwrap(), limits, &light)
                .is_err()
        );
        assert_eq!(target.import_next().unwrap(), Some((3, third.id())));
        assert!(
            target
                .import_record(
                    &third_bytes,
                    HistoryLimits {
                        record_bytes: third_bytes.len() - 1,
                        ..limits
                    },
                    &light,
                )
                .is_err()
        );
        assert!(
            target
                .import_record(&third_bytes, HistoryLimits { logs: 0, ..limits }, &light)
                .is_err()
        );
        for end in [0, 4, third_bytes.len() / 2, third_bytes.len() - 1] {
            assert!(
                target
                    .import_record(&third_bytes[..end], limits, &light)
                    .is_err()
            );
        }
        target.import_record(&third_bytes, limits, &light).unwrap();
        assert_eq!(*target.head.lock(), (1, first.id()));
        assert!(target.record_chunk(3, 0, 1).is_err());
    }
    let target = FinalizedHistory::open(target_dir.path(), &genesis).unwrap();
    assert_eq!(target.import_anchor().unwrap(), Some(third.clone()));
    target.begin_import(&light, &trusted).unwrap();
    assert_eq!(target.import_next().unwrap(), Some((2, second.id())));
    assert!(
        target
            .begin_import(&certify(&second, 7).0, &trusted)
            .is_err()
    );
    assert!(target.import_record(&third_bytes, limits, &light).is_err());
    let index = BlockIndex::new();
    let epochs = LightBlockIndex::new(std::num::NonZeroU64::new(20).unwrap());
    let lookup: FinalizationLookup = Arc::new(|_| Box::pin(async { None }));
    assert!(
        target
            .recover(&genesis, &third, &index, &epochs, &lookup)
            .await
            .is_err()
    );
    target
        .import_record(&second_bytes, limits, &certify(&second, 7).0)
        .unwrap();
    assert_eq!(target.import_next().unwrap(), None);
    // The imported records are not validated until the recovery that publishes them.
    assert_eq!(target.head_height(), 3);
    assert_eq!(target.db.get(VALIDATED).unwrap(), Some(validated(&first)));
    assert!(target.record_chunk(3, 0, 1).is_err());
    assert!(target.light_block(3, &epochs).is_err());
    assert!(
        target
            .recover(&genesis, &first, &index, &epochs, &lookup)
            .await
            .is_err()
    );
    assert_eq!(index.head_block_number(), 0);
    drop(target);
    let target = FinalizedHistory::open(target_dir.path(), &genesis).unwrap();
    target
        .recover(&genesis, &third, &index, &epochs, &lookup)
        .await
        .unwrap();
    assert_eq!(index.head_block_number(), 3);
    assert_eq!(target.db.get(VALIDATED).unwrap(), Some(validated(&third)));
    assert_eq!(collect(&target, 3), third_bytes);
    assert_eq!(collect(&target, 2), second_bytes);
    assert!(target.db.get(IMPORT).unwrap().is_none());
    assert_eq!(target.import_anchor().unwrap(), None);
    let (fourth, receipts) = revision(4, third.id());
    target.append(&fourth, &receipts, 100).unwrap();
    assert_eq!(target.db.get(VALIDATED).unwrap(), Some(validated(&fourth)));
}

fn validated(block: &Block) -> Vec<u8> {
    borsh::to_vec(&(block.height, block.id().0.0)).unwrap()
}

#[test]
fn record_decoder_rejects_forged_counts_and_unconnected_prefixes() {
    let dir = tempfile::tempdir().unwrap();
    let (genesis, _) = revision(0, BlockId(B256::ZERO));
    let (wrong, receipts) = revision(1, BlockId(B256::repeat_byte(9)));
    let (light, trusted) = certify(&wrong, 7);
    let source = FinalizedHistory::open(dir.path(), &genesis).unwrap();
    source.begin_import(&light, &trusted).unwrap();
    let record = Record {
        block: wrong.encode().to_vec(),
        gas_limit: 100,
        receipts: receipts
            .iter()
            .map(|r| StoredReceipt {
                hash: r.tx_hash.0,
                gas_used: r.gas_used,
                success: r.success(),
                cumulative_gas_used: r.cumulative_gas_used(),
                logs: r.logs().iter().map(alloy_rlp::encode).collect(),
                refusal: r.refusal.as_ref().map(StoredRefusal::new),
            })
            .collect(),
    };
    let bytes = borsh::to_vec(&record).unwrap();
    let limits = HistoryLimits {
        record_bytes: bytes.len() + 1,
        logs: 1,
    };
    assert!(
        source
            .import_record(&bytes, limits, &light)
            .unwrap_err()
            .to_string()
            .contains("committed prefix")
    );
    assert!(source.db.get(key(RECORD, 1)).unwrap().is_none());
    let mut count = bytes.clone();
    let offset = 4 + record.block.len() + 8;
    count[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(decode_record(&count, limits).is_err());
    let mut logs = bytes.clone();
    let log_count = offset + 4 + 32 + 8 + 1 + 1 + 8;
    logs[log_count..log_count + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(decode_record(&logs, limits).is_err());
    let mut trailing = bytes;
    trailing.push(0);
    assert!(decode_record(&trailing, limits).is_err());
}

#[tokio::test]
async fn imported_descendant_finality_survives_restart_without_advancing_execution() {
    use commonware_consensus::types::{Epoch, Round, View};
    let source_dir = tempfile::tempdir().unwrap();
    let target_dir = tempfile::tempdir().unwrap();
    let (genesis, _) = revision(0, BlockId(B256::ZERO));
    let (first, first_receipts) = revision(1, genesis.id());
    let (second, second_receipts) = revision(2, first.id());
    let (mut third, third_receipts) = revision(3, second.id());
    third.context.round = Round::new(Epoch::new(1), View::new(1));
    let source = FinalizedHistory::open(source_dir.path(), &genesis).unwrap();
    for (block, receipts) in [(&first, &first_receipts), (&second, &second_receipts)] {
        source.append(block, receipts, 100).unwrap();
    }
    let (direct, trusted) = certify(&third, 7);
    let mut anchor = LightBlock::from_parts(
        &second,
        &hex::decode(direct.finalization.trim_start_matches("0x")).unwrap(),
        &hex::decode(direct.epoch_material.trim_start_matches("0x")).unwrap(),
    );
    anchor.descendants.push(direct.block.clone());
    let mut earlier = LightBlock::from_parts(
        &first,
        &hex::decode(direct.finalization.trim_start_matches("0x")).unwrap(),
        &hex::decode(direct.epoch_material.trim_start_matches("0x")).unwrap(),
    );
    earlier.descendants = vec![anchor.block.clone(), direct.block.clone()];
    let bytes = collect(&source, 2);
    let limits = HistoryLimits {
        record_bytes: bytes.len(),
        logs: 1,
    };
    {
        let target = FinalizedHistory::open(target_dir.path(), &genesis).unwrap();
        target.begin_import(&anchor, &trusted).unwrap();
        for invalid in [certify(&second, 8).0, direct.clone(), {
            let mut changed = anchor.clone();
            changed.finalization = "00".into();
            changed
        }] {
            assert!(target.import_record(&bytes, limits, &invalid).is_err());
            assert_eq!(target.import_next().unwrap(), Some((2, second.id())));
            assert!(target.db.get(key(RECORD, 2)).unwrap().is_none());
            assert!(target.db.get(key(IMPORTED_FINALITY, 3)).unwrap().is_none());
            assert!(target.db.get(key(PROOF_BLOCK, 3)).unwrap().is_none());
        }
        target.import_record(&bytes, limits, &anchor).unwrap();
    }
    let lookup: FinalizationLookup = Arc::new(|_| panic!("import must retain finality evidence"));
    let epochs = LightBlockIndex::new(std::num::NonZeroU64::new(20).unwrap());
    {
        let target = FinalizedHistory::open(target_dir.path(), &genesis).unwrap();
        assert_eq!(target.import_next().unwrap(), Some((1, first.id())));
        target
            .import_record(&collect(&source, 1), limits, &earlier)
            .unwrap();
        target
            .recover(&genesis, &second, &BlockIndex::new(), &epochs, &lookup)
            .await
            .unwrap();
    }
    let target = FinalizedHistory::open(target_dir.path(), &genesis).unwrap();
    let index = BlockIndex::new();
    target
        .recover(&genesis, &second, &index, &epochs, &lookup)
        .await
        .unwrap();
    assert_eq!(index.head_block_number(), 2);
    assert!(index.get_block_by_number(3).is_none());
    assert!(target.record_chunk(3, 0, 1).is_err());
    assert!(target.light_block(3, &epochs).is_err());
    for (height, expected) in [(1, &first), (2, &second)] {
        let proof = target.light_block(height, &epochs).unwrap();
        assert_eq!(verify_finalized_block(&proof, &trusted).unwrap(), *expected);
    }
    assert!(
        epochs.get_epoch_material(0).is_none(),
        "proof material must not establish membership"
    );
    target
        .recover(&genesis, &first, &BlockIndex::new(), &epochs, &lookup)
        .await
        .unwrap();
    assert_eq!(
        verify_finalized_block(&target.light_block(1, &epochs).unwrap(), &trusted).unwrap(),
        first
    );
    assert!(target.light_block(2, &epochs).is_err());
    target.append(&second, &second_receipts, 100).unwrap();
    let mut conflicting = third.clone();
    conflicting.timestamp += 1;
    assert!(target.append(&conflicting, &third_receipts, 100).is_err());
    target.append(&third, &third_receipts, 100).unwrap();
    assert!(target.db.get(key(PROOF_BLOCK, 3)).unwrap().is_none());
    assert_eq!(
        verify_finalized_block(&target.light_block(3, &epochs).unwrap(), &trusted).unwrap(),
        third
    );
}

#[tokio::test]
async fn resumed_snapshot_can_advance_an_unpublished_history_selection_and_keeps_its_records() {
    let (genesis, _) = revision(0, BlockId(B256::ZERO));
    let (first, first_receipts) = revision(1, genesis.id());
    let (second, second_receipts) = revision(2, first.id());
    let (third, third_receipts) = revision(3, second.id());
    let source_dir = tempfile::tempdir().unwrap();
    let source = FinalizedHistory::open(source_dir.path(), &genesis).unwrap();
    for (block, receipts) in [
        (&first, &first_receipts),
        (&second, &second_receipts),
        (&third, &third_receipts),
    ] {
        source.append(block, receipts, 100).unwrap();
    }
    let proofs = [&first, &second, &third].map(|block| certify(block, 7).0);
    let (_, trusted) = certify(&second, 7);
    let limits = HistoryLimits {
        record_bytes: collect(&source, 3).len(),
        logs: 1,
    };
    for complete in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        {
            let target = FinalizedHistory::open(directory.path(), &genesis).unwrap();
            target.begin_import(&proofs[1], &trusted).unwrap();
            target
                .import_record(&collect(&source, 2), limits, &proofs[1])
                .unwrap();
            if complete {
                target
                    .import_record(&collect(&source, 1), limits, &proofs[0])
                    .unwrap();
            }
            target.begin_import(&proofs[2], &trusted).unwrap();
            assert_eq!(target.import_anchor().unwrap(), Some(third.clone()));
            assert!(target.record_chunk(1, 0, 1).is_err());
        }
        let target = FinalizedHistory::open(directory.path(), &genesis).unwrap();
        // The records staged under the earlier selection are not fetched again.
        let fetched: &[u64] = if complete { &[3] } else { &[3, 1] };
        for &height in fetched {
            assert_eq!(target.import_next().unwrap().unwrap().0, height);
            target
                .import_record(
                    &collect(&source, height),
                    limits,
                    &proofs[height as usize - 1],
                )
                .unwrap();
        }
        assert_eq!(target.db.get(VALIDATED).unwrap(), Some(validated(&genesis)));
        let index = BlockIndex::new();
        let lookup: FinalizationLookup =
            Arc::new(|_| panic!("imported certificates must be retained"));
        target
            .recover(
                &genesis,
                &third,
                &index,
                &LightBlockIndex::new(std::num::NonZeroU64::new(20).unwrap()),
                &lookup,
            )
            .await
            .unwrap();
        assert_eq!(index.head_block_number(), 3);
        assert_eq!(target.db.get(VALIDATED).unwrap(), Some(validated(&third)));
    }
}

#[test]
fn record_decoder_keeps_a_refusal_and_its_kind_is_committed() {
    use vera_domain::{Refusal, RefusalKind, RefusingModule};

    let mut block = super::super::tests::block(1, BlockId(B256::repeat_byte(9)));
    block.txs.push(Tx::new(vec![1].into()));
    let receipts = vec![
        ExecutionReceipt::new(block.txs[0].id().0, false, 5_000, 5_000, vec![]).with_refusal(Some(
            Refusal::new(
                RefusingModule::Bulletin,
                RefusalKind::NotFound,
                "namespace not found: news",
            ),
        )),
    ];
    block.native_targets = [DbTarget::default(); 4];
    block.receipt_commitment = vera_executor::receipt_commitment(100, &receipts);
    let encode = |refusal: StoredRefusal| {
        borsh::to_vec(&Record {
            block: block.encode().to_vec(),
            gas_limit: 100,
            receipts: vec![StoredReceipt {
                hash: receipts[0].tx_hash.0,
                gas_used: 5_000,
                success: false,
                cumulative_gas_used: 5_000,
                logs: vec![],
                refusal: Some(refusal),
            }],
        })
        .unwrap()
    };
    let stored = || StoredRefusal::new(receipts[0].refusal.as_ref().unwrap());
    let limits = HistoryLimits {
        record_bytes: 1 << 20,
        logs: 1,
    };
    assert_eq!(decode_record(&encode(stored()), limits).unwrap(), block);
    let reworded = StoredRefusal {
        message: "reworded".into(),
        ..stored()
    };
    assert!(decode_record(&encode(reworded), limits).is_ok());
    let reclassified = StoredRefusal {
        kind: RefusalKind::Unauthorized.code(),
        ..stored()
    };
    assert!(
        decode_record(&encode(reclassified), limits)
            .unwrap_err()
            .to_string()
            .contains("commitment")
    );
    let unknown = StoredRefusal {
        kind: 0,
        ..stored()
    };
    assert!(decode_record(&encode(unknown), limits).is_err());
    let long = StoredRefusal {
        message: "x".repeat(vera_domain::MAX_REFUSAL_MESSAGE_BYTES + 1),
        ..stored()
    };
    assert!(decode_record(&encode(long), limits).is_err());
}

#[cfg(feature = "post-quantum")]
#[tokio::test]
async fn transition_import_resumes_only_under_its_pinned_policy() {
    use commonware_consensus::{
        simplex::scheme::Namespace,
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::certificate::Signers;
    use commonware_utils::{NZU64, Participant, TestRng, union_unique};
    use vera_crypto::mldsa65::SigningKey;
    use vera_domain::{Mldsa65Checkpoint, Mldsa65EpochTrust, Mldsa65TransitionTrust};

    let source_dir = tempfile::tempdir().unwrap();
    let target_dir = tempfile::tempdir().unwrap();
    let (genesis, _) = revision(0, BlockId(B256::ZERO));
    let (first, first_receipts) = revision(1, genesis.id());
    let (mut second, second_receipts) = revision(2, first.id());
    let identity = ed25519::PrivateKey::from_seed(7).public_key();
    second.context.round = Round::new(Epoch::new(1), View::new(2));
    second.context.leader = identity.clone();
    let (legacy, historical_key) = certify(&first, 7);
    let (late_legacy, _) = certify(&second, 7);
    let signer = SigningKey::from_seed(&[51; 32]);
    let checkpoint = |genesis, signing_key: &SigningKey| Mldsa65Checkpoint {
        genesis,
        epoch: 1,
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        validators: vec![(identity.clone(), signing_key.public_key())],
    };
    let make_trust = |genesis, signing_key: &SigningKey| {
        let checkpoint = checkpoint(genesis, signing_key);
        let activation = Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint).unwrap();
        Mldsa65TransitionTrust::new(historical_key, activation, NZU64!(2))
    };
    let namespace = Namespace::new(&checkpoint(genesis.id(), &signer).simplex_namespace());
    let proposal = Proposal::new(
        second.context.round,
        second.context.parent.0,
        second.digest(),
    );
    let mut bytes = proposal.encode().to_vec();
    bytes.extend_from_slice(&Signers::new(1, [Participant::new(0)]).unwrap().encode());
    let message = union_unique(&namespace.finalize, &proposal.encode());
    let signature = signer.sign(&message, &mut TestRng::new(23)).unwrap();
    bytes.extend_from_slice(&vec![signature].encode());
    let current = LightBlock::from_parts(&second, &bytes, &[]);

    let source = FinalizedHistory::open(source_dir.path(), &genesis)
        .unwrap()
        .with_transition_finality(make_trust(genesis.id(), &signer))
        .unwrap();
    source.append(&first, &first_receipts, 100).unwrap();
    source.append(&second, &second_receipts, 100).unwrap();
    source
        .store_finalization(
            2,
            Some(&FinalizationArtifacts {
                epoch: 1,
                certificate: Vec::new(),
                finalization: bytes,
            }),
        )
        .unwrap();
    let served = source
        .light_block(2, &LightBlockIndex::new(NZU64!(2)))
        .unwrap();
    assert_eq!(served.finalization, current.finalization);
    assert!(served.artifacts().unwrap().epoch_material.is_empty());
    let first_bytes = collect(&source, 1);
    let second_bytes = collect(&source, 2);
    let limits = HistoryLimits {
        record_bytes: first_bytes.len().max(second_bytes.len()),
        logs: 1,
    };
    let open = || FinalizedHistory::open(target_dir.path(), &genesis).unwrap();
    {
        assert!(
            open()
                .with_transition_finality(make_trust(BlockId(B256::ZERO), &signer))
                .is_err()
        );
        let target = open()
            .with_transition_finality(make_trust(genesis.id(), &signer))
            .unwrap();
        assert!(target.begin_import(&late_legacy, &historical_key).is_err());
        target.begin_import(&served, &historical_key).unwrap();
        assert!(
            target
                .import_record(&second_bytes, limits, &late_legacy)
                .is_err()
        );
        assert_eq!(target.import_next().unwrap(), Some((2, second.id())));
        target
            .import_record(&second_bytes, limits, &current)
            .unwrap();
    }
    {
        let target = open();
        assert!(target.import_anchor().is_err());
        assert!(target.import_next().is_err());
        assert!(target.import_record(&first_bytes, limits, &legacy).is_err());
    }
    {
        let rotated = SigningKey::from_seed(&[52; 32]);
        let target = open()
            .with_transition_finality(make_trust(genesis.id(), &rotated))
            .unwrap();
        assert!(target.import_anchor().is_err());
        assert!(target.import_record(&first_bytes, limits, &legacy).is_err());
    }
    let target = open()
        .with_transition_finality(make_trust(genesis.id(), &signer))
        .unwrap();
    assert_eq!(target.import_next().unwrap(), Some((1, first.id())));
    target.import_record(&first_bytes, limits, &legacy).unwrap();
    assert!(target.import_next().unwrap().is_none());
    target.check_import_recovery(&second).unwrap();
}
