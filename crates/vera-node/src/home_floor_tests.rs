use commonware_cryptography::{Signer as _, ed25519::PrivateKey};

use super::*;

const EPOCH: u64 = 10;

fn key(seed: u64) -> PublicKey {
    PrivateKey::from_seed(seed).public_key()
}

fn floor(epoch: u64, signer: Option<&PublicKey>) -> Floor<'_> {
    Floor {
        epoch,
        signer,
        next_committee_epoch: 9,
        blocks_per_epoch: EPOCH,
        at_cut: false,
        cut_block_term: None,
    }
}

#[test]
fn a_floor_the_holder_signed_in_a_certified_epoch_is_taken() {
    let (creator, phone) = (key(1), key(2));
    let first = TermHolders::of_parts(creator.clone(), None);
    assert_eq!(judge(&floor(8, Some(&creator)), &first, None), Ok(()));
    let moved = TermHolders::of_parts(creator, Some((1, phone.clone())));
    assert_eq!(
        judge(&floor(8, Some(&phone)), &moved, Some((1, 40))),
        Ok(())
    );
}

#[test]
fn a_floor_of_an_epoch_whose_committee_is_not_certified_is_refused() {
    let creator = key(1);
    let holders = TermHolders::of_parts(creator.clone(), None);
    assert_eq!(
        judge(&floor(9, Some(&creator)), &holders, None),
        Err(FloorRefusal::Uncovered { epoch: 9 })
    );
}

#[test]
fn a_floor_signed_by_a_listed_device_not_holding_the_term_is_refused() {
    let (creator, phone, tablet) = (key(1), key(2), key(3));
    let first = TermHolders::of_parts(creator.clone(), None);
    assert_eq!(
        judge(&floor(8, Some(&phone)), &first, None),
        Err(FloorRefusal::NotHolder { term: 0 })
    );
    let moved = TermHolders::of_parts(creator, Some((1, phone)));
    assert_eq!(
        judge(&floor(3, Some(&tablet)), &moved, Some((1, 40))),
        Err(FloorRefusal::NotHolder { term: 1 })
    );
}

#[test]
fn a_floor_from_history_above_a_known_cut_is_refused() {
    let (creator, phone) = (key(1), key(2));
    let moved = TermHolders::of_parts(creator.clone(), Some((1, phone)));
    // The creator went on finalizing alone after the term moved at 40.
    assert_eq!(
        judge(&floor(8, Some(&creator)), &moved, Some((1, 40))),
        Err(FloorRefusal::AboveCut {
            epoch: 8,
            cut: 40,
            term: 1
        })
    );
}

#[test]
fn a_floor_signed_by_a_device_its_committee_no_longer_lists_is_refused() {
    let creator = key(1);
    let holders = TermHolders::of_parts(creator, None);
    assert_eq!(
        judge(&floor(8, None), &holders, None),
        Err(FloorRefusal::NotListed { epoch: 8 })
    );
}

#[test]
fn the_cut_block_is_taken_from_the_device_that_held_its_term() {
    let (creator, phone) = (key(1), key(2));
    let moved = TermHolders::of_parts(creator.clone(), Some((1, phone.clone())));
    let cut = Floor {
        at_cut: true,
        cut_block_term: Some(0),
        ..floor(4, Some(&creator))
    };
    assert_eq!(judge(&cut, &moved, Some((1, 40))), Ok(()));
    let by_phone = Floor {
        at_cut: true,
        cut_block_term: Some(0),
        ..floor(4, Some(&phone))
    };
    assert_eq!(
        judge(&by_phone, &moved, Some((1, 40))),
        Ok(()),
        "the holder of the newest term"
    );
}

#[test]
fn the_cut_block_signed_by_a_device_that_did_not_hold_its_term_is_refused() {
    let (creator, phone, tablet) = (key(1), key(2), key(3));
    let moved = TermHolders::of_parts(creator, Some((2, phone)));
    let by_tablet = Floor {
        at_cut: true,
        cut_block_term: Some(0),
        ..floor(4, Some(&tablet))
    };
    assert_eq!(
        judge(&by_tablet, &moved, Some((2, 40))),
        Err(FloorRefusal::NotHolder { term: 0 })
    );
    // A block other than the cut, of that term, is not certified by the
    // certificate and is refused.
    let below = Floor {
        cut_block_term: Some(0),
        ..floor(4, Some(&tablet))
    };
    assert_eq!(
        judge(&below, &moved, Some((2, 40))),
        Err(FloorRefusal::NotHolder { term: 2 })
    );
}

#[test]
fn the_cut_block_of_a_term_whose_holder_is_not_kept_stands_on_the_certificate() {
    let (creator, phone, tablet) = (key(1), key(2), key(3));
    let moved = TermHolders::of_parts(creator, Some((2, phone)));
    let unknown = Floor {
        at_cut: true,
        cut_block_term: Some(1),
        ..floor(4, Some(&tablet))
    };
    assert_eq!(judge(&unknown, &moved, Some((2, 40))), Ok(()));
    let unlisted = Floor {
        at_cut: true,
        ..floor(4, None)
    };
    assert_eq!(
        judge(&unlisted, &moved, Some((2, 40))),
        Err(FloorRefusal::NotListed { epoch: 4 })
    );
}
