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
