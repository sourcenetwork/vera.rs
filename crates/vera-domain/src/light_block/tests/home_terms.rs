use alloy_primitives::B256;
use commonware_cryptography::{Signer as _, ed25519};

use super::*;
use crate::TermCut;

fn device(seed: u64) -> PublicKey {
    ed25519::PrivateKey::from_seed(seed).public_key()
}

fn change(term: u64, holder: &PublicKey, cut: u64) -> TermChange {
    TermChange {
        genesis_id: B256::repeat_byte(1),
        term,
        holder: B256::from_slice(holder.as_ref()),
        cut: TermCut {
            height: cut,
            block: B256::repeat_byte(2),
        },
    }
}

fn signed(device: &PublicKey, term: u64, height: u64) -> HomeSigner {
    HomeSigner {
        device: device.clone(),
        term,
        height,
    }
}

#[test]
fn only_the_holder_of_a_blocks_term_signs_it() {
    let (creator, phone, tablet) = (device(1), device(2), device(3));
    let terms = HomeTerms::new(creator.clone())
        .holding(change(1, &phone, 40))
        .holding(change(3, &creator, 90));

    assert_eq!(terms.current(), Some(creator.clone()));
    assert_eq!(
        terms.judge(&signed(&creator, 0, 40)),
        Ok(HomeStanding::Holder)
    );
    assert_eq!(
        terms.judge(&signed(&phone, 1, 41)),
        Ok(HomeStanding::Holder)
    );
    assert_eq!(
        terms.judge(&signed(&creator, 3, 91)),
        Ok(HomeStanding::Holder)
    );
    for (signer, term) in [
        (signed(&tablet, 0, 12), 0),
        (signed(&phone, 0, 12), 0),
        (signed(&tablet, 1, 50), 1),
        (signed(&phone, 3, 95), 3),
    ] {
        assert_eq!(
            terms.judge(&signer),
            Err(LightBlockError::NotTermHolder { term }),
        );
    }
}

#[test]
fn a_term_without_a_certificate_and_a_voided_block_are_refused() {
    let (creator, phone) = (device(1), device(2));
    let terms = HomeTerms::new(creator.clone()).holding(change(2, &phone, 40));

    assert_eq!(
        terms.judge(&signed(&phone, 3, 60)),
        Err(LightBlockError::TermNotCertified {
            term: 3,
            certified: 2
        })
    );
    assert_eq!(
        HomeTerms::new(creator.clone()).judge(&signed(&creator, 1, 5)),
        Err(LightBlockError::TermNotCertified {
            term: 1,
            certified: 0
        })
    );
    assert_eq!(
        terms.judge(&signed(&creator, 0, 41)),
        Err(LightBlockError::VoidedTerm {
            term: 0,
            height: 41,
            voided_by: 2,
            cut: 40
        })
    );
    assert_eq!(
        terms.judge(&signed(&phone, 2, 40)),
        Err(LightBlockError::TermBelowCut {
            term: 2,
            height: 40,
            cut: 40
        })
    );
}

#[test]
fn a_term_whose_certificate_was_never_held_has_no_known_holder() {
    let (creator, phone, tablet) = (device(1), device(2), device(3));
    let terms = HomeTerms::new(creator).holding(change(3, &phone, 90));
    let earlier = signed(&tablet, 1, 50);

    assert_eq!(terms.judge(&earlier), Ok(HomeStanding::Unknown));
    assert_eq!(terms.certifies(&earlier, false), Ok(()));
    assert_eq!(
        terms.certifies(&earlier, true),
        Err(LightBlockError::TermHolderUnknown { term: 1 })
    );
    assert_eq!(
        terms
            .clone()
            .from_followed_device()
            .certifies(&earlier, true),
        Ok(())
    );
    assert_eq!(
        terms
            .from_followed_device()
            .certifies(&signed(&tablet, 3, 95), true),
        Err(LightBlockError::NotTermHolder { term: 3 }),
        "the source does not stand for a term whose holder is known"
    );

    let unknown = HomeTerms::unknown();
    let genesis = signed(&tablet, 0, 5);
    assert_eq!(unknown.judge(&genesis), Ok(HomeStanding::Unknown));
    assert_eq!(unknown.certifies(&genesis, false), Ok(()));
    assert_eq!(
        unknown.certifies(&genesis, true),
        Err(LightBlockError::TermHolderUnknown { term: 0 })
    );
}

#[test]
fn the_first_change_held_for_a_term_stays() {
    let (creator, phone, tablet) = (device(1), device(2), device(3));
    let terms = HomeTerms::new(creator)
        .holding(change(1, &phone, 40))
        .holding(change(1, &tablet, 10));
    assert_eq!(terms.holder(1), Some(phone));
    assert_eq!(terms.newest().map(|change| change.cut.height), Some(40));
}

#[test]
fn an_intermediate_cut_rejects_a_different_block_at_the_same_height() {
    let creator = device(1);
    let first = change(2, &device(2), 7);
    let terms = HomeTerms::new(creator.clone())
        .holding(first)
        .holding(change(9, &device(3), 19));
    let signer = signed(&creator, 0, 7);
    terms.require_holder(&signer).unwrap();
    terms.check_cut_block(0, 7, first.cut.block).unwrap();
    assert!(matches!(
        terms.check_cut_block(0, 7, B256::ZERO),
        Err(LightBlockError::ConflictingTermCut { height: 7, term: 2 })
    ));
    assert!(terms.require_holder(&signed(&creator, 0, 8)).is_err());
}

#[test]
fn an_idle_successor_can_only_reuse_the_exact_inherited_cut() {
    let terms = HomeTerms::new(device(1)).holding(change(1, &device(2), 40));
    let mut next = change(2, &device(3), 40);
    assert!(terms.permits_cut(&next, 0));
    assert!(!terms.permits_cut(&next, 1));
    next.cut.block = B256::repeat_byte(3);
    assert!(!terms.permits_cut(&next, 0));
    next.cut.height = 41;
    assert!(!terms.permits_cut(&next, 0));
    assert!(terms.permits_cut(&next, 1));
    next.cut.height = 39;
    assert!(!terms.permits_cut(&next, 1));
}
