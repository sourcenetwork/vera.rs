use alloy_primitives::B256;
use commonware_cryptography::{Signer as _, ed25519};
use vera_domain::{HomeSigner, PublicKey, TermCut, testing::TestDeployment};

use super::*;

/// A trust that finalizes every light block as the block it carries,
/// signed by `signer` in the block's term.
struct SignedBy(Option<PublicKey>);

impl FinalityTrust for SignedBy {
    fn finalized_block(&self, light: &LightBlock) -> Result<Block, LightBlockError> {
        self.finalized_block_signed(light).map(|(block, _)| block)
    }

    fn finalized_block_signed(
        &self,
        light: &LightBlock,
    ) -> Result<(Block, Option<HomeSigner>), LightBlockError> {
        let block = TestDeployment::new(7).key().finalized_block(light)?;
        let signer = self.0.clone().map(|device| HomeSigner {
            device,
            term: block.term,
            height: block.height,
        });
        Ok((block, signer))
    }
}

fn device(seed: u64) -> PublicKey {
    ed25519::PrivateKey::from_seed(seed).public_key()
}

fn revision(term: u64) -> LightBlock {
    let deployment = TestDeployment::new(7);
    deployment.light_block(&deployment.block(12, B256::repeat_byte(1), term, B256::ZERO))
}

fn change(term: u64, holder: &PublicKey) -> TermChange {
    TermChange {
        genesis_id: B256::repeat_byte(7),
        term,
        holder: B256::from_slice(holder.as_ref()),
        cut: TermCut {
            height: 10,
            block: B256::repeat_byte(3),
        },
    }
}

#[test]
fn wrapping_non_home_trust_does_not_advertise_home_terms() {
    let client = VeraClient::new("http://127.0.0.1:1");
    assert!(
        client
            .holder_checked(&SignedBy(None))
            .home_terms()
            .is_none()
    );
}

#[test]
fn a_revision_of_the_held_term_must_be_signed_by_its_holder() {
    let (holder, other) = (device(1), device(2));
    let client = VeraClient::new("http://127.0.0.1:1");
    let signed_by_other = SignedBy(Some(other));

    assert!(matches!(
        client.verify_signed_revision(&revision(3), &signed_by_other),
        Err(crate::ClientError::Finalization(
            LightBlockError::TermNotCertified { .. }
        ))
    ));

    client.hold_term(change(3, &holder));
    assert!(matches!(
        client.verify_signed_revision(&revision(3), &signed_by_other),
        Err(crate::ClientError::Finalization(
            LightBlockError::NotTermHolder { term: 3 }
        ))
    ));
    assert_eq!(
        client
            .holder_checked(&signed_by_other)
            .finalized_block(&revision(3)),
        Err(LightBlockError::NotTermHolder { term: 3 })
    );
    let (_, signer) = client
        .verify_signed_revision(&revision(3), &SignedBy(Some(holder.clone())))
        .unwrap();
    assert_eq!(signer.unwrap().device, holder);

    assert!(
        client
            .verify_signed_revision(&revision(2), &signed_by_other)
            .is_err()
    );
    assert!(
        client
            .verify_signed_revision(&revision(4), &signed_by_other)
            .is_err()
    );
    assert!(
        client
            .verify_signed_revision(&revision(3), &SignedBy(None))
            .unwrap()
            .1
            .is_none()
    );
}

#[test]
fn a_held_term_is_replaced_only_by_a_later_one() {
    let client = VeraClient::new("http://127.0.0.1:1");
    client.hold_term(change(3, &device(1)));
    client.hold_term(change(2, &device(2)));
    assert_eq!(client.held_term(), Some(change(3, &device(1))));
    let mut conflicting = change(4, &device(2));
    conflicting.cut.block = B256::ZERO;
    client.hold_term(conflicting);
    assert_eq!(client.held_term(), Some(change(3, &device(1))));
    client.hold_term(change(4, &device(2)));
    assert_eq!(client.held_term(), Some(change(4, &device(2))));
}

#[test]
fn hybrid_ratchet_survives_operator_term() {
    let client = VeraClient::new("http://127.0.0.1:1");
    let holder = device(1);
    client
        .held_term
        .hold_hybrid(&vera_domain::HybridTermCertificate {
            change: change(1, &holder),
            devices: Vec::new(),
        })
        .unwrap();
    client
        .held_term
        .hold_classical(&vera_domain::TermCertificate::by_operators(
            change(2, &holder),
            Vec::new(),
        ))
        .unwrap();
    let certificate = vera_domain::TermCertificate::by_devices(
        change(3, &holder),
        vec![vera_domain::DeviceApproval {
            device: B256::from_slice(holder.as_ref()),
            signature: alloy_primitives::FixedBytes::ZERO,
        }],
    );
    assert!(matches!(
        client.held_term.hold_classical(&certificate),
        Err(ClientError::Term(vera_domain::TermError::AfterHybridTerm {
            term: 1
        }))
    ));
}

struct KnownHome(SignedBy, vera_domain::HomeTerms);
impl FinalityTrust for KnownHome {
    fn finalized_block(&self, light: &LightBlock) -> Result<Block, LightBlockError> {
        self.0.finalized_block(light)
    }
    fn finalized_block_signed(
        &self,
        light: &LightBlock,
    ) -> Result<(Block, Option<HomeSigner>), LightBlockError> {
        self.0.finalized_block_signed(light)
    }
    fn home_terms(&self) -> Option<vera_domain::HomeTerms> {
        Some(self.1.clone())
    }
}

#[test]
fn term_zero_requires_the_home_creator() {
    let client = VeraClient::new("http://127.0.0.1:1");
    let creator = device(1);
    let terms = vera_domain::HomeTerms::new(creator.clone());
    let wrong = KnownHome(SignedBy(Some(device(2))), terms.clone());
    let right = KnownHome(SignedBy(Some(creator)), terms);
    assert!(matches!(
        client.verify_signed_revision(&revision(0), &wrong),
        Err(ClientError::Finalization(LightBlockError::NotTermHolder {
            term: 0
        }))
    ));
    assert!(client.verify_signed_revision(&revision(0), &right).is_ok());
}

#[test]
fn supplied_terms_cannot_override_a_held_change() {
    let client = VeraClient::new("http://127.0.0.1:1");
    let held = change(3, &device(1));
    client.hold_term(held);
    let mut other_cut = held;
    other_cut.cut.block = B256::repeat_byte(9);
    for (offered, signer) in [(other_cut, device(1)), (change(3, &device(2)), device(2))] {
        let trust = KnownHome(
            SignedBy(Some(signer)),
            vera_domain::HomeTerms::unknown().holding(offered),
        );
        assert!(matches!(
            client.verify_signed_revision(&revision(3), &trust),
            Err(ClientError::Finalization(
                LightBlockError::ConflictingHomeTerm { term: 3 }
            ))
        ));
    }
}

#[test]
fn supplied_successor_must_extend_the_same_home_history() {
    let client = VeraClient::new("http://127.0.0.1:1");
    client.hold_term(change(1, &device(1)));
    let mut earlier = change(2, &device(2));
    earlier.cut.height -= 1;
    let mut other_home = change(2, &device(2));
    other_home.genesis_id = B256::repeat_byte(8);
    for offered in [earlier, other_home] {
        let trust = KnownHome(
            SignedBy(Some(device(2))),
            vera_domain::HomeTerms::unknown().holding(offered),
        );
        assert!(matches!(
            client.verify_signed_revision(&revision(2), &trust),
            Err(ClientError::Finalization(
                LightBlockError::ConflictingHomeTerm { term: 2 }
            ))
        ));
    }
}
