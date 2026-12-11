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
fn a_revision_of_the_held_term_must_be_signed_by_its_holder() {
    let (holder, other) = (device(1), device(2));
    let client = VeraClient::new("http://127.0.0.1:1");
    let signed_by_other = SignedBy(Some(other.clone()));

    // Without a held term, any listed device is named and accepted.
    let (_, signer) = client
        .verify_signed_revision(&revision(3), &signed_by_other)
        .unwrap();
    assert_eq!(signer.unwrap().device, other);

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

    // Another term is judged by the caller against its own certificate.
    let (_, signer) = client
        .verify_signed_revision(&revision(2), &signed_by_other)
        .unwrap();
    assert_eq!(
        signer.unwrap(),
        HomeSigner {
            device: other,
            term: 2,
            height: 12,
        }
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
    client.hold_term(change(4, &device(2)));
    assert_eq!(client.held_term(), Some(change(4, &device(2))));
}
