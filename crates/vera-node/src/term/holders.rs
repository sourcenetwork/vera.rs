//! Which device holds each term a home's node knows the holder of.

use commonware_codec::{Copying, DecodeExt as _};
use vera_domain::PublicKey;

use super::Authorization;

/// The holders of term 0 and of the newest term this node accepted, and,
/// while it takes over, of the term it held its certificate for before.
///
/// Term 0 is the creator's, the registry's only validator. A later term is
/// the holder its certificate names. The holder of any other term between
/// them is not kept: the node replaced that certificate.
#[derive(Clone, Debug)]
pub(crate) struct TermHolders {
    creator: PublicKey,
    deciding: Option<(u64, PublicKey)>,
    earlier: Option<(u64, PublicKey)>,
}

impl TermHolders {
    pub(crate) fn new(
        creator: PublicKey,
        deciding: Option<&Authorization>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            creator,
            deciding: deciding.map(holder_of).transpose()?,
            earlier: None,
        })
    }

    /// The holders `record` names: the deciding certificate's and, while a
    /// takeover is staged, the certificate's it replaces.
    pub(crate) fn of_record(
        creator: PublicKey,
        record: &super::TermRecord,
    ) -> anyhow::Result<Self> {
        let earlier = record
            .taking_over
            .as_ref()
            .and(record.certificate.as_ref())
            .map(holder_of)
            .transpose()?;
        Ok(Self {
            earlier,
            ..Self::new(creator, record.deciding())?
        })
    }

    #[cfg(test)]
    pub(crate) const fn of_parts(creator: PublicKey, deciding: Option<(u64, PublicKey)>) -> Self {
        Self {
            creator,
            deciding,
            earlier: None,
        }
    }

    /// The device holding the newest term this node knows.
    pub(crate) fn current(&self) -> &PublicKey {
        self.deciding
            .as_ref()
            .map_or(&self.creator, |(_, holder)| holder)
    }

    /// The device holding `term`, when this node knows it.
    pub(crate) fn of(&self, term: u64) -> Option<&PublicKey> {
        [&self.deciding, &self.earlier]
            .into_iter()
            .flatten()
            .find(|(held, _)| *held == term)
            .map(|(_, holder)| holder)
            .or_else(|| (term == 0).then_some(&self.creator))
    }
}

impl TermHolders {
    /// The refusal of a finalization of the block at `height` that `signer`
    /// gave, when this node knows the holder of its term and it is another.
    #[cfg(feature = "post-quantum")]
    pub(crate) fn refusal(
        &self,
        height: u64,
        signer: &vera_domain::HomeSigner,
    ) -> Option<super::TermRefusal> {
        let holder = self.of(signer.term)?;
        signer
            .check_holder(holder)
            .is_err()
            .then(|| super::TermRefusal::NotTermHolder {
                height,
                term: signer.term,
                signer: Box::new(signer.device.clone()),
            })
    }
}

fn holder_of(authorization: &Authorization) -> anyhow::Result<(u64, PublicKey)> {
    let change = authorization.change();
    holder_key(&change.holder).map(|holder| (change.term, holder))
}

fn holder_key(holder: &alloy_primitives::B256) -> anyhow::Result<PublicKey> {
    PublicKey::decode(Copying(holder.as_slice()))
        .map_err(|_| anyhow::anyhow!("the stored term names an invalid holder key"))
}

#[cfg(test)]
mod tests {
    use commonware_cryptography::{Signer as _, ed25519::PrivateKey};

    use super::*;

    fn key(seed: u64) -> PublicKey {
        PrivateKey::from_seed(seed).public_key()
    }

    #[test]
    fn a_node_knows_the_creator_and_the_holder_of_its_newest_term() {
        let creator = key(1);
        let holder = key(2);
        let holders = TermHolders::of_parts(creator.clone(), Some((3, holder.clone())));
        assert_eq!(holders.of(0), Some(&creator));
        assert_eq!(holders.of(3), Some(&holder));
        assert_eq!(holders.of(2), None);
        assert_eq!(holders.of(4), None);
        assert_eq!(holders.current(), &holder);
        let fresh = TermHolders::of_parts(creator.clone(), None);
        assert_eq!(fresh.of(0), Some(&creator));
        assert_eq!(fresh.of(1), None);
        assert_eq!(fresh.current(), &creator);
    }

    #[test]
    fn a_takeover_keeps_the_holder_of_the_term_it_replaces() {
        let (creator, phone) = (key(1), key(2));
        let holders = TermHolders {
            earlier: Some((1, phone.clone())),
            ..TermHolders::of_parts(creator.clone(), Some((2, creator.clone())))
        };
        assert_eq!(holders.of(1), Some(&phone));
        assert_eq!(holders.of(2), Some(&creator));
        assert_eq!(holders.of(0), Some(&creator));
        assert_eq!(holders.current(), &creator);
    }

    #[cfg(feature = "post-quantum")]
    #[test]
    fn a_signature_by_a_device_not_holding_the_blocks_term_is_refused() {
        let creator = key(1);
        let holder = key(2);
        let deposed = key(3);
        let holders = TermHolders::of_parts(creator.clone(), Some((3, holder.clone())));
        let signed = |device: &PublicKey, term| vera_domain::HomeSigner {
            device: device.clone(),
            term,
        };
        assert!(holders.refusal(10, &signed(&holder, 3)).is_none());
        assert!(holders.refusal(4, &signed(&creator, 0)).is_none());
        assert!(
            holders.refusal(7, &signed(&deposed, 2)).is_none(),
            "the holder of a replaced term is not kept, so its blocks stand"
        );
        assert!(holders.refusal(20, &signed(&deposed, 4)).is_none());
        match holders.refusal(11, &signed(&deposed, 3)) {
            Some(super::super::TermRefusal::NotTermHolder {
                height: 11,
                term: 3,
                signer,
            }) => assert_eq!(*signer, deposed),
            other => panic!("expected the deposed signer to be refused, got {other:?}"),
        }
        assert!(matches!(
            holders.refusal(1, &signed(&holder, 0)),
            Some(super::super::TermRefusal::NotTermHolder { term: 0, .. })
        ));
    }
}
