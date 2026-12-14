//! Challenge responses for an independently finalized head. These signatures
//! cannot certify a block or authorize a committee transition.

use alloy_primitives::{B256, Keccak256};
use commonware_utils::{Faults as _, N3f1};
use vera_crypto::mldsa65::{SIGNATURE_BYTES, verify};

use crate::{BlockId, CommitteeScheme, Mldsa65EpochTrust, PublicKey};

/// The caller supplies the head from verified finality and a fresh random nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadChallenge {
    /// Identifier committing to the full finalized block, including height and term.
    pub block: BlockId,
    /// Single-use challenge generated before contacting any voter.
    pub nonce: B256,
}

/// A reply occupies exactly one slot in the authenticated committee.
#[derive(Debug)]
pub struct HeadWitness {
    /// Zero-based position in the checkpoint's ordered voter list.
    pub voter: u32,
    /// Raw ML-DSA-65 signature over the challenge digest.
    pub signature: Box<[u8; SIGNATURE_BYTES]>,
}

/// Why the supplied responses cannot refresh a verified head.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum WitnessError {
    /// Home deployments require the independently certified current holder.
    #[error("unexpected holder for this committee")]
    Holder,
    /// Too few, too many or repeated signers.
    #[error("expected a quorum of distinct voters")]
    Quorum,
    /// An unknown signer or signature over a different challenge.
    #[error("invalid head witness")]
    Invalid,
}

impl HeadChallenge {
    /// The checkpoint commitment includes the deployment, epoch, scheme and voter keys.
    #[must_use]
    pub fn digest(self, commitment: B256) -> B256 {
        let mut h = Keccak256::new();
        h.update(b"vera/head-witness/v1");
        h.update(commitment);
        h.update(self.block.0);
        h.update(self.nonce);
        h.finalize()
    }

    /// Collect valid responses in any order. A duplicate cannot count twice.
    pub fn quorum<'a>(
        self,
        epoch: &'a Mldsa65EpochTrust,
        holder: Option<&'a PublicKey>,
    ) -> Result<HeadQuorum<'a>, WitnessError> {
        let checkpoint = epoch.checkpoint();
        let required = match (checkpoint.scheme, holder) {
            (CommitteeScheme::MlDsa65, None) => N3f1::quorum(checkpoint.validators.len()) as usize,
            (CommitteeScheme::HomeMlDsa65, Some(_)) => 1,
            _ => return Err(WitnessError::Holder),
        };
        Ok(HeadQuorum {
            epoch,
            holder,
            required,
            message: self.digest(checkpoint.commitment()),
            seen: Default::default(),
        })
    }
}

/// A single challenge and the distinct, verified responses received so far.
#[derive(Debug)]
pub struct HeadQuorum<'a> {
    epoch: &'a Mldsa65EpochTrust,
    holder: Option<&'a PublicKey>,
    message: B256,
    required: usize,
    seen: std::collections::BTreeSet<u32>,
}

impl HeadQuorum<'_> {
    /// Count one response. Returns true once enough distinct voters have signed.
    pub fn add(&mut self, reply: &HeadWitness) -> Result<bool, WitnessError> {
        if self.seen.contains(&reply.voter) {
            return Err(WitnessError::Quorum);
        }
        let (identity, key) = self
            .epoch
            .checkpoint()
            .validators
            .get(reply.voter as usize)
            .ok_or(WitnessError::Invalid)?;
        if self.holder.is_some_and(|expected| identity != expected) {
            return Err(WitnessError::Holder);
        }
        verify(key, self.message.as_slice(), &reply.signature)
            .map_err(|_| WitnessError::Invalid)?;
        self.seen.insert(reply.voter);
        Ok(self.seen.len() >= self.required)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mldsa65Checkpoint;
    use commonware_cryptography::{Signer as _, ed25519};
    use rand10::{SeedableRng as _, rngs::StdRng};
    use vera_crypto::mldsa65::SigningKey;

    impl HeadChallenge {
        fn verify(
            self,
            epoch: &Mldsa65EpochTrust,
            holder: Option<&PublicKey>,
            votes: &[HeadWitness],
        ) -> Result<(), WitnessError> {
            let mut quorum = self.quorum(epoch, holder)?;
            for vote in votes {
                if quorum.add(vote)? {
                    return Ok(());
                }
            }
            Err(WitnessError::Quorum)
        }
    }

    fn fixture(scheme: CommitteeScheme) -> (Mldsa65EpochTrust, HeadChallenge, Vec<HeadWitness>) {
        let mut ids = (0..4)
            .map(|i| ed25519::PrivateKey::from_seed(i).public_key())
            .collect::<Vec<_>>();
        ids.sort();
        let keys = (0..4)
            .map(|i| SigningKey::from_seed(&[i; 32]))
            .collect::<Vec<_>>();
        let checkpoint = Mldsa65Checkpoint {
            genesis: BlockId(B256::repeat_byte(1)),
            epoch: 2,
            scheme,
            validators: ids
                .into_iter()
                .zip(keys.iter().map(SigningKey::public_key))
                .collect(),
        };
        let challenge = HeadChallenge {
            block: BlockId(B256::repeat_byte(2)),
            nonce: B256::repeat_byte(3),
        };
        let commitment = checkpoint.commitment();
        let mut rng = StdRng::seed_from_u64(9);
        let replies = keys
            .iter()
            .enumerate()
            .map(|(i, key)| HeadWitness {
                voter: i as u32,
                signature: Box::new(
                    key.sign(challenge.digest(commitment).as_slice(), &mut rng)
                        .unwrap(),
                ),
            })
            .collect();
        (
            Mldsa65EpochTrust::new(commitment, checkpoint).unwrap(),
            challenge,
            replies,
        )
    }

    #[test]
    fn quorum_binds_challenge_head_and_epoch() {
        let (epoch, challenge, mut replies) = fixture(CommitteeScheme::MlDsa65);
        let quorum = &replies[..3];
        challenge.verify(&epoch, None, quorum).unwrap();
        assert_eq!(
            challenge.verify(&epoch, None, &quorum[..2]),
            Err(WitnessError::Quorum)
        );
        for other in [
            HeadChallenge {
                nonce: B256::ZERO,
                ..challenge
            },
            HeadChallenge {
                block: BlockId(B256::ZERO),
                ..challenge
            },
        ] {
            assert_eq!(
                other.verify(&epoch, None, quorum),
                Err(WitnessError::Invalid)
            );
        }
        let mut next = epoch.checkpoint().clone();
        next.epoch += 1;
        let next = Mldsa65EpochTrust::new(next.commitment(), next).unwrap();
        assert_eq!(
            challenge.verify(&next, None, quorum),
            Err(WitnessError::Invalid)
        );
        replies[2].voter = 1;
        assert_eq!(
            challenge.verify(&epoch, None, &replies[..3]),
            Err(WitnessError::Quorum)
        );
        replies[2].voter = 3;
        assert_eq!(
            challenge.verify(&epoch, None, &replies[..3]),
            Err(WitnessError::Invalid)
        );
    }

    #[test]
    fn listed_backup_cannot_refresh_a_home() {
        let (epoch, challenge, replies) = fixture(CommitteeScheme::HomeMlDsa65);
        let holder = Some(&epoch.checkpoint().validators[1].0);
        challenge.verify(&epoch, holder, &replies[1..2]).unwrap();
        assert_eq!(
            challenge.verify(&epoch, holder, &replies[..1]),
            Err(WitnessError::Holder)
        );
        assert_eq!(
            challenge.verify(&epoch, None, &replies[..1]),
            Err(WitnessError::Holder)
        );
    }
}
