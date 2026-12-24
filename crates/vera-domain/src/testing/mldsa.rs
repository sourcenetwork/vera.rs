//! A deployment that finalizes blocks with ML-DSA-65 keys, as a home or a committee.

use alloy_primitives::{B256, Bytes};
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_consensus::{
    simplex::{scheme::Namespace, types::Proposal},
    types::{Epoch, Round, View},
};
use commonware_cryptography::{Digestible as _, certificate::Signers};
use commonware_utils::{Faults as _, N3f1, Participant, union_unique};
use rand10::{SeedableRng as _, rngs::StdRng};
use vera_crypto::mldsa65::SigningKey;

use crate::{
    Block, BlockId, CommitteeScheme, ConsensusContext, ConsensusDigest, FinalizedArtifacts,
    LightBlock, Mldsa65Checkpoint, PublicKey,
};

/// Members of an ML-DSA-65 deployment: Ed25519 identities (a home's device
/// transport keys) with their voter keys, and the epoch length.
#[allow(missing_debug_implementations)]
pub struct MldsaTestDeployment {
    genesis: BlockId,
    scheme: CommitteeScheme,
    epoch_length: u64,
    members: Vec<(PublicKey, SigningKey)>,
}

impl MldsaTestDeployment {
    /// A deployment of `genesis` whose members are `(identity, voter seed)`
    /// pairs; identities are raw Ed25519 public keys.
    #[must_use]
    pub fn new(
        genesis: B256,
        scheme: CommitteeScheme,
        epoch_length: u64,
        members: &[([u8; 32], [u8; 32])],
    ) -> Self {
        let mut deployment = Self {
            genesis: BlockId(genesis),
            scheme,
            epoch_length,
            members: Vec::new(),
        };
        for (identity, seed) in members {
            deployment.admit(*identity, *seed);
        }
        deployment
    }

    /// Add a member, which counts in the committees of later checkpoints.
    pub fn admit(&mut self, identity: [u8; 32], seed: [u8; 32]) {
        self.members.push((
            PublicKey::decode(commonware_codec::Copying(&identity[..]))
                .expect("valid Ed25519 identity"),
            SigningKey::from_seed(&seed),
        ));
        self.members.sort_by(|left, right| left.0.cmp(&right.0));
    }

    /// The deployment's genesis identifier.
    #[must_use]
    pub const fn genesis(&self) -> BlockId {
        self.genesis
    }

    /// The committee of `epoch`: every member, in identity order.
    #[must_use]
    pub fn checkpoint(&self, epoch: u64) -> Mldsa65Checkpoint {
        Mldsa65Checkpoint {
            genesis: self.genesis,
            epoch,
            scheme: self.scheme,
            validators: self
                .members
                .iter()
                .map(|(identity, key)| (identity.clone(), key.public_key()))
                .collect(),
        }
    }

    /// Index in the committee of the member with `identity`.
    #[must_use]
    pub fn index_of(&self, identity: &[u8; 32]) -> usize {
        self.members
            .iter()
            .position(|(member, _)| member.as_ref() == identity)
            .expect("a member")
    }

    /// A native block at `height` on `parent`, in the epoch of its height.
    #[must_use]
    pub fn block(&self, height: u64, parent: B256, term: u64, module_state_root: B256) -> Block {
        Block {
            context: ConsensusContext {
                round: Round::new(
                    Epoch::new(height / self.epoch_length),
                    View::new(height + 1),
                ),
                leader: self.members[0].0.clone(),
                parent: (View::new(height), ConsensusDigest::from([0x44; 32])),
            },
            parent: BlockId(parent),
            height,
            ancestry: super::ancestry(height),
            timestamp: 1_700_000_000 + height,
            term,
            module_state_root,
            txs: vec![crate::Tx::new(Bytes::from_static(b"test"))],
            payload: None,
            native_targets: Default::default(),
            receipt_commitment: B256::repeat_byte(9),
        }
    }

    /// A native block extending `parent`, committing to its ancestors.
    #[must_use]
    pub fn child(&self, parent: &Block, term: u64, module_state_root: B256) -> Block {
        let mut block = self.block(parent.height + 1, parent.id().0, term, module_state_root);
        block.ancestry = parent
            .ancestry
            .extended(parent.height, &parent.id())
            .expect("the parent's ancestry fits its height");
        block
    }

    /// The blocks at heights `0..=length` of one history in `term`, told
    /// apart from another history by `root`.
    #[must_use]
    pub fn chain(&self, length: u64, term: u64, root: u8) -> Vec<Block> {
        let mut blocks = vec![self.block(0, B256::ZERO, term, B256::ZERO)];
        for _ in 0..length {
            let next = self.child(&blocks[blocks.len() - 1], term, B256::repeat_byte(root));
            blocks.push(next);
        }
        blocks
    }

    /// Finalize `block` under the current members: a home's certificate
    /// signed by the member at `signer`, or a committee's by a quorum.
    #[must_use]
    pub fn finalize(&self, block: &Block, signer: usize) -> FinalizedArtifacts {
        match self.scheme {
            CommitteeScheme::HomeMlDsa65 => {
                let index = u8::try_from(signer).expect("a home lists at most 16 keys");
                self.finalize_as(block, index, &self.members[signer].1)
            }
            CommitteeScheme::MlDsa65 => {
                let proposal = proposal(block);
                let message = self.message(&proposal);
                let count = u32::try_from(self.members.len()).unwrap();
                let quorum = N3f1::quorum(std::num::NonZeroU32::new(count).unwrap()) as usize;
                let signers = Signers::new(count, (0..quorum).map(Participant::from_usize))
                    .expect("signers in range");
                let mut rng = StdRng::seed_from_u64(block.height);
                let signatures: Vec<_> = self.members[..quorum]
                    .iter()
                    .map(|(_, key)| key.sign(&message, &mut rng).expect("sign"))
                    .collect();
                let mut finalization = proposal.encode().to_vec();
                finalization.extend_from_slice(&signers.encode());
                finalization.extend_from_slice(&signatures.encode());
                artifacts(block, finalization)
            }
        }
    }

    /// A home certificate of `block` naming key index `index`, signed by `key`.
    #[must_use]
    pub fn finalize_as(&self, block: &Block, index: u8, key: &SigningKey) -> FinalizedArtifacts {
        let proposal = proposal(block);
        let message = self.message(&proposal);
        let signature = key
            .sign(&message, &mut StdRng::seed_from_u64(block.height))
            .expect("sign");
        let mut finalization = proposal.encode().to_vec();
        finalization.push(index);
        finalization.extend_from_slice(&signature);
        artifacts(block, finalization)
    }

    /// The light block of [`Self::finalize`].
    #[must_use]
    pub fn light_block(&self, block: &Block, signer: usize) -> LightBlock {
        light(block, &self.finalize(block, signer))
    }

    fn message(&self, proposal: &Proposal<ConsensusDigest>) -> Vec<u8> {
        let namespace = Namespace::new(&self.checkpoint(0).simplex_namespace());
        union_unique(&namespace.finalize, &proposal.encode())
    }
}

/// The light block carrying `artifacts` of `block`.
#[must_use]
pub fn light(block: &Block, artifacts: &FinalizedArtifacts) -> LightBlock {
    LightBlock::from_parts(block, &artifacts.finalization, &artifacts.epoch_material)
}

fn proposal(block: &Block) -> Proposal<ConsensusDigest> {
    Proposal::new(block.context.round, block.context.parent.0, block.digest())
}

fn artifacts(block: &Block, finalization: Vec<u8>) -> FinalizedArtifacts {
    FinalizedArtifacts {
        block: block.encode().to_vec(),
        descendants: Vec::new(),
        finalization,
        epoch_material: Vec::new(),
    }
}
