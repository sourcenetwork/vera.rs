//! A measurement-only signed batch: one BLS and one ML-DSA-65 signature over
//! an ordered Merkle root of one signer's native commands. Not a wire format.

use commonware_cryptography::{Hasher as _, Sha256};
use rand10::rngs::StdRng;
use vera_crypto::{bls, mldsa65};
use vera_domain::NativeTx;

pub(super) type Hash = [u8; 32];

const DOMAIN: &[u8] = b"vera/native-command-batch-measurement/v1\0";
const TAG: u8 = 0xb7;
pub(super) const MAX_COMMANDS: usize = 32;

/// The signed header and its two signatures.
pub(super) struct Batch {
    header: Header,
    bls_signature: Vec<u8>,
    mldsa_signature: Box<[u8; mldsa65::SIGNATURE_BYTES]>,
}

#[derive(Clone, Copy)]
struct Header {
    genesis_id: Hash,
    generation: u64,
    signer: [u8; 48],
    chain_id: u64,
    expires_ms: u64,
    count: u8,
    root: Hash,
}

impl Header {
    fn message(&self) -> Vec<u8> {
        let mut bytes = DOMAIN.to_vec();
        bytes.extend_from_slice(&self.genesis_id);
        bytes.extend_from_slice(&self.generation.to_be_bytes());
        bytes.extend_from_slice(&self.signer);
        bytes.extend_from_slice(&self.chain_id.to_be_bytes());
        bytes.extend_from_slice(&self.expires_ms.to_be_bytes());
        bytes.push(self.count);
        bytes.extend_from_slice(&self.root);
        bytes
    }
}

/// The keys and deployment binding one signer uses for batches.
pub(super) struct Signer<'a> {
    pub(super) genesis_id: Hash,
    pub(super) generation: u64,
    pub(super) bls: &'a ark_bls12_381::Fr,
    pub(super) mldsa: &'a mldsa65::SigningKey,
}

/// What a verifier holds from the certified command-key binding.
pub(super) struct Binding<'a> {
    pub(super) genesis_id: Hash,
    pub(super) generation: u64,
    pub(super) mldsa: &'a [u8; mldsa65::PUBLIC_KEY_BYTES],
}

impl Batch {
    pub(super) fn sign(
        signer: &Signer<'_>,
        expires_ms: u64,
        commands: &[&NativeTx],
        rng: &mut StdRng,
    ) -> Option<(Self, Tree)> {
        let first = commands.first()?;
        let tree = Tree::new(first.bls_pubkey.0, first.chain_id, commands)?;
        let header = Header {
            genesis_id: signer.genesis_id,
            generation: signer.generation,
            signer: first.bls_pubkey.0,
            chain_id: first.chain_id,
            expires_ms,
            count: commands.len().try_into().ok()?,
            root: tree.root(),
        };
        let message = header.message();
        let bls_signature = bls::sign(signer.bls, &message).ok()?;
        let mldsa_signature = Box::new(signer.mldsa.sign(&message, rng).ok()?);
        Some((
            Self {
                header,
                bls_signature,
                mldsa_signature,
            },
            tree,
        ))
    }

    /// Verify the whole batch as a validator receiving it would.
    pub(super) fn verify(
        &self,
        binding: &Binding<'_>,
        now_ms: u64,
        commands: &[&NativeTx],
    ) -> bool {
        self.verify_header(binding, now_ms)
            && commands.len() == usize::from(self.header.count)
            && Tree::new(self.header.signer, self.header.chain_id, commands)
                .is_some_and(|tree| tree.root() == self.header.root)
    }

    /// Verify one command's inclusion as an outside verifier holding only it.
    pub(super) fn verify_command(
        &self,
        binding: &Binding<'_>,
        now_ms: u64,
        command: &NativeTx,
        position: usize,
        siblings: &[Hash],
    ) -> bool {
        let count = usize::from(self.header.count);
        if command.bls_pubkey.0 != self.header.signer
            || command.chain_id != self.header.chain_id
            || position >= count
            || siblings.len() != depth(count)
            || !self.verify_header(binding, now_ms)
        {
            return false;
        }
        let mut index = position;
        let mut current = leaf(index, command);
        for sibling in siblings {
            current = if index.is_multiple_of(2) {
                node(&current, sibling)
            } else {
                node(sibling, &current)
            };
            index /= 2;
        }
        current == self.header.root
    }

    fn verify_header(&self, binding: &Binding<'_>, now_ms: u64) -> bool {
        let header = &self.header;
        if header.genesis_id != binding.genesis_id
            || header.generation != binding.generation
            || now_ms >= header.expires_ms
            || !(1..=MAX_COMMANDS).contains(&usize::from(header.count))
        {
            return false;
        }
        let message = header.message();
        bls::verify_and_identify(&header.signer, &message, &self.bls_signature).is_ok()
            && mldsa65::verify(binding.mldsa, &message, &self.mldsa_signature).is_ok()
    }

    /// The batch as a block or a peer would carry it: the header fields that are
    /// not implied by the deployment, both signatures, then each command without
    /// its own BLS signature.
    pub(super) fn encode(&self, commands: &[&NativeTx]) -> Vec<u8> {
        let mut bytes = self.encode_header();
        for command in commands {
            let data = command.signing_data();
            bytes.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
            bytes.extend_from_slice(&data);
        }
        bytes
    }

    /// What an outside verifier needs for one command, given the certified key.
    pub(super) fn encode_proof(
        &self,
        command: &NativeTx,
        position: usize,
        siblings: &[Hash],
    ) -> Vec<u8> {
        let mut bytes = self.encode_header();
        bytes.push(u8::try_from(position).unwrap());
        bytes.extend_from_slice(&command.signing_data());
        for sibling in siblings {
            bytes.extend_from_slice(sibling);
        }
        bytes
    }

    fn encode_header(&self) -> Vec<u8> {
        let header = &self.header;
        let mut bytes = vec![TAG];
        bytes.extend_from_slice(&header.generation.to_be_bytes());
        bytes.extend_from_slice(&header.expires_ms.to_be_bytes());
        bytes.push(header.count);
        bytes.extend_from_slice(&header.signer);
        bytes.extend_from_slice(&self.bls_signature);
        bytes.extend_from_slice(self.mldsa_signature.as_slice());
        bytes
    }

    #[cfg(test)]
    pub(super) fn corrupt_mldsa(&mut self) {
        self.mldsa_signature[0] ^= 1;
    }
}

/// An ordered binary Merkle tree whose leaves bind position and signing data.
pub(super) struct Tree {
    nodes: Vec<Hash>,
    width: usize,
}

impl Tree {
    fn new(signer: [u8; 48], chain_id: u64, commands: &[&NativeTx]) -> Option<Self> {
        if !(1..=MAX_COMMANDS).contains(&commands.len())
            || commands
                .iter()
                .any(|command| command.bls_pubkey.0 != signer || command.chain_id != chain_id)
            || commands
                .windows(2)
                .any(|pair| pair[0].nonce >= pair[1].nonce)
        {
            return None;
        }
        let width = commands.len().next_power_of_two();
        let mut nodes = vec![empty(); width * 2];
        for (index, command) in commands.iter().enumerate() {
            nodes[width + index] = leaf(index, command);
        }
        for index in (1..width).rev() {
            nodes[index] = node(&nodes[index * 2], &nodes[index * 2 + 1]);
        }
        Some(Self { nodes, width })
    }

    fn root(&self) -> Hash {
        self.nodes[1]
    }

    pub(super) fn proof(&self, position: usize) -> Vec<Hash> {
        let mut index = self.width + position;
        let mut siblings = Vec::new();
        while index > 1 {
            siblings.push(self.nodes[index ^ 1]);
            index /= 2;
        }
        siblings
    }
}

const fn depth(count: usize) -> usize {
    count.next_power_of_two().trailing_zeros() as usize
}

fn leaf(position: usize, command: &NativeTx) -> Hash {
    hash(&[&[0, position as u8], &command.signing_data()])
}

fn node(left: &Hash, right: &Hash) -> Hash {
    hash(&[&[1], left, right])
}

fn empty() -> Hash {
    hash(&[&[2]])
}

fn hash(parts: &[&[u8]]) -> Hash {
    Sha256::hash(parts).0
}

#[cfg(test)]
#[path = "batch_tests.rs"]
mod tests;
