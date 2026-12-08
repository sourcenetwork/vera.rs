//! The certificate scheme of a home: one voter, signed by any listed device key.
//!
//! A single-validator deployment ("home") runs Simplex with one participant,
//! the device that holds the term, and a quorum of one. Each listed device
//! has its own ML-DSA-65 voter key, and the epoch's committee lists them all.
//! A signature carries the index of its key in that list, so it verifies
//! against the one key it names and is attributable to that device.
//!
//! A scheme built for a node that knows the term's holder accepts only the
//! holder's key, and none when the epoch's committee does not list the
//! holder; every scheme refuses a device whose removal the node has
//! executed.

use std::{collections::BTreeSet, sync::Arc};

use bytes::BufMut;
use commonware_codec::{Buf, Error as CodecError, FixedSize, Read, ReadExt as _, Write};
use commonware_consensus::simplex::{
    scheme::{Namespace, either},
    types::Subject,
};
use commonware_cryptography::{
    Digest, Signer as _, Verifier as _,
    certificate::{
        self, AssemblyError, Attestation, Membership, Subject as _, Verification, Verifier,
    },
    ml_dsa,
};
use commonware_parallel::Strategy;
use commonware_utils::{N3f1, Participant, iter::NonEmpty, ordered::Set};
use parking_lot::RwLock;
use rand_core10::CryptoRng;
use vera_domain::PublicKey;

pub(crate) type VoterKey = ml_dsa::PublicKey<ml_dsa::MlDsa65>;
pub(crate) type VoterSigningKey = ml_dsa::PrivateKey<ml_dsa::MlDsa65>;
type VoterSignature = ml_dsa::Signature<ml_dsa::MlDsa65>;

/// One device key's signature and the key's index in the epoch's committee.
///
/// It is both a vote and a certificate: a home's quorum is one signature.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct HomeSignature {
    pub(crate) device: u8,
    pub(crate) signature: VoterSignature,
}

impl Write for HomeSignature {
    fn write(&self, writer: &mut impl BufMut) {
        self.device.write(writer);
        self.signature.write(writer);
    }
}

impl FixedSize for HomeSignature {
    const SIZE: usize = u8::SIZE + VoterSignature::SIZE;
}

impl Read for HomeSignature {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            device: u8::read(reader)?,
            signature: VoterSignature::read(reader)?,
        })
    }
}

/// Devices whose removal this node has executed. Their keys sign nothing it accepts.
#[derive(Clone, Debug, Default)]
pub(crate) struct RemovedDevices(Arc<RwLock<BTreeSet<PublicKey>>>);

impl RemovedDevices {
    pub(crate) fn remove(&self, device: PublicKey) {
        self.0.write().insert(device);
    }

    pub(crate) fn contains(&self, device: &PublicKey) -> bool {
        self.0.read().contains(device)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum HomeSchemeError {
    #[error("a home committee lists between one and {max} device keys", max = u8::MAX)]
    CommitteeSize,
    #[error("the term's holder is not listed in the home committee")]
    HolderNotListed,
    #[error("this device's voter key is not the key the home committee lists for it")]
    WrongKey,
}

/// Whose signatures a home epoch's scheme accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Accepts {
    /// Any listed device: the node knows no holder for the epoch's blocks.
    Listed,
    /// The device at this index alone: the holder of the term.
    Holder(u8),
    /// No device: the term's holder is not listed in the epoch's committee.
    Nobody,
}

/// A home epoch's scheme on one node.
#[derive(Clone, Debug)]
pub(crate) struct HomeScheme {
    namespace: Namespace,
    voters: Arc<[(PublicKey, VoterKey)]>,
    participants: Set<PublicKey>,
    accepts: Accepts,
    signer: Option<(u8, VoterSigningKey)>,
    removed: RemovedDevices,
    floor: Option<bytes::Bytes>,
}

impl HomeScheme {
    /// Verify signatures by any listed key: a node that does not hold the term.
    ///
    /// `leader` names the one participant: the holder of the newest term the
    /// node knows, or the committee's first device.
    pub(crate) fn verifier(
        namespace: &[u8],
        voters: Arc<[(PublicKey, VoterKey)]>,
        leader: Option<&PublicKey>,
        removed: RemovedDevices,
    ) -> Result<Self, HomeSchemeError> {
        if voters.is_empty() || voters.len() > usize::from(u8::MAX) {
            return Err(HomeSchemeError::CommitteeSize);
        }
        let leader = leader.unwrap_or(&voters[0].0).clone();
        Ok(Self {
            namespace: Namespace::new(namespace),
            voters,
            participants: Set::from_iter_dedup([leader]),
            accepts: Accepts::Listed,
            signer: None,
            removed,
            floor: None,
        })
    }

    /// Accept only `holder`'s key: a node that knows who holds the term.
    pub(crate) fn holder(
        namespace: &[u8],
        voters: Arc<[(PublicKey, VoterKey)]>,
        holder: &PublicKey,
        removed: RemovedDevices,
    ) -> Result<Self, HomeSchemeError> {
        let mut scheme = Self::verifier(namespace, voters, Some(holder), removed)?;
        scheme.accepts = Accepts::Holder(scheme.index_of(holder)?);
        Ok(scheme)
    }

    /// Accept no device's key: the node knows the term's holder, and the
    /// epoch's committee does not list it. Only the finalization of the
    /// floor the node starts on verifies ([`Self::with_floor`]).
    pub(crate) fn closed(
        namespace: &[u8],
        voters: Arc<[(PublicKey, VoterKey)]>,
        removed: RemovedDevices,
    ) -> Result<Self, HomeSchemeError> {
        let mut scheme = Self::verifier(namespace, voters, None, removed)?;
        scheme.accepts = Accepts::Nobody;
        Ok(scheme)
    }

    /// Sign as the holder `identity` with its own voter key.
    pub(crate) fn signer(
        namespace: &[u8],
        voters: Arc<[(PublicKey, VoterKey)]>,
        identity: &PublicKey,
        key: VoterSigningKey,
        removed: RemovedDevices,
    ) -> Result<Self, HomeSchemeError> {
        let mut scheme = Self::holder(namespace, voters, identity, removed)?;
        let index = scheme.index_of(identity)?;
        if scheme.voters[usize::from(index)].1 != key.public_key() {
            return Err(HomeSchemeError::WrongKey);
        }
        scheme.signer = Some((index, key));
        Ok(scheme)
    }

    /// Also accept the finalization of `proposal`, the encoded block the
    /// node starts consensus on, by any listed key: an earlier term's holder
    /// may have signed it.
    pub(crate) fn with_floor(mut self, proposal: Option<bytes::Bytes>) -> Self {
        self.floor = proposal;
        self
    }

    fn index_of(&self, identity: &PublicKey) -> Result<u8, HomeSchemeError> {
        self.voters
            .iter()
            .position(|(listed, _)| listed == identity)
            .and_then(|index| u8::try_from(index).ok())
            .ok_or(HomeSchemeError::HolderNotListed)
    }

    /// The device a signature names, when its index is listed.
    #[cfg(test)]
    pub(crate) fn device(&self, signature: &HomeSignature) -> Option<&PublicKey> {
        self.voters
            .get(usize::from(signature.device))
            .map(|(identity, _)| identity)
    }

    fn verify_signature<D: Digest>(&self, subject: Subject<'_, D>, signed: &HomeSignature) -> bool {
        let Some((identity, key)) = self.voters.get(usize::from(signed.device)) else {
            return false;
        };
        if self.removed.contains(identity) {
            return false;
        }
        let unheld = match self.accepts {
            Accepts::Listed => false,
            Accepts::Holder(holder) => holder != signed.device,
            Accepts::Nobody => true,
        };
        if unheld
            && !(matches!(subject, Subject::Finalize { .. })
                && self
                    .floor
                    .as_ref()
                    .is_some_and(|floor| *floor == subject.message()))
        {
            return false;
        }
        key.verify(
            subject.namespace(&self.namespace),
            &subject.message(),
            &signed.signature,
        )
    }
}

impl Verifier for HomeScheme {
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type PublicKey = PublicKey;
    type Certificate = HomeSignature;

    fn verify_certificate<R, D>(
        &self,
        _: &mut R,
        subject: Self::Subject<'_, D>,
        certificate: &Self::Certificate,
        _: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        self.verify_signature(subject, certificate)
    }

    fn is_batchable() -> bool {
        false
    }

    fn max_certificate_size(_: u32) -> usize {
        HomeSignature::SIZE
    }

    fn certificate_codec_config(&self) {}

    fn certificate_codec_config_unbounded() {}
}

impl certificate::Scheme for HomeScheme {
    type Signature = HomeSignature;

    fn me(&self) -> Option<Membership> {
        self.signer
            .as_ref()
            .map(|_| Membership::Signer(Participant::new(0)))
    }

    fn participants(&self) -> &Set<Self::PublicKey> {
        &self.participants
    }

    fn sign<D: Digest>(&self, subject: Self::Subject<'_, D>) -> Option<Attestation<Self>> {
        let (device, key) = self.signer.as_ref()?;
        let signature = key.sign(subject.namespace(&self.namespace), &subject.message());
        Some(Attestation {
            signer: Participant::new(0),
            signature: HomeSignature {
                device: *device,
                signature,
            }
            .into(),
        })
    }

    fn verify_attestation<R, D>(
        &self,
        _: &mut R,
        subject: Self::Subject<'_, D>,
        attestation: &Attestation<Self>,
        _: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        attestation.signer == Participant::new(0)
            && attestation
                .signature
                .get()
                .is_some_and(|signed| self.verify_signature(subject, signed))
    }

    fn optimistic_assemble<'a, R, D, I, J>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> Result<Self::Certificate, Verification<Self>>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: ExactSizeIterator + Send,
        J: IntoIterator<Item = &'a Attestation<Self>>,
        J::IntoIter: Send,
    {
        certificate::verify_then_assemble::<_, _, D, _, _>(
            self, rng, subject, pending, verified, strategy,
        )
    }

    fn assemble<I>(
        &self,
        attestations: NonEmpty<I>,
        _: &impl Strategy,
    ) -> Result<Self::Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>> + Send,
    {
        let mut attestations = attestations.into_iter();
        let first = attestations.next().expect("non-empty attestations");
        if first.signer != Participant::new(0) {
            return Err(AssemblyError::UnknownSigner(first.signer));
        }
        if attestations.any(|other| other.signer == first.signer) {
            return Err(AssemblyError::DuplicateSigner(first.signer));
        }
        first
            .signature
            .get()
            .cloned()
            .ok_or(AssemblyError::MalformedSignature(first.signer))
    }

    fn is_attributable() -> bool {
        true
    }
}

impl either::Native for HomeScheme {
    fn subject<'a, D: Digest>(subject: Subject<'a, D>) -> Self::Subject<'a, D> {
        subject
    }
}

#[cfg(test)]
#[path = "home_scheme_tests.rs"]
mod tests;
