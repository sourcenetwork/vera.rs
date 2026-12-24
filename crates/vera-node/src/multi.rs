//! Epoch selection is external to the certificate: each era keeps its native wire format.
use crate::runtime_scheme::RuntimeScheme;
use bytes::BufMut;
use commonware_codec::{Buf, EncodeSize, Error, Read, Write};
use commonware_consensus::{simplex::types::Subject, types::Epoch};
use commonware_cryptography::{
    Digest,
    certificate::{self, AssemblyError, Attestation, ScopeCfg, Scoped, Verification, Verifier},
};
use commonware_parallel::Strategy;
use commonware_utils::N3f1;
use rand_core10::CryptoRng;
use std::sync::Arc;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Era {
    Left,
    Right,
}

#[derive(Clone)]
pub(crate) struct Schedule<E>(Arc<dyn Fn(Epoch) -> Option<E> + Send + Sync>);

impl<E> Schedule<E> {
    pub(crate) fn with_resolver(
        resolve: impl Fn(Epoch) -> Option<E> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(resolve))
    }
}

#[derive(Clone)]
pub(crate) enum Config<L, R> {
    Left(L),
    Right(R),
    Select(Schedule<Era>, L, R),
}

impl<L: ScopeCfg<Epoch>, R: ScopeCfg<Epoch>> ScopeCfg<Epoch> for Config<L, R> {
    fn for_scope(&self, epoch: Epoch) -> Result<Self, Error> {
        match self {
            Self::Left(l) => Ok(Self::Left(l.for_scope(epoch)?)),
            Self::Right(r) => Ok(Self::Right(r.for_scope(epoch)?)),
            Self::Select(schedule, l, r) => match (schedule.0)(epoch) {
                Some(Era::Left) => Ok(Self::Left(l.for_scope(epoch)?)),
                Some(Era::Right) => Ok(Self::Right(r.for_scope(epoch)?)),
                None => Err(Error::Invalid("Certificate", "unknown epoch")),
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Certificate<L, R> {
    Left(L),
    Right(R),
}

impl<L: Write, R: Write> Write for Certificate<L, R> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Left(c) => c.write(buf),
            Self::Right(c) => c.write(buf),
        }
    }
}

impl<L: EncodeSize, R: EncodeSize> EncodeSize for Certificate<L, R> {
    fn encode_size(&self) -> usize {
        match self {
            Self::Left(c) => c.encode_size(),
            Self::Right(c) => c.encode_size(),
        }
    }
}

impl<L: Read, R: Read> Read for Certificate<L, R> {
    type Cfg = Config<L::Cfg, R::Cfg>;
    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, Error> {
        match cfg {
            Config::Left(l) => L::read_cfg(buf, l).map(Self::Left),
            Config::Right(r) => R::read_cfg(buf, r).map(Self::Right),
            Config::Select(..) => Err(Error::Invalid("Certificate", "epoch required")),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum Scheme<L, R> {
    Left(Arc<L>),
    Right(Arc<R>),
}

// Only the native engine signs votes. The cross-epoch reporter carries certificates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum NoVote {}

impl Write for NoVote {
    fn write(&self, _: &mut impl BufMut) {
        match *self {}
    }
}

impl commonware_codec::FixedSize for NoVote {
    const SIZE: usize = 0;
}

impl Read for NoVote {
    type Cfg = ();
    fn read_cfg(_: &mut impl Buf, _: &()) -> Result<Self, Error> {
        Err(Error::Invalid(
            "NoVote",
            "votes require a native epoch scheme",
        ))
    }
}

impl certificate::Signer for RuntimeScheme {
    fn sign<D: Digest>(&self, _: Subject<'_, D>) -> Option<Attestation<Self>> {
        None
    }
}

impl certificate::Attester for RuntimeScheme {
    type Signature = NoVote;

    fn verify_attestation<R: CryptoRng, D: Digest>(
        &self,
        _: &mut R,
        _: Subject<'_, D>,
        _: &Attestation<Self>,
        _: &impl Strategy,
    ) -> bool {
        false
    }

    fn optimistic_assemble<'a, R, D, I, J>(
        &self,
        _: &mut R,
        _: Subject<'_, D>,
        pending: I,
        _: J,
        _: &impl Strategy,
    ) -> Result<Self::Certificate, Verification<Self>>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: ExactSizeIterator,
        J: IntoIterator<Item = &'a Attestation<Self>>,
    {
        let invalid = pending.into_iter().map(|vote| vote.signer).collect();
        Err(Verification::new(Vec::new(), invalid))
    }

    fn assemble<I>(
        &self,
        _: commonware_utils::iter::NonEmpty<I>,
        _: &impl Strategy,
    ) -> Result<Self::Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>>,
    {
        Err(AssemblyError::RecoveryFailed)
    }

    fn is_attributable() -> bool {
        false
    }
    fn is_batchable() -> bool {
        false
    }
}

trait Native: Verifier<Faults = N3f1> {
    fn subject<'a, D: Digest>(value: Subject<'a, D>) -> Self::Subject<'a, D>;
}

macro_rules! native {
    ($ty:ty) => {
        impl Native for $ty {
            fn subject<'a, D: Digest>(value: Subject<'a, D>) -> Self::Subject<'a, D> {
                value
            }
        }
    };
}
native!(vera_app::ConsensusScheme);
native!(crate::activation::VotingScheme);
native!(crate::home_scheme::HomeScheme);
native!(crate::activation::EpochScheme);

fn verify_batch<'a, S, D, C>(
    scheme: &S,
    rng: &mut impl CryptoRng,
    certificates: &[(Subject<'a, D>, &'a C)],
    strategy: &impl Strategy,
    select: impl Fn(&'a C) -> Option<&'a S::Certificate>,
) -> Vec<bool>
where
    S: Native,
    D: Digest,
{
    let native: Vec<_> = certificates
        .iter()
        .filter_map(|(subject, cert)| Some((S::subject(*subject), select(cert)?)))
        .collect();
    if native.is_empty() {
        return vec![false; certificates.len()];
    }
    let results = scheme.verify_certificates::<_, D>(rng, &native, strategy);
    assert_eq!(results.len(), native.len());
    if native.len() == certificates.len() {
        return results;
    }
    let mut results = results.into_iter();
    certificates
        .iter()
        .map(|(_, cert)| {
            select(cert).is_some() && results.next().expect("one result per certificate")
        })
        .collect()
}

impl<L: Native, R: Native> Verifier for Scheme<L, R> {
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type Certificate = Certificate<L::Certificate, R::Certificate>;
    fn verify_certificate<G: CryptoRng, D: Digest>(
        &self,
        rng: &mut G,
        subject: Subject<'_, D>,
        cert: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool {
        match (self, cert) {
            (Self::Left(l), Certificate::Left(c)) => {
                l.verify_certificate::<_, D>(rng, L::subject(subject), c, strategy)
            }
            (Self::Right(r), Certificate::Right(c)) => {
                r.verify_certificate::<_, D>(rng, R::subject(subject), c, strategy)
            }
            _ => false,
        }
    }
    fn verify_certificates<'a, G, D>(
        &self,
        rng: &mut G,
        certificates: &[(Subject<'a, D>, &'a Self::Certificate)],
        strategy: &impl Strategy,
    ) -> Vec<bool>
    where
        G: CryptoRng,
        D: Digest,
    {
        match self {
            Self::Left(s) => {
                verify_batch(s.as_ref(), rng, certificates, strategy, |cert| match cert {
                    Certificate::Left(c) => Some(c),
                    _ => None,
                })
            }
            Self::Right(s) => {
                verify_batch(s.as_ref(), rng, certificates, strategy, |cert| match cert {
                    Certificate::Right(c) => Some(c),
                    _ => None,
                })
            }
        }
    }

    fn max_certificate_size(n: u32) -> usize {
        L::max_certificate_size(n).max(R::max_certificate_size(n))
    }
    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        match self {
            Self::Left(l) => Config::Left(l.certificate_codec_config()),
            Self::Right(r) => Config::Right(r.certificate_codec_config()),
        }
    }
}

impl<L: certificate::Roster, R: certificate::Roster<Name = L::Name>> certificate::Roster
    for Scheme<L, R>
where
    L: Native,
    R: Native,
{
    type Name = L::Name;
    fn me(&self) -> Option<certificate::Membership> {
        match self {
            Self::Left(l) => l.me(),
            Self::Right(r) => r.me(),
        }
    }
    fn participants(&self) -> &commonware_utils::ordered::Set<Self::Name> {
        match self {
            Self::Left(l) => l.participants(),
            Self::Right(r) => r.participants(),
        }
    }
}

pub(crate) trait History: certificate::Provider<Scope = Epoch> {
    fn historical(&self, epoch: Epoch) -> Option<Arc<Self::Verifier>>;
}

#[derive(Clone)]
pub(crate) struct Provider<L, R>(Schedule<Era>, L, R);
impl<L, R> Provider<L, R> {
    pub(crate) const fn new(schedule: Schedule<Era>, left: L, right: R) -> Self {
        Self(schedule, left, right)
    }
}
impl<L, R> certificate::Provider for Provider<L, R>
where
    L: History<Verifier: Native>,
    R: History<Verifier: Native>,
{
    type Scope = Epoch;
    type Verifier = Scheme<L::Verifier, R::Verifier>;
    fn scoped(&self, epoch: Epoch) -> Option<Scoped<Self::Verifier>> {
        Some(Scoped::verifier(Arc::new(match (self.0.0)(epoch)? {
            Era::Left => Scheme::Left(self.1.historical(epoch)?),
            Era::Right => Scheme::Right(self.2.historical(epoch)?),
        })))
    }
    fn verifier(&self, epoch: Epoch) -> Option<Arc<Self::Verifier>> {
        Some(Arc::new(match (self.0.0)(epoch)? {
            Era::Left => Scheme::Left(self.1.verifier(epoch)?),
            Era::Right => Scheme::Right(self.2.verifier(epoch)?),
        }))
    }
    fn certificate_codec_config_unbounded(
        &self,
    ) -> <<Self::Verifier as Verifier>::Certificate as Read>::Cfg {
        Config::Select(
            self.0.clone(),
            self.1.certificate_codec_config_unbounded(),
            self.2.certificate_codec_config_unbounded(),
        )
    }
}
