//! Encoded sizes of what Simplex disseminates under the BLS threshold scheme and
//! under ML-DSA-65 attributable certificates, for committees of 1, 4, 7 and 16.
//!
//! Every byte count is the length of a real Commonware or Vera encoding built
//! here; per-view totals multiply those lengths by the message counts of
//! Commonware's voter (each validator broadcasts its notarize and finalize
//! votes and the notarization and finalization it assembles to every peer).
//! Verification times are single-thread wall medians and only indicative.
//!
//! Run with `cargo run --release -p vera-node --example pq_dissemination_sizes`.
//! The Markdown summary goes to stdout, or to the file named by
//! `PQ_DISSEMINATION_SUMMARY`.

use std::{fmt::Write as _, time::Instant};

use commonware_codec::{Copying, DecodeExt as _, Encode as _};
use commonware_consensus::{
    simplex::{
        scheme::{Scheme, ml_dsa as simplex_ml_dsa},
        types::{
            Certificate, Finalization, Finalize, Notarization, Notarize, Nullification, Nullify,
            Proposal, Vote,
        },
    },
    types::{Epoch, Round, View},
};
use commonware_cryptography::{Hasher as _, Sha256, Signer as _, ed25519};
use commonware_cryptography_ml_dsa as ml_dsa;
use commonware_parallel::Sequential;
use commonware_utils::{
    N3f1, TestRng, non_empty,
    ordered::{BiMap, Quorum as _},
};
use vera_client::administration::{PublishedCheckpoint, ValidatorKey};
use vera_domain::{ConsensusDigest, EpochMaterial, PublicKey};

type Bls = vera_app::ConsensusScheme;
type Pq = simplex_ml_dsa::Scheme<PublicKey, ml_dsa::MlDsa65>;

const COMMITTEES: [usize; 4] = [1, 4, 7, 16];
/// `blocks_per_epoch` of a genesis that does not set it.
const EPOCH_BLOCKS: u64 = 192;
const TIMING_SAMPLES: usize = 31;

struct Sizes {
    notarize: usize,
    nullify: usize,
    finalize: usize,
    notarization: usize,
    nullification: usize,
    finalization: usize,
    finalization_raw: usize,
    vote_verify_us: f64,
    certificate_verify_us: f64,
}

impl Sizes {
    /// Bytes one validator sends in a view that notarizes and finalizes a block.
    const fn per_validator_view(&self, committee: usize) -> usize {
        (committee - 1) * (self.notarize + self.finalize + self.notarization + self.finalization)
    }
}

fn main() {
    let mut out = String::new();
    let load = load_average().map_or("unavailable".into(), |[one, five, fifteen]| {
        format!("{one:.2} / {five:.2} / {fifteen:.2}")
    });
    writeln!(
        out,
        "Load average (1 / 5 / 15 min) at start: {load}. Byte counts are encoded lengths; \
         times are single-thread medians of {TIMING_SAMPLES} runs.\n"
    )
    .unwrap();
    writeln!(
        out,
        "| Validators | Quorum | Scheme | Notarize | Finalize | Nullify | Notarization | Finalization | Nullification | Sent per validator per view | Sent by all per view | Sent by all per {EPOCH_BLOCKS}-block epoch | Vote verify µs | Certificate verify µs |\n\
         | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    )
    .unwrap();
    let mut clients = String::new();
    writeln!(
        clients,
        "\n| Validators | BLS finalization | ML-DSA-65 finalization | BLS epoch material per light block | ML-DSA-65 committee directory (once per committee) | Light block certificate bytes, BLS | Light block certificate bytes, ML-DSA-65 |\n\
         | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    )
    .unwrap();
    for committee in COMMITTEES {
        let identities: Vec<_> = (0..committee as u64)
            .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
            .collect();
        let (info, shares) = vera_node::trusted_setup(17, identities).unwrap();
        let sharing = info.output.public().clone();
        let bls: Vec<Bls> = info
            .players
            .iter()
            .map(|identity| {
                Bls::signer(
                    vera_node::NAMESPACE,
                    info.players.clone(),
                    sharing.clone(),
                    shares.get_value(identity).unwrap().clone(),
                )
                .unwrap()
            })
            .collect();
        let keys: Vec<_> = (0..committee)
            .map(|index| {
                ml_dsa::PrivateKey::<ml_dsa::MlDsa65>::decode(Copying(&[index as u8 + 1; 32]))
                    .unwrap()
            })
            .collect();
        let directory: BiMap<PublicKey, ml_dsa::PublicKey<ml_dsa::MlDsa65>> = info
            .players
            .iter()
            .cloned()
            .zip(keys.iter().map(|key| key.public_key()))
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let pq: Vec<Pq> = keys
            .into_iter()
            .map(|key| Pq::signer(vera_node::NAMESPACE, directory.clone(), key).unwrap())
            .collect();
        let quorum = info.players.quorum::<N3f1>() as usize;
        let bls_sizes = sizes(&bls, quorum);
        let pq_sizes = sizes(&pq, quorum);
        for (name, sizes) in [("BLS threshold", &bls_sizes), ("ML-DSA-65", &pq_sizes)] {
            let per_validator = sizes.per_validator_view(committee);
            let all = per_validator * committee;
            writeln!(
                out,
                "| {committee} | {quorum} | {name} | {} | {} | {} | {} | {} | {} | {per_validator} | {all} | {} | {:.1} | {:.1} |",
                sizes.notarize,
                sizes.finalize,
                sizes.nullify,
                sizes.notarization,
                sizes.finalization,
                sizes.nullification,
                all as u64 * EPOCH_BLOCKS,
                sizes.vote_verify_us,
                sizes.certificate_verify_us,
            )
            .unwrap();
        }
        let material = EpochMaterial::new(info.players.clone(), sharing)
            .encode()
            .len();
        let checkpoint = PublishedCheckpoint {
            genesis_id: [1; 32],
            epoch: 1,
            scheme: vera_domain::CommitteeScheme::MlDsa65,
            validators: info
                .players
                .iter()
                .zip(directory.values())
                .map(|(identity, key)| ValidatorKey {
                    identity: identity.as_ref().try_into().unwrap(),
                    public_key: key.encode().as_ref().try_into().unwrap(),
                })
                .collect(),
        };
        let directory_bytes = borsh::to_vec(&checkpoint).unwrap().len();
        writeln!(
            clients,
            "| {committee} | {} | {} | {material} | {directory_bytes} | {} | {} |",
            bls_sizes.finalization_raw,
            pq_sizes.finalization_raw,
            bls_sizes.finalization_raw + material,
            pq_sizes.finalization_raw,
        )
        .unwrap();
    }
    out.push_str(&clients);
    match std::env::var_os("PQ_DISSEMINATION_SUMMARY") {
        Some(path) => std::fs::write(path, &out).expect("write the summary"),
        None => print!("{out}"),
    }
}

fn sizes<S: Scheme<ConsensusDigest>>(signers: &[S], quorum: usize) -> Sizes {
    let round = Round::new(Epoch::new(3), View::new(41));
    let proposal = Proposal::new(round, View::new(40), Sha256::hash(&[b"block"]));
    let notarizes: Vec<_> = signers[..quorum]
        .iter()
        .map(|signer| Notarize::sign(signer, proposal.clone()).unwrap())
        .collect();
    let finalizes: Vec<_> = signers[..quorum]
        .iter()
        .map(|signer| Finalize::sign(signer, proposal.clone()).unwrap())
        .collect();
    let nullifies: Vec<_> = signers[..quorum]
        .iter()
        .map(|signer| Nullify::sign::<ConsensusDigest>(signer, round).unwrap())
        .collect();
    let notarization =
        Notarization::from_notarizes(&signers[0], non_empty![@notarizes.iter()], &Sequential)
            .unwrap();
    let finalization =
        Finalization::from_finalizes(&signers[0], non_empty![@finalizes.iter()], &Sequential)
            .unwrap();
    let nullification =
        Nullification::from_nullifies(&signers[0], non_empty![@nullifies.iter()], &Sequential)
            .unwrap();
    let mut rng = TestRng::new(5);
    let verifier = &signers[signers.len() - 1];
    let vote_verify_us = median_us(|| {
        assert!(finalizes[0].verify(&mut rng, verifier, &Sequential));
    });
    let certificate_verify_us = median_us(|| {
        assert!(finalization.verify(&mut rng, verifier, &Sequential));
    });
    Sizes {
        notarize: Vote::<S, ConsensusDigest>::Notarize(notarizes[0].clone())
            .encode()
            .len(),
        nullify: Vote::<S, ConsensusDigest>::Nullify(nullifies[0].clone())
            .encode()
            .len(),
        finalize: Vote::<S, ConsensusDigest>::Finalize(finalizes[0].clone())
            .encode()
            .len(),
        notarization: Certificate::<S, ConsensusDigest>::Notarization(notarization)
            .encode()
            .len(),
        nullification: Certificate::<S, ConsensusDigest>::Nullification(nullification)
            .encode()
            .len(),
        finalization_raw: finalization.encode().len(),
        finalization: Certificate::<S, ConsensusDigest>::Finalization(finalization)
            .encode()
            .len(),
        vote_verify_us,
        certificate_verify_us,
    }
}

fn median_us(mut operation: impl FnMut()) -> f64 {
    let mut samples: Vec<f64> = (0..TIMING_SAMPLES)
        .map(|_| {
            let started = Instant::now();
            operation();
            started.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    samples.sort_by(f64::total_cmp);
    samples[TIMING_SAMPLES / 2]
}

#[cfg(unix)]
fn load_average() -> Option<[f64; 3]> {
    let mut load = [0.0; 3];
    // SAFETY: `load` has room for the three samples requested.
    let read = unsafe { libc::getloadavg(load.as_mut_ptr(), 3) };
    (read == 3).then_some(load)
}

#[cfg(not(unix))]
const fn load_average() -> Option<[f64; 3]> {
    None
}
