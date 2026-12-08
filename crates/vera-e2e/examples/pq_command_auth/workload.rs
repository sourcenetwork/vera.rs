//! Sign and verify one command stream per method, then model when each command
//! is authenticated from the measured service times.

use std::time::{Duration, Instant};

use rand10::{SeedableRng as _, rngs::StdRng};
use serde::Serialize;
use vera_client::{ACP_ADDRESS, BlsSigner};
use vera_crypto::mldsa65;
use vera_domain::{HybridNativeTx, HybridSigningContext, NativeTx};

use super::{
    batch::{Batch, Binding, Signer},
    schedule,
};

const CHAIN: u64 = 9001;
const GENESIS: [u8; 32] = [0x5e; 32];
const GENERATION: u64 = 1;
/// Calldata of one ACP command of the size the operation baseline submits.
pub(super) const CALLDATA_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "scheme", rename_all = "snake_case")]
pub(super) enum Method {
    /// The hybrid BLS + ML-DSA-65 envelope of `HybridNativeTx`, one per command.
    PerCommand,
    /// One signed batch per signer, flushed when full or `flush_ms` after its first command.
    Batch { limit: usize, flush_ms: u64 },
}

impl Method {
    pub(super) fn label(self) -> String {
        match self {
            Self::PerCommand => "per command".into(),
            Self::Batch { limit: 1, .. } => "batch 1".into(),
            Self::Batch { limit, flush_ms } => format!("batch {limit} / {flush_ms} ms"),
        }
    }

    pub(super) const fn flush_ms(self) -> Option<u64> {
        match self {
            Self::Batch { limit, flush_ms } if limit > 1 => Some(flush_ms),
            _ => None,
        }
    }

    const fn schedule(self) -> (usize, Duration) {
        match self {
            Self::Batch { limit, flush_ms } => (limit, Duration::from_millis(flush_ms)),
            Self::PerCommand => (1, Duration::ZERO),
        }
    }
}

struct Account {
    bls: ark_bls12_381::Fr,
    signer: BlsSigner,
    mldsa: mldsa65::SigningKey,
    public: [u8; mldsa65::PUBLIC_KEY_BYTES],
}

pub(super) struct Fixture {
    accounts: Vec<Account>,
    commands: Vec<NativeTx>,
}

impl Fixture {
    pub(super) fn new(count: usize, signers: usize) -> Self {
        let accounts: Vec<_> = (0..signers)
            .map(|index| {
                let bls = ark_bls12_381::Fr::from(index as u64 + 1);
                let mldsa = mldsa65::SigningKey::from_seed(&[index as u8 + 1; 32]);
                Account {
                    bls,
                    signer: BlsSigner::new(bls, CHAIN).unwrap(),
                    public: mldsa.public_key(),
                    mldsa,
                }
            })
            .collect();
        let commands = (0..count)
            .map(|index| {
                let mut calldata = vec![7; CALLDATA_BYTES];
                calldata[..8].copy_from_slice(&(index as u64).to_be_bytes());
                NativeTx {
                    chain_id: CHAIN,
                    nonce: (index / signers) as u64,
                    bls_pubkey: *accounts[index % signers].signer.pubkey_bytes(),
                    target: ACP_ADDRESS,
                    calldata: calldata.into(),
                    signature: Default::default(),
                }
            })
            .collect();
        Self { accounts, commands }
    }

    pub(super) const fn signers(&self) -> usize {
        self.accounts.len()
    }
}

#[derive(Serialize)]
pub(super) struct Measurements {
    pub(super) commands: usize,
    pub(super) dispatches: usize,
    /// Bytes a peer receives and a block carries, per command.
    pub(super) encoded_bytes_per_command: f64,
    /// Bytes an outside verifier needs for one command, given the certified key.
    pub(super) author_proof_bytes: f64,
    pub(super) signing_cpu_us_per_command: f64,
    pub(super) verification_cpu_us_per_command: f64,
    pub(super) author_proof_verification_cpu_us: f64,
    pub(super) fill_ms: Quantiles,
    pub(super) authenticated_ms: Quantiles,
    #[serde(skip)]
    pub(super) authenticated_ns: Vec<u64>,
}

#[derive(Clone, Copy, Serialize)]
pub(super) struct Quantiles {
    pub(super) p50: f64,
    pub(super) p95: f64,
    pub(super) p99: f64,
    pub(super) max: f64,
}

struct Dispatch {
    encoded_bytes: usize,
    proof_bytes: usize,
    signing: Timing,
    verification: Timing,
    proof_verification: Timing,
}

/// Run every dispatch of `method` and model each command's authentication time:
/// a signer signs its dispatches one after another, and one verifier core checks
/// dispatches in the order they are signed.
pub(super) fn measure(
    fixture: &Fixture,
    interval: Duration,
    method: Method,
    count: usize,
) -> Measurements {
    let (limit, flush) = method.schedule();
    let schedule = schedule::schedule(count, fixture.signers(), interval, limit, flush);
    let mut rng = StdRng::seed_from_u64(count as u64);
    let mut fill = Vec::with_capacity(count);
    let mut signed = Vec::with_capacity(schedule.len());
    let mut dispatches = Vec::with_capacity(schedule.len());
    let mut signer_free = vec![Duration::ZERO; fixture.signers()];
    for dispatch in &schedule {
        let account = &fixture.accounts[dispatch.signer];
        let commands: Vec<_> = dispatch
            .commands
            .iter()
            .map(|index| &fixture.commands[*index])
            .collect();
        let observed = match method {
            Method::PerCommand => per_command(account, commands[0], &mut rng),
            Method::Batch { .. } => batch(account, &commands, &mut rng),
        };
        let done = signer_free[dispatch.signer].max(dispatch.ready) + observed.signing.wall;
        signer_free[dispatch.signer] = done;
        signed.push((done, dispatches.len()));
        for index in &dispatch.commands {
            fill.push(dispatch.ready - interval * *index as u32);
        }
        dispatches.push(observed);
    }
    signed.sort_unstable();
    let mut latency = vec![Duration::ZERO; count];
    let mut verifier_free = Duration::ZERO;
    for (ready, position) in signed {
        verifier_free = verifier_free.max(ready) + dispatches[position].verification.wall;
        for index in &schedule[position].commands {
            latency[*index] = verifier_free - interval * *index as u32;
        }
    }
    let per_command = |total: f64| total / count as f64;
    let authenticated_ns = latency
        .iter()
        .map(|elapsed| u64::try_from(elapsed.as_nanos()).unwrap())
        .collect();
    Measurements {
        commands: count,
        dispatches: dispatches.len(),
        encoded_bytes_per_command: per_command(
            dispatches.iter().map(|row| row.encoded_bytes as f64).sum(),
        ),
        author_proof_bytes: dispatches
            .iter()
            .map(|row| row.proof_bytes as f64)
            .sum::<f64>()
            / dispatches.len() as f64,
        signing_cpu_us_per_command: per_command(
            dispatches.iter().map(|row| row.signing.cpu_us()).sum(),
        ),
        verification_cpu_us_per_command: per_command(
            dispatches.iter().map(|row| row.verification.cpu_us()).sum(),
        ),
        author_proof_verification_cpu_us: dispatches
            .iter()
            .map(|row| row.proof_verification.cpu_us())
            .sum::<f64>()
            / dispatches.len() as f64,
        fill_ms: quantiles(&mut fill),
        authenticated_ms: quantiles(&mut latency),
        authenticated_ns,
    }
}

fn per_command(account: &Account, command: &NativeTx, rng: &mut StdRng) -> Dispatch {
    let context = HybridSigningContext {
        genesis_id: GENESIS,
        generation: GENERATION,
    };
    let (wire, signing) = timed(|| {
        account
            .signer
            .sign_hybrid_native_tx_with_sequence(
                command.target,
                command.calldata.clone(),
                command.nonce,
                &context,
                &account.mldsa,
                rng,
            )
            .unwrap()
    });
    let (did, verification) = timed(|| {
        HybridNativeTx::decode_wire(&wire)
            .unwrap()
            .verify(&GENESIS, &account.public)
            .unwrap()
    });
    assert_eq!(did, account.signer.did());
    Dispatch {
        encoded_bytes: wire.len(),
        proof_bytes: wire.len(),
        signing,
        verification,
        proof_verification: verification,
    }
}

fn batch(account: &Account, commands: &[&NativeTx], rng: &mut StdRng) -> Dispatch {
    let signer = Signer {
        genesis_id: GENESIS,
        generation: GENERATION,
        bls: &account.bls,
        mldsa: &account.mldsa,
    };
    let binding = Binding {
        genesis_id: GENESIS,
        generation: GENERATION,
        mldsa: &account.public,
    };
    let ((batch, tree, encoded), signing) = timed(|| {
        let (batch, tree) = Batch::sign(&signer, u64::MAX, commands, rng).unwrap();
        let encoded = batch.encode(commands);
        (batch, tree, encoded)
    });
    let (valid, verification) = timed(|| batch.verify(&binding, 0, commands));
    assert!(valid);
    let position = commands.len() / 2;
    let siblings = tree.proof(position);
    let command = commands[position];
    let (valid, proof_verification) =
        timed(|| batch.verify_command(&binding, 0, command, position, &siblings));
    assert!(valid);
    Dispatch {
        encoded_bytes: encoded.len(),
        proof_bytes: batch.encode_proof(command, position, &siblings).len(),
        signing,
        verification,
        proof_verification,
    }
}

#[derive(Clone, Copy)]
struct Timing {
    wall: Duration,
    cpu_ns: u64,
}

impl Timing {
    fn cpu_us(self) -> f64 {
        self.cpu_ns as f64 / 1000.0
    }
}

fn timed<T>(operation: impl FnOnce() -> T) -> (T, Timing) {
    let cpu = thread_cpu_ns();
    let wall = Instant::now();
    let value = std::hint::black_box(operation());
    let wall = wall.elapsed();
    (
        value,
        Timing {
            wall,
            cpu_ns: thread_cpu_ns() - cpu,
        },
    )
}

fn thread_cpu_ns() -> u64 {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is a valid, writable timespec for the duration of the call.
    let result = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) };
    assert_eq!(result, 0, "thread CPU clock");
    u64::try_from(time.tv_sec).unwrap() * 1_000_000_000 + u64::try_from(time.tv_nsec).unwrap()
}

pub(super) fn quantiles(values: &mut [Duration]) -> Quantiles {
    values.sort_unstable();
    let percentile = |percent: usize| {
        let index = (values.len() * percent).div_ceil(100) - 1;
        values[index].as_secs_f64() * 1000.0
    };
    Quantiles {
        p50: percentile(50),
        p95: percentile(95),
        p99: percentile(99),
        max: percentile(100),
    }
}

/// Thread CPU medians of each signature primitive over one command's signing data.
pub(super) fn primitives(fixture: &Fixture, samples: usize) -> Vec<(&'static str, f64)> {
    let account = &fixture.accounts[0];
    let message = fixture.commands[0].signing_data();
    let mut rng = StdRng::seed_from_u64(7);
    let bls_signature = vera_crypto::bls::sign(&account.bls, &message).unwrap();
    let mldsa_signature = account.mldsa.sign(&message, &mut rng).unwrap();
    let median = |mut operation: Box<dyn FnMut() + '_>| {
        let mut values: Vec<u64> = (0..samples)
            .map(|_| timed(&mut operation).1.cpu_ns)
            .collect();
        values.sort_unstable();
        values[samples / 2] as f64 / 1000.0
    };
    vec![
        (
            "BLS sign (client)",
            median(Box::new(|| {
                vera_crypto::bls::sign(&account.bls, &message).unwrap();
            })),
        ),
        (
            "BLS verify",
            median(Box::new(|| {
                vera_crypto::bls::verify_and_identify(
                    account.signer.pubkey_bytes().as_slice(),
                    &message,
                    &bls_signature,
                )
                .unwrap();
            })),
        ),
        (
            "ML-DSA-65 sign (client)",
            median(Box::new(|| {
                account.mldsa.sign(&message, &mut rng).unwrap();
            })),
        ),
        (
            "ML-DSA-65 verify",
            median(Box::new(|| {
                mldsa65::verify(&account.public, &message, &mldsa_signature).unwrap();
            })),
        ),
    ]
}
