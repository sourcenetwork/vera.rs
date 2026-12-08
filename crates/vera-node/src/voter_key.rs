//! Destination-local provisioning for the scheduled ML-DSA finality key.

use std::{fs, io, path::Path};

use alloy_primitives::B256;
use rand::{RngCore as _, rngs::OsRng};
use vera_crypto::mldsa65::{SignatureError, SigningKey};
use vera_domain::PublicKey;
use vera_modules::vera::mldsa65::ValidatorKeyEnrollment;
use zeroize::Zeroizing;

use crate::{
    activation::{read_voter_seed, voter_key_id},
    validator_address,
};

/// Public material for the operator to enroll a locally held finality key.
#[derive(Debug)]
pub struct StagedVoterKey {
    /// Identifier of the seed in this node's voter directory.
    pub key_id: B256,
    /// Proof of possession for the specified deployment, admission and operator sequence.
    pub enrollment: ValidatorKeyEnrollment,
}

/// A failure to prepare a local finality enrollment.
#[derive(Debug, thiserror::Error)]
pub enum VoterKeyError {
    /// The destination directory must already exist.
    #[error("Vera destination is not an existing directory: {0}")]
    Directory(std::path::PathBuf),
    /// System randomness was unavailable.
    #[error("cannot generate a validator seed")]
    Random(#[from] rand::Error),
    /// The existing seed is unreadable or malformed.
    #[error("cannot read validator seed {key_id}")]
    Read {
        /// Expected seed identifier.
        key_id: B256,
        /// Failure reading the protected seed file.
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// The contents do not match the requested public identifier.
    #[error("validator seed does not match key ID {0}")]
    WrongKey(B256),
    /// The seed could not be durably stored.
    #[error("cannot store validator seed")]
    Write(#[from] io::Error),
    /// The enrollment proof could not be produced.
    #[error("cannot sign validator enrollment")]
    Sign(#[from] SignatureError),
}

/// Stage a purpose-specific seed in the destination's voter directory and return
/// public enrollment material. A supplied key ID reuses the locally held seed,
/// which lets the operator retry with a new sequence without replacing the key.
///
/// The caller supplies the authenticated genesis and current registry admission.
/// The operator must still approve enrollment and publish the successor directory.
pub fn stage_voter_key(
    home: &Path,
    genesis: B256,
    identity: &PublicKey,
    admission: u64,
    operator_sequence: u64,
    key_id: Option<B256>,
) -> Result<StagedVoterKey, VoterKeyError> {
    if !home.is_dir() {
        return Err(VoterKeyError::Directory(home.to_owned()));
    }
    let directory = home.join("mldsa65-voters");
    let seed = match key_id {
        Some(key_id) => {
            let path = directory.join(format!("{}.seed", hex::encode(key_id)));
            read_voter_seed(&path).map_err(|error| VoterKeyError::Read {
                key_id,
                source: Box::new(error),
            })?
        }
        None => {
            let mut seed = Zeroizing::new([0; 32]);
            OsRng.try_fill_bytes(seed.as_mut())?;
            seed
        }
    };
    let key = SigningKey::from_seed(&seed);
    let staged_id = voter_key_id(&key.public_key());
    if let Some(key_id) = key_id
        && key_id != staged_id
    {
        return Err(VoterKeyError::WrongKey(key_id));
    }

    let enrollment = ValidatorKeyEnrollment::sign(
        &genesis.0,
        operator_sequence,
        validator_address(identity).into(),
        identity.as_ref().try_into().expect("Ed25519 public key"),
        admission,
        &key,
        &mut commonware_utils::sys_rng(),
    )?;
    if key_id.is_none() {
        fs::create_dir_all(&directory)?;
        vera_cli::write_private(
            directory.join(format!("{}.seed", hex::encode(staged_id))),
            seed.as_ref(),
        )?;
        #[cfg(unix)]
        fs::File::open(home)?.sync_all()?;
    }

    Ok(StagedVoterKey {
        key_id: staged_id,
        enrollment,
    })
}

/// Generate a voter key and store its seed in `home`'s voter directory,
/// where the node finds it once a published committee names its public key.
pub(crate) fn stage_local(home: &Path) -> Result<SigningKey, VoterKeyError> {
    if !home.is_dir() {
        return Err(VoterKeyError::Directory(home.to_owned()));
    }
    let mut seed = Zeroizing::new([0; 32]);
    OsRng.try_fill_bytes(seed.as_mut())?;
    let key = SigningKey::from_seed(&seed);
    let directory = home.join("mldsa65-voters");
    fs::create_dir_all(&directory)?;
    vera_cli::write_private(
        directory.join(format!(
            "{}.seed",
            hex::encode(voter_key_id(&key.public_key()))
        )),
        seed.as_ref(),
    )?;
    #[cfg(unix)]
    fs::File::open(&directory)?.sync_all()?;
    #[cfg(feature = "fault-injection")]
    crate::crash::point(home, "nominated");
    Ok(key)
}
