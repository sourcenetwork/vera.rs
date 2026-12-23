//! Destination-local provisioning for the scheduled ML-DSA finality key.

use std::{fs, io, io::Write as _, path::Path};

use alloy_primitives::B256;
use rand::{TryRng as _, rngs::SysRng};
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
    Random(#[from] rand::rngs::SysError),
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
    /// A device keeps one home voter key, and the directory holds several.
    #[error("{0} holds more than one voter seed")]
    Several(std::path::PathBuf),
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
    let directory = home.join(VOTER_DIRECTORY);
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
            SysRng.try_fill_bytes(seed.as_mut())?;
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
        store_seed(home, staged_id, &seed)?;
    }

    Ok(StagedVoterKey {
        key_id: staged_id,
        enrollment,
    })
}

/// Directory of a node's ML-DSA-65 voter seeds, one file per key.
pub(crate) const VOTER_DIRECTORY: &str = "mldsa65-voters";

fn store_seed(home: &Path, id: B256, seed: &[u8; 32]) -> io::Result<()> {
    let directory = home.join(VOTER_DIRECTORY);
    fs::create_dir_all(&directory)?;
    // Only complete seeds may become visible to seed_files, even after a crash.
    let mut file = tempfile::NamedTempFile::new_in(&directory)?;
    vera_cli::validate_private_acl(file.as_file())?;
    file.write_all(seed)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(directory.join(format!("{}.seed", hex::encode(id))))?;
    #[cfg(unix)]
    {
        fs::File::open(&directory)?.sync_all()?;
        fs::File::open(home)?.sync_all()?;
    }
    Ok(())
}

/// This device's home voter key: the one seed in `home`'s voter directory,
/// created from operating-system randomness when there is none.
///
/// A home lists every device with a voter key of its own. The key never
/// leaves the device: only its public half goes into the genesis record or
/// an enrollment. The seed is durable before this returns, so a start
/// interrupted afterwards finds the same key.
pub fn device_voter_key(home: &Path) -> Result<SigningKey, VoterKeyError> {
    std::fs::create_dir_all(home)?;
    // Concurrent creators would choose different seed filenames, so no-clobber
    // alone cannot enforce one key per home. Hold through durable publication.
    let claim = fs::File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(home.join(".voter-hold"))?;
    claim.lock()?;
    let directory = home.join(VOTER_DIRECTORY);
    let seeds = seed_files(&directory)?;
    match seeds.as_slice() {
        [] => {}
        [path] => {
            let seed = read_voter_seed(path).map_err(|error| VoterKeyError::Read {
                key_id: B256::ZERO,
                source: Box::new(error),
            })?;
            let key = SigningKey::from_seed(&seed);
            let expected = format!("{}.seed", hex::encode(voter_key_id(&key.public_key())));
            if path.file_name().and_then(|name| name.to_str()) != Some(expected.as_str()) {
                return Err(VoterKeyError::WrongKey(voter_key_id(&key.public_key())));
            }
            return Ok(key);
        }
        _ => return Err(VoterKeyError::Several(directory)),
    }
    let mut seed = Zeroizing::new([0; 32]);
    SysRng.try_fill_bytes(seed.as_mut())?;
    let key = SigningKey::from_seed(&seed);
    store_seed(home, voter_key_id(&key.public_key()), &seed)?;
    #[cfg(feature = "fault-injection")]
    crate::crash::point(home, "voter-seed");
    Ok(key)
}

/// The seed files in a voter directory; none when it does not exist.
pub(crate) fn seed_files(directory: &Path) -> Result<Vec<std::path::PathBuf>, io::Error> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut seeds = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "seed")
        {
            seeds.push(path);
        }
    }
    seeds.sort();
    Ok(seeds)
}

/// Whether `home`'s voter directory holds the seed of a key `committee` lists
/// for a device other than `local`.
pub(crate) fn holds_foreign_seed(
    home: &Path,
    committee: &vera_domain::Mldsa65Checkpoint,
    local: &PublicKey,
) -> Result<bool, VoterKeyError> {
    for path in seed_files(&home.join(VOTER_DIRECTORY))? {
        let seed = read_voter_seed(&path).map_err(|error| VoterKeyError::Read {
            key_id: B256::ZERO,
            source: Box::new(error),
        })?;
        let key = SigningKey::from_seed(&seed).public_key();
        if committee
            .validators
            .iter()
            .any(|(identity, listed)| identity != local && *listed == key)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_first_enrollments_share_one_durable_home_voter() {
        let home = tempfile::tempdir().unwrap();
        let start = std::sync::Barrier::new(4);
        let keys = std::thread::scope(|scope| {
            let callers = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        device_voter_key(home.path()).unwrap().public_key()
                    })
                })
                .collect::<Vec<_>>();
            callers
                .into_iter()
                .map(|caller| caller.join().unwrap())
                .collect::<Vec<_>>()
        });
        let directory = home.path().join(VOTER_DIRECTORY);
        assert_eq!(seed_files(&directory).unwrap().len(), 1);
        let reopened = device_voter_key(home.path()).unwrap().public_key();
        assert!(keys.iter().all(|key| *key == reopened));
    }

    #[test]
    fn interrupted_staging_is_ignored_and_published_seeds_are_never_replaced() {
        let home = tempfile::tempdir().unwrap();
        let directory = home.path().join(VOTER_DIRECTORY);
        fs::create_dir(&directory).unwrap();
        let mut partial = tempfile::NamedTempFile::new_in(&directory).unwrap();
        partial.write_all(&[1; 4]).unwrap();
        let key = device_voter_key(home.path()).unwrap().public_key();
        let error = store_seed(home.path(), voter_key_id(&key), &[2; 32]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(seed_files(&directory).unwrap().len(), 1);
        assert_eq!(device_voter_key(home.path()).unwrap().public_key(), key);
    }
}
