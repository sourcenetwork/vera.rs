//! Offline migration of the solo validator's two plaintext key files.

use std::{fs, io, io::Read as _, path::Path};

use alloy_primitives::B256;
use commonware_codec::DecodeExt as _;
use commonware_cryptography::{Hasher as _, Sha256, Signer as _, ed25519::PrivateKey};
use zeroize::Zeroizing;

use super::{EmbedError, directory};
use crate::{
    FileSecretStore, SoloDeployment, SoloError, SoloKeys, read_solo_public_genesis,
    solo::CUSTODY_MARKER,
};

const FILES: [&str; 2] = ["validator.key", "secrets.json"];

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Migration {
    version: u8,
    genesis: B256,
    legacy: [B256; 2],
}

/// Check whether an initialized solo deployment completed custody migration.
///
/// An absent marker returns false. Malformed or foreign evidence and any
/// remaining plaintext key file are errors. This check opens no locks and
/// writes nothing.
pub fn has_migrated_legacy_solo_custody(
    home: &Path,
    expected_genesis: B256,
) -> Result<bool, EmbedError> {
    let Some(record) = read_migration(&home.join(CUSTODY_MARKER))? else {
        return Ok(false);
    };
    check_marker(&record, expected_genesis)?;
    verify_genesis(home, expected_genesis)?;
    for name in FILES {
        let path = home.join(name);
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                return Err(refused(
                    "legacy plaintext key files remain after the custody marker",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io(&path, error)),
        }
    }
    Ok(true)
}

/// Move an offline solo validator's legacy key files into protected host custody.
///
/// The caller supplies the independently expected native genesis ID. The custody
/// callback must durably create or verify its protected record and return the
/// keys read from that record. On first use it receives the checked legacy keys.
/// On retry after Vera committed its migration marker it receives no legacy
/// keys and must return the existing protected ones. It must reject a mismatch,
/// including when its own write succeeded during a prior attempt but Vera did
/// not write its marker.
///
/// Vera holds both directory claims during the callback. The callback must not
/// start Vera or write its directory. Vera validates the keys it reads back
/// before durably recording the migration, then unlinks the verified plaintext
/// inputs. Repeating a completed migration returns the same deployment for
/// [`super::EmbeddedConfig::adopt`].
pub fn migrate_legacy_solo_custody(
    home: &Path,
    expected_genesis: B256,
    custody: impl FnOnce(B256, Option<&SoloKeys>) -> anyhow::Result<SoloKeys>,
) -> Result<SoloDeployment, EmbedError> {
    migrate(home, expected_genesis, custody, |_, _| Ok(()))
}

/// Move a running deployment's legacy custody offline after checking that it
/// can resume with the locally certified ML-DSA voter for its next block.
///
/// This requires the pinned schedule, voter seed and certified validator
/// transport seed to be present locally. A recorded validator retirement prevents this active-mode migration.
#[cfg(feature = "post-quantum")]
pub fn migrate_legacy_mldsa65_solo_custody(
    home: &Path,
    expected_genesis: B256,
    pin: crate::Mldsa65ActivationPin,
    transport: &crate::TransportSeed,
    custody: impl FnOnce(B256, Option<&SoloKeys>) -> anyhow::Result<SoloKeys>,
) -> Result<SoloDeployment, EmbedError> {
    migrate(home, expected_genesis, custody, |public, keys| {
        verify_active_voter(home, public, &pin, transport, keys)
    })
}

fn migrate(
    home: &Path,
    expected_genesis: B256,
    custody: impl FnOnce(B256, Option<&SoloKeys>) -> anyhow::Result<SoloKeys>,
    preflight: impl Fn(&crate::SoloPublicGenesis, &SoloKeys) -> anyhow::Result<()>,
) -> Result<SoloDeployment, EmbedError> {
    if !fs::symlink_metadata(home)
        .map_err(|error| io(home, error))?
        .is_dir()
    {
        return Err(refused("validator data path must be a directory"));
    }
    let _claim = directory::claim(home)?;
    let storage = home.join("commonware");
    let _storage = match fs::symlink_metadata(&storage) {
        Ok(metadata) if metadata.is_dir() => Some(directory::claim_storage(&storage)?),
        Ok(_) => return Err(refused("consensus storage path must be a directory")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(io(&storage, error)),
    };
    let public = verify_genesis(home, expected_genesis)?;
    let marker = home.join(CUSTODY_MARKER);
    let migration = read_migration(&marker)?;
    let snapshots = fingerprints(home)?;
    let (migration, legacy) = match migration {
        Some(record) => {
            check_marker(&record, expected_genesis)?;
            check_fingerprints(snapshots, record.legacy)?;
            (record, None)
        }
        None => {
            let [Some(validator), Some(secrets)] = snapshots else {
                return Err(refused(
                    "both legacy key files are required before custody is recorded",
                ));
            };
            let validator_path = home.join(FILES[0]);
            let mut bytes = Zeroizing::new(Vec::with_capacity(33));
            vera_cli::open_private(&validator_path)
                .and_then(|file| file.take(33).read_to_end(&mut bytes))
                .map_err(|error| io(&validator_path, error))?;
            let key = PrivateKey::decode(commonware_codec::Copying(bytes.as_slice()))
                .map_err(|_| refused("legacy validator key does not decode"))?;
            let secrets_path = home.join(FILES[1]);
            check_secret_fields(&secrets_path)?;
            let shares = FileSecretStore::load(secrets_path)
                .map_err(|_| refused("legacy consensus secret store does not decode"))?;
            let share = shares.solo_custody_share(&key.public_key()).map_err(|_| {
                refused("legacy consensus secrets are not a reconstructable solo share")
            })?;
            let legacy = SoloKeys::new(key, share);
            crate::solo::verify_solo_custody(&public.record, &legacy)?;
            (
                Migration {
                    version: 1,
                    genesis: expected_genesis,
                    legacy: [validator, secrets],
                },
                Some(legacy),
            )
        }
    };

    if let Some(keys) = &legacy {
        preflight(&public, keys).map_err(EmbedError::CustodyPreflight)?;
    }

    let keys = custody(expected_genesis, legacy.as_ref())
        .map_err(|_| refused("protected custody was not committed and read back"))?;
    crate::solo::verify_solo_custody(&public.record, &keys)?;
    if legacy.is_none() && snapshots.iter().any(Option::is_some) {
        preflight(&public, &keys).map_err(EmbedError::CustodyPreflight)?;
    }
    if let Some(original) = &legacy {
        if keys.validator_key().as_slice() != original.validator_key().as_slice()
            || keys.share().as_slice() != original.share().as_slice()
        {
            return Err(refused("protected custody differs from the legacy keys"));
        }
        // A callback must leave the sources untouched. Check both again before
        // committing a marker that would permit missing legacy files on retry.
        if fingerprints(home)? != snapshots {
            return Err(refused("legacy key files changed during protected custody"));
        }
        write_migration(&marker, &migration)?;
    }

    // A previous attempt may have renamed its marker and failed while
    // syncing the directory. Make that marker durable before any unlink.
    vera_cli::sync_parent(&marker).map_err(|error| io(&marker, error))?;
    let remaining = fingerprints(home)?;
    check_fingerprints(remaining, migration.legacy)?;
    for (name, fingerprint) in FILES.into_iter().zip(remaining) {
        if fingerprint.is_some() {
            let path = home.join(name);
            fs::remove_file(&path).map_err(|error| io(&path, error))?;
            vera_cli::sync_parent(&path).map_err(|error| io(&path, error))?;
        }
    }
    Ok(SoloDeployment::new(public.record, keys))
}

#[cfg(feature = "post-quantum")]
fn verify_active_voter(
    home: &Path,
    public: &crate::SoloPublicGenesis,
    pin: &crate::Mldsa65ActivationPin,
    transport: &crate::TransportSeed,
    keys: &SoloKeys,
) -> anyhow::Result<()> {
    use anyhow::Context as _;
    use commonware_consensus::types::Epoch;
    use vera_client::administration::{Mldsa65EvidenceStore, Mldsa65ScheduleAnchor};
    use vera_domain::BlockId;

    anyhow::ensure!(
        crate::voter_retirement::VoterRetirement::load(home)?.is_none(),
        "the local validator has a recorded retirement"
    );
    let installed = crate::read_mldsa65_activation_pin(home)?;
    anyhow::ensure!(
        installed.as_ref().is_none_or(|installed| installed == pin),
        "the supplied ML-DSA pin differs from the installed pin"
    );
    let genesis_id = B256::from(public.genesis_id);
    let history = crate::FinalizedHistory::open_stored(&home.join("history"), &genesis_id, None)?;
    let height = history
        .head_height()
        .checked_add(1)
        .context("next height overflows")?;
    let epoch = height / public.blocks_per_epoch.get();
    anyhow::ensure!(
        epoch >= pin.epoch.get(),
        "ML-DSA finality is not yet active"
    );
    let through_epoch = pin
        .archive
        .as_ref()
        .map_or(epoch, |archive| epoch.max(archive.through_epoch.get()));
    let anchor = Mldsa65ScheduleAnchor {
        genesis: BlockId(genesis_id),
        epoch_length: public.blocks_per_epoch,
        historical_key: public.consensus_key,
        activation_commitment: pin.commitment,
    };
    let schedule = Mldsa65EvidenceStore::new(home.join("committee-evidence"))
        .restore(&anchor, through_epoch)?;
    anyhow::ensure!(
        schedule.activation_epoch() == pin.epoch.get(),
        "the archived ML-DSA activation differs from its pin"
    );
    let activation = crate::activation::Activation::from_verified_schedule(&schedule)?;
    let next_epoch = Epoch::new(epoch);
    let identity = keys.public_key();
    let key_id = activation
        .voter_key_id(next_epoch, &identity)
        .context("the local validator has no certified ML-DSA voter for its next block")?;
    activation.load_voter(
        next_epoch,
        &identity,
        &home.join("mldsa65-voters").join(format!("{key_id}.seed")),
    )?;
    let genesis = serde_json::from_slice(&public.record)?;
    crate::validator_transport::verify_active_custody(
        home,
        (BlockId(genesis_id), public.blocks_per_epoch),
        epoch,
        &genesis,
        &identity,
        transport,
        &schedule,
    )
}

fn check_marker(record: &Migration, genesis: B256) -> Result<(), EmbedError> {
    if record.version != 1 || record.genesis != genesis {
        return Err(refused(
            "migration marker names a different version or deployment",
        ));
    }
    Ok(())
}

fn verify_genesis(home: &Path, expected: B256) -> Result<crate::SoloPublicGenesis, EmbedError> {
    let public = read_solo_public_genesis(home)?;
    if B256::from(public.genesis_id) != expected {
        return Err(refused(
            "native genesis differs from the expected deployment",
        ));
    }
    Ok(public)
}

fn check_secret_fields(path: &Path) -> Result<(), EmbedError> {
    use serde::de::IgnoredAny;

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyFields {
        #[serde(rename = "shares")]
        _shares: IgnoredAny,
        #[serde(rename = "seeds")]
        _seeds: IgnoredAny,
        #[serde(rename = "dealings")]
        _dealings: IgnoredAny,
    }

    let file = vera_cli::open_private(path).map_err(|error| io(path, error))?;
    serde_json::from_reader::<_, LegacyFields>(file)
        .map_err(|_| refused("legacy consensus secret store contains unsupported fields"))?;
    Ok(())
}

fn fingerprints(home: &Path) -> Result<[Option<B256>; 2], EmbedError> {
    let mut result = [None, None];
    for (slot, name) in result.iter_mut().zip(FILES) {
        let path = home.join(name);
        let Some(mut file) = private_file(&path)? else {
            continue;
        };
        let mut hash = Sha256::default();
        hash.update(b"vera/legacy-solo-custody/v1\0");
        hash.update(name.as_bytes());
        hash.update(b"\0");
        let mut buffer = Zeroizing::new([0u8; 8192]);
        loop {
            let size = file
                .read(buffer.as_mut())
                .map_err(|error| io(&path, error))?;
            if size == 0 {
                break;
            }
            hash.update(&buffer[..size]);
        }
        let (_, digest) = hash.finalize();
        *slot = Some(digest.0.into());
    }
    Ok(result)
}

fn check_fingerprints(found: [Option<B256>; 2], expected: [B256; 2]) -> Result<(), EmbedError> {
    if found
        .into_iter()
        .zip(expected)
        .any(|(held, retired)| held.is_some_and(|value| value != retired))
    {
        return Err(refused("legacy key files differ from the custody marker"));
    }
    Ok(())
}

fn private_file(path: &Path) -> Result<Option<fs::File>, EmbedError> {
    match vera_cli::open_private(path) {
        Ok(file) => Ok(Some(file)),
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                && matches!(fs::symlink_metadata(path), Err(missing) if missing.kind() == io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(error) => Err(io(path, error)),
    }
}

fn read_migration(path: &Path) -> Result<Option<Migration>, EmbedError> {
    let Some(file) = private_file(path)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(1025)
        .read_to_end(&mut bytes)
        .map_err(|error| io(path, error))?;
    if bytes.len() > 1024 {
        return Err(refused("custody migration marker exceeds its size limit"));
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| refused("invalid custody migration marker"))
}

fn write_migration(path: &Path, record: &Migration) -> Result<(), EmbedError> {
    let parent = path
        .parent()
        .expect("migration marker has a home directory");
    let mut staged = tempfile::NamedTempFile::new_in(parent).map_err(|error| io(path, error))?;
    vera_cli::validate_private_acl(staged.as_file()).map_err(|error| io(path, error))?;
    serde_json::to_writer(staged.as_file_mut(), record)
        .map_err(|_| refused("cannot encode custody migration marker"))?;
    staged
        .as_file()
        .sync_all()
        .map_err(|error| io(path, error))?;
    staged
        .persist(path)
        .map_err(|error| io(path, error.error))?;
    vera_cli::sync_parent(path).map_err(|error| io(path, error))
}

fn io(path: &Path, source: io::Error) -> EmbedError {
    SoloError::Io {
        path: path.to_owned(),
        source,
    }
    .into()
}

const fn refused(reason: &'static str) -> EmbedError {
    EmbedError::CustodyMigration(reason)
}
