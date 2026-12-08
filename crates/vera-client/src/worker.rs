//! Durable submission state shared by native service clients.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::{BlsSigner, ClientError};
use alloy_primitives::{Address, Bytes};
use serde::{Deserialize, Serialize};
use vera_domain::{ExecutionReceipt, FinalityTrust, NativeRequest, NativeTx, ReceiptResponse};
use zeroize::Zeroizing;

const MAX_WIRE_BYTES: usize = vera_domain::MAX_TX_BYTES;
const MAX_JOURNAL_BYTES: usize = 2 * MAX_WIRE_BYTES + 8192;

#[cfg(feature = "post-quantum")]
mod hybrid;
#[cfg(test)]
mod tests;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u8,
    deployment: u64,
    key_name: String,
    next_sequence: u64,
    pending: Option<Bytes>,
    #[cfg(feature = "post-quantum")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hybrid: Option<hybrid::Binding>,
}

/// Durable signing state for one worker, with an exclusive directory lock.
///
/// Private keys live in the supplied keyring. The journal holds key references
/// and signed requests. One unresolved request is retained until verified receipt
/// evidence allows the next sequence. Open and mutation methods perform blocking IO.
pub struct NativeWorker {
    _lock: File,
    path: PathBuf,
    signer: BlsSigner,
    journal: Journal,
}

impl std::fmt::Debug for NativeWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeWorker")
            .field("did", &self.did())
            .field("next_sequence", &self.next_sequence())
            .field("pending", &self.pending().is_some())
            .finish_non_exhaustive()
    }
}

fn failure(cause: impl std::fmt::Display) -> ClientError {
    ClientError::Worker(cause.to_string())
}

impl NativeWorker {
    /// Open an existing worker or create an independent key on first use.
    /// Key callbacks use the caller's durable secret store; writes must finish before returning.
    /// A missing key for an existing journal is an error, never a request to rotate.
    pub fn open<R, W>(
        directory: &Path,
        deployment: u64,
        read_key: impl Fn(&str) -> Result<Zeroizing<Vec<u8>>, R>,
        write_key: impl Fn(&str, &[u8]) -> Result<(), W>,
    ) -> Result<Self, ClientError>
    where
        R: std::fmt::Display,
        W: std::fmt::Display,
    {
        fs::create_dir_all(directory).map_err(failure)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).map_err(failure)?;
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options.open(directory.join("lock")).map_err(failure)?;
        lock.try_lock().map_err(failure)?;
        let path = directory.join("state.json");
        let (journal, signer) = match File::open(&path) {
            Ok(file) => {
                let mut bytes = Vec::new();
                file.take(MAX_JOURNAL_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
                    .map_err(failure)?;
                if bytes.len() > MAX_JOURNAL_BYTES {
                    return Err(failure("journal exceeds its byte limit"));
                }
                let journal: Journal = serde_json::from_slice(&bytes).map_err(failure)?;
                if journal.version != 1 || journal.deployment != deployment {
                    return Err(failure("journal version or deployment mismatch"));
                }
                let suffix = journal
                    .key_name
                    .strip_prefix("vera-worker-")
                    .ok_or_else(|| failure("invalid worker key name"))?;
                if suffix.len() != 32 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(failure("invalid worker key name"));
                }
                let key = read_key(&journal.key_name).map_err(failure)?;
                let signer = BlsSigner::from_secret_bytes(&key, deployment, journal.next_sequence)
                    .map_err(failure)?;
                journal.validate_pending(&signer)?;
                (journal, signer)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let signer = BlsSigner::random(deployment).map_err(failure)?;
                let journal = Journal {
                    version: 1,
                    deployment,
                    key_name: format!("vera-worker-{}", hex::encode(rand::random::<[u8; 16]>())),
                    next_sequence: 0,
                    pending: None,
                    #[cfg(feature = "post-quantum")]
                    hybrid: None,
                };
                write_key(
                    &journal.key_name,
                    &signer.secret_key_bytes().map_err(failure)?,
                )
                .map_err(failure)?;
                Self::persist(&path, &journal)?;
                (journal, signer)
            }
            Err(error) => return Err(failure(error)),
        };
        Ok(Self {
            _lock: lock,
            path,
            signer,
            journal,
        })
    }

    /// Stable signing identity, independent of the authorizing actor.
    pub fn did(&self) -> &str {
        self.signer.did()
    }

    /// Compressed BLS public key used to enroll this worker for hybrid commands.
    #[cfg(feature = "post-quantum")]
    pub const fn public_key(&self) -> &[u8; 48] {
        &self.signer.pubkey_bytes().0
    }

    /// Deployment to which all signed requests are bound.
    pub const fn deployment_id(&self) -> u64 {
        self.journal.deployment
    }

    /// Sequence reserved for the pending or next request.
    pub const fn next_sequence(&self) -> u64 {
        self.journal.next_sequence
    }

    /// Exact signed bytes to resubmit or resolve after an interrupted request.
    pub fn pending(&self) -> Option<&[u8]> {
        self.journal.pending.as_ref().map(|wire| wire.as_ref())
    }

    /// Persist signed bytes before the caller can submit them.
    /// An identical retry returns the stored bytes; another request must wait.
    pub fn prepare(&mut self, target: Address, calldata: Bytes) -> Result<&[u8], ClientError> {
        #[cfg(feature = "post-quantum")]
        if self.journal.hybrid.is_some() {
            return Err(failure("worker requires hybrid signing"));
        }
        if !self.matches_pending(target, &calldata)? {
            if calldata.len() > MAX_WIRE_BYTES {
                return Err(failure("request exceeds its byte limit"));
            }
            let wire = self
                .signer
                .sign_native_tx_with_sequence(target, calldata, self.journal.next_sequence)
                .map_err(failure)?;
            if wire.len() > MAX_WIRE_BYTES {
                return Err(failure("signed request exceeds its byte limit"));
            }
            let mut next = self.journal.clone();
            next.pending = Some(wire.into());
            self.replace_journal(next)?;
        }
        Ok(self.journal.pending.as_deref().expect("prepared request"))
    }

    fn matches_pending(&self, target: Address, calldata: &Bytes) -> Result<bool, ClientError> {
        let Some(wire) = &self.journal.pending else {
            return Ok(false);
        };
        let request = NativeRequest::decode_wire(wire).map_err(failure)?;
        let tx = request.native();
        if tx.target != target || &tx.calldata != calldata {
            return Err(failure(
                "a different request is awaiting confirmed execution",
            ));
        }
        Ok(true)
    }

    /// Advance only after verifying execution for the exact pending submission.
    /// Both successful and rejected executions consume their reserved sequence.
    pub fn acknowledge(
        &mut self,
        response: &ReceiptResponse,
        trusted: &impl FinalityTrust,
    ) -> Result<ExecutionReceipt, ClientError> {
        let wire = self
            .pending()
            .ok_or_else(|| failure("no pending request"))?;
        let hash = NativeRequest::decode_wire(wire)
            .map_err(failure)?
            .native()
            .tx_id()
            .0;
        let receipt = response
            .verify_with_finality(hash, trusted)
            .map_err(failure)?
            .clone();
        let mut next = self.journal.clone();
        next.next_sequence = next
            .next_sequence
            .checked_add(1)
            .ok_or_else(|| failure("sequence exhausted"))?;
        next.pending = None;
        self.replace_journal(next)?;
        Ok(receipt)
    }

    fn replace_journal(&mut self, next: Journal) -> Result<(), ClientError> {
        Self::persist(&self.path, &next)?;
        self.journal = next;
        Ok(())
    }

    fn persist(path: &Path, journal: &Journal) -> Result<(), ClientError> {
        let directory = path
            .parent()
            .ok_or_else(|| failure("missing journal directory"))?;
        let bytes = serde_json::to_vec(journal).map_err(failure)?;
        if bytes.len() > MAX_JOURNAL_BYTES {
            return Err(failure("journal exceeds its byte limit"));
        }
        let mut file = tempfile::NamedTempFile::new_in(directory).map_err(failure)?;
        file.write_all(&bytes).map_err(failure)?;
        file.as_file().sync_all().map_err(failure)?;
        file.persist(path).map_err(|e| failure(e.error))?;
        #[cfg(unix)]
        File::open(directory)
            .and_then(|dir| dir.sync_all())
            .map_err(failure)?;
        Ok(())
    }
}

impl Journal {
    fn validate_pending(&self, signer: &BlsSigner) -> Result<(), ClientError> {
        #[cfg(feature = "post-quantum")]
        if let Some(binding) = &self.hybrid {
            binding.validate()?;
        }
        let Some(wire) = &self.pending else {
            return Ok(());
        };
        if wire.len() > MAX_WIRE_BYTES {
            return Err(failure("pending request exceeds its byte limit"));
        }
        #[cfg(not(feature = "post-quantum"))]
        if wire.first() != Some(&vera_domain::NATIVE_TX_TYPE) {
            return Err(failure("worker does not support this native request type"));
        }
        let request = NativeRequest::decode_wire(wire).map_err(failure)?;
        let native = request.native();
        let expected = NativeTx::decode_wire(
            &signer
                .sign_native_tx_with_sequence(
                    native.target,
                    native.calldata.clone(),
                    self.next_sequence,
                )
                .map_err(failure)?,
        )
        .map_err(failure)?;
        if native.signing_data() != expected.signing_data() {
            return Err(failure("pending request does not match the worker state"));
        }
        // A hybrid request's BLS half signs the hybrid message, so its
        // signature is checked with the binding instead.
        #[cfg(feature = "post-quantum")]
        match (request, &self.hybrid) {
            (NativeRequest::Bls(native), None) if native == expected => {}
            (NativeRequest::Bls(_), None) => {
                return Err(failure("pending request does not match the worker state"));
            }
            (NativeRequest::Hybrid(hybrid), Some(binding)) => binding.verify(&hybrid)?,
            _ => return Err(failure("pending request and hybrid binding do not match")),
        }
        #[cfg(not(feature = "post-quantum"))]
        {
            let NativeRequest::Bls(native) = request;
            if native != expected {
                return Err(failure("pending request does not match the worker state"));
            }
        }
        Ok(())
    }
}
