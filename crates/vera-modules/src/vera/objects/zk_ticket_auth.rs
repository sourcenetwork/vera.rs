//! Owner-authorized, mutable ZK ticket-authorization side-record for one
//! existing [`ObjectKind::Document`] or [`ObjectKind::KeyDerivation`].
//!
//! Stored separately from that object's own content-addressed fields: a
//! [`ThresholdObject`] is write-once (its id is a hash of its own content),
//! but this record is explicitly mutable -- bumped `revision` on every
//! owner-authorized change, retired by deletion. See
//! `docs/zk-ticket-authorization.md` in orbis-rs.

use serde::{Deserialize, Serialize};

use super::{MAX_OBJECT_RECORD_BYTES, ObjectKind, VeraError, VeraModule};
use crate::acp::{AcpModule, delegated_operation::DelegatedOperation};
use crate::kv_store::ModuleKvStore;
use crate::types::{BlockExecCtx, TxExecCtx};

type Result<T> = std::result::Result<T, VeraError>;

fn invalid(error: impl std::fmt::Display) -> VeraError {
    VeraError::InvalidZkTicketAuth {
        reason: error.to_string(),
    }
}

/// The owner-supplied configuration half of a [`ZkTicketAuthRecord`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZkTicketAuthPayload {
    /// `C = H(protocol_domain, account_scope, K)`, hex-encoded. Public -- a
    /// commitment to the owner's secret `K`, never `K` itself.
    pub owner_secret_commitment: String,
    /// Identifies the approved ZK proof suite (e.g. "groth16-bls12-381-v1").
    pub suite_id: String,
    /// Identifies the approved circuit construction within `suite_id`.
    pub circuit_version: u64,
    /// The verifying key, hex-encoded, in the backend's own canonical form.
    pub verifying_key: String,
    /// Content-addressed digest (hex) of this configuration's proving
    /// artifacts, held in artifact storage elsewhere.
    pub proving_artifacts_digest: Option<String>,
    /// When true, a redemption against this object must *also* carry and
    /// independently verify a second, ACP-resolvable identity alongside
    /// the ticket itself -- see orbis-rs's `docs/zk-ticket-authorization.md`
    /// and `orbis_zk_ticket_core::ZkTicketAuth::require_acp`. Opaque to
    /// this module either way, same as every other field here -- the
    /// chain only stores and returns it, never interprets it. `#[serde(default)]`
    /// so an already-stored record predating this field (JSON, not
    /// protobuf -- this struct's own `deny_unknown_fields` only rejects
    /// *extra* fields, not missing ones) still deserializes, as `false`.
    #[serde(default)]
    pub require_acp: bool,
}

impl ZkTicketAuthPayload {
    fn validate(&self) -> Result<()> {
        if self.suite_id.is_empty() {
            return Err(invalid("missing suite_id"));
        }
        if self.owner_secret_commitment.is_empty()
            || hex::decode(&self.owner_secret_commitment).is_err()
        {
            return Err(invalid("owner_secret_commitment must be non-empty hex"));
        }
        if self.verifying_key.is_empty() || hex::decode(&self.verifying_key).is_err() {
            return Err(invalid("verifying_key must be non-empty hex"));
        }
        if let Some(digest) = &self.proving_artifacts_digest {
            hex::decode(digest).map_err(invalid)?;
        }
        Ok(())
    }
}

/// The stored ZK ticket-authorization side-record for one object id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZkTicketAuthRecord {
    pub object_id: String,
    /// Bumped on every owner-authorized change; absent is revision 0.
    pub revision: u64,
    pub payload: ZkTicketAuthPayload,
}

/// Request to install or update a [`ZkTicketAuthRecord`], as decoded from
/// the precompile's opaque `bytes request` for `setZkTicketAuth`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetZkTicketAuthRequest {
    pub object_id: String,
    /// Compare-and-swap precondition: 0 to install for the first time, or
    /// the revision the caller believes is current to update it.
    pub expected_revision: u64,
    pub payload: ZkTicketAuthPayload,
}

/// Request to delete a [`ZkTicketAuthRecord`], as decoded from the
/// precompile's opaque `bytes request` for `retireZkTicketAuth`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetireZkTicketAuthRequest {
    pub object_id: String,
    pub expected_revision: u64,
}

/// Store key for `object_id`'s side-record, exposed so clients can issue
/// certified reads against it directly (see `vera_client::zk_ticket_auth`).
pub fn zk_ticket_auth_key(object_id: &str) -> Vec<u8> {
    format!("orbis/zk_ticket_auth/v1/{object_id}").into_bytes()
}

impl VeraModule {
    /// Returns the installed side-record for `object_id`, or `None` if
    /// absent -- absence is the default, expected state for most objects,
    /// not a caller mistake.
    pub fn zk_ticket_auth(&self, object_id: &str) -> Result<Option<ZkTicketAuthRecord>> {
        self.store
            .get(&zk_ticket_auth_key(object_id))
            .map(|bytes| {
                if bytes.len() > MAX_OBJECT_RECORD_BYTES {
                    return Err(invalid("zk ticket auth record exceeds byte limit"));
                }
                serde_json::from_slice(&bytes).map_err(invalid)
            })
            .transpose()
    }

    /// The stored creator of `object_id`, found among this module's two
    /// kinds of ZK-ticket-authorizable object. The only authority check
    /// `set_zk_ticket_auth`/`retire_zk_ticket_auth` apply.
    fn zk_ticket_auth_target_creator(&self, object_id: &str) -> Result<String> {
        for kind in [ObjectKind::KeyDerivation, ObjectKind::Document] {
            if let Some(record) = self.threshold_object(kind, object_id)? {
                return Ok(record.creator);
            }
        }
        Err(invalid(
            "object_id is neither a key derivation nor a document",
        ))
    }

    /// Installs or updates the ZK ticket-authorization side-record for an
    /// existing key derivation or document. Authorized by comparing the
    /// delegation's actor against that target's own stored creator -- not
    /// an ACP policy check, since this is the object's owner managing their
    /// own configuration. `expected_revision` is a compare-and-swap
    /// precondition: 0 to install for the first time, or the revision the
    /// caller believes is current to update it.
    pub fn set_zk_ticket_auth(
        &mut self,
        acp: &mut AcpModule,
        context: &BlockExecCtx,
        submission: &TxExecCtx,
        token: &str,
        request: &SetZkTicketAuthRequest,
    ) -> Result<ZkTicketAuthRecord> {
        request.payload.validate()?;
        let object_id = request.object_id.as_str();
        let target_creator = self.zk_ticket_auth_target_creator(object_id)?;
        let operation = DelegatedOperation::SetZkTicketAuth(request);
        acp.with_delegation(
            self,
            context,
            submission,
            token,
            (operation.scope(), operation.digest().map_err(invalid)?),
            |_, vera, actor| {
                let write = || -> Result<(Vec<u8>, Vec<u8>, ZkTicketAuthRecord)> {
                    if actor.as_str() != target_creator {
                        return Err(VeraError::Unauthorized {
                            reason: "actor is not the creator of the target object".into(),
                        });
                    }
                    let current_revision = vera
                        .zk_ticket_auth(object_id)?
                        .map(|record| record.revision)
                        .unwrap_or(0);
                    if request.expected_revision != current_revision {
                        return Err(invalid(
                            "expected_revision does not match the current revision",
                        ));
                    }
                    let record = ZkTicketAuthRecord {
                        object_id: object_id.to_string(),
                        revision: current_revision + 1,
                        payload: request.payload.clone(),
                    };
                    let bytes = serde_json::to_vec(&record).map_err(invalid)?;
                    if bytes.len() > MAX_OBJECT_RECORD_BYTES {
                        return Err(invalid("zk ticket auth record exceeds byte limit"));
                    }
                    Ok((zk_ticket_auth_key(object_id), bytes, record))
                };
                let (key, bytes, result) =
                    write().map_err(|e| crate::acp::error::AcpError::State(e.to_string()))?;
                vera.store.put(&key, bytes);
                Ok(result)
            },
        )
        .map_err(invalid)
    }

    /// Deletes the ZK ticket-authorization side-record for an existing key
    /// derivation or document, authorized the same way as
    /// [`VeraModule::set_zk_ticket_auth`].
    pub fn retire_zk_ticket_auth(
        &mut self,
        acp: &mut AcpModule,
        context: &BlockExecCtx,
        submission: &TxExecCtx,
        token: &str,
        request: &RetireZkTicketAuthRequest,
    ) -> Result<()> {
        let object_id = request.object_id.as_str();
        let target_creator = self.zk_ticket_auth_target_creator(object_id)?;
        let operation = DelegatedOperation::RetireZkTicketAuth(request);
        acp.with_delegation(
            self,
            context,
            submission,
            token,
            (operation.scope(), operation.digest().map_err(invalid)?),
            |_, vera, actor| {
                let check = || -> Result<Vec<u8>> {
                    if actor.as_str() != target_creator {
                        return Err(VeraError::Unauthorized {
                            reason: "actor is not the creator of the target object".into(),
                        });
                    }
                    let existing = vera
                        .zk_ticket_auth(object_id)?
                        .ok_or_else(|| invalid("zk ticket auth record not found"))?;
                    if request.expected_revision != existing.revision {
                        return Err(invalid(
                            "expected_revision does not match the current revision",
                        ));
                    }
                    Ok(zk_ticket_auth_key(object_id))
                };
                let key = check().map_err(|e| crate::acp::error::AcpError::State(e.to_string()))?;
                vera.store.delete(&key);
                Ok(())
            },
        )
        .map_err(invalid)
    }
}
