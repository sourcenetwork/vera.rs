//! Owner-authorized, mutable ZK ticket-authorization side-record for one
//! existing [`ObjectKind::Document`] or [`ObjectKind::KeyDerivation`].
//!
//! Stored separately from that object's own content-addressed fields: a
//! [`ThresholdObject`] is write-once (its id is a hash of its own content),
//! but this record is explicitly mutable -- bumped `revision` on every
//! owner-authorized change, retired by deletion. See
//! `docs/zk-ticket-authorization.md` in orbis-rs.

use super::{
    MAX_OBJECT_RECORD_BYTES, ObjectKind, RetireZkTicketAuthRequest, SetZkTicketAuthRequest,
    ThresholdObject, VeraError, VeraModule, ZkTicketAuthPayload, ZkTicketAuthRecord,
    zk_ticket_auth_key,
};
use crate::acp::types::{AccessRequest, Actor, Object, Operation, Subject};
use crate::acp::{AcpModule, delegated_operation::DelegatedOperation};
use crate::kv_store::ModuleKvStore;
use crate::types::{BlockExecCtx, TxExecCtx};
use vera_identity::Did;

type Result<T> = std::result::Result<T, VeraError>;

fn invalid(error: impl std::fmt::Display) -> VeraError {
    VeraError::InvalidZkTicketAuth {
        reason: error.to_string(),
    }
}

/// Pure request/record validation, kept beside the chain logic that calls
/// it even though the types themselves live in `objects::types` (see that
/// module for why).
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

/// Full authority check `set_zk_ticket_auth`/`retire_zk_ticket_auth`
/// apply: `actor` is allowed either as the target's registered ACP owner
/// (no policy schema change required to use this), or as whichever actor
/// the target's own `policy_id` grants the `update_zk_ticket_auth`
/// permission on `(resource, object_id)` -- real ACP-governed delegation
/// (a declared permission and relation, granted through ACP's own
/// `SetRelationship` command) instead of a bespoke field on this record,
/// so a policy's own relation graph is the only place "who besides the
/// owner can manage this" is ever recorded. A policy that never declares
/// this permission on the resource simply has no non-owner delegation
/// available; any error along either path (including "permission not
/// found", or the policy not existing at all) is treated the same as an
/// ordinary denial, not propagated raw -- only the final outcome is ever
/// surfaced to the caller.
fn ensure_zk_ticket_auth_authorized(
    acp: &AcpModule,
    policy_id: &str,
    resource: &str,
    object_id: &str,
    actor: &Did,
) -> Result<()> {
    let object = Object {
        resource: resource.to_string(),
        id: object_id.to_string(),
    };
    let is_owner = acp
        .query_object_owner(policy_id, &object)
        .map(|(is_registered, record)| {
            is_registered
                && record.is_some_and(|rec| {
                    matches!(&rec.relationship.subject, Subject::Actor(owner) if owner.id.as_str() == actor.as_str())
                })
        })
        .unwrap_or(false);
    if is_owner {
        return Ok(());
    }

    let access = AccessRequest {
        actor: Actor(actor.clone()),
        operations: vec![Operation {
            object,
            permission: "update_zk_ticket_auth".into(),
        }],
    };
    if acp
        .query_verify_access_request(policy_id, &access)
        .unwrap_or(false)
    {
        return Ok(());
    }
    Err(VeraError::Unauthorized {
        reason: "actor is not authorized to update zk_ticket_auth for the target object".into(),
    })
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

    /// The policy_id and resource of `object_id`, found among this
    /// module's two kinds of ZK-ticket-authorizable object -- what
    /// `ensure_zk_ticket_auth_authorized` checks actor's authority
    /// against.
    fn zk_ticket_auth_target(&self, object_id: &str) -> Result<(String, String)> {
        for kind in [ObjectKind::KeyDerivation, ObjectKind::Document] {
            if let Some(record) = self.threshold_object(kind, object_id)? {
                return Ok(match &record.object {
                    ThresholdObject::Document(d) => (d.policy_id.clone(), d.resource.clone()),
                    ThresholdObject::KeyDerivation(d) => (d.policy_id.clone(), d.resource.clone()),
                });
            }
        }
        Err(invalid(
            "object_id is neither a key derivation nor a document",
        ))
    }

    /// Installs or updates the ZK ticket-authorization side-record for an
    /// existing key derivation or document. Authorized by requiring the
    /// delegation's actor to be either the target's registered ACP owner,
    /// or an actor the target's own policy_id grants
    /// `update_zk_ticket_auth` on (see `ensure_zk_ticket_auth_authorized`)
    /// -- not a bare creator comparison: this is the object's ACP owner
    /// (who may delegate routine rotation to others purely through that
    /// policy's own relation graph) managing their own configuration.
    /// `expected_revision` is a compare-and-swap precondition: 0 to
    /// install for the first time, or the revision the caller believes is
    /// current to update it.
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
        let (policy_id, resource) = self.zk_ticket_auth_target(object_id)?;
        let operation = DelegatedOperation::SetZkTicketAuth(request);
        acp.with_delegation(
            self,
            context,
            submission,
            token,
            (operation.scope(), operation.digest().map_err(invalid)?),
            |acp, vera, actor| {
                let write = || -> Result<(Vec<u8>, Vec<u8>, ZkTicketAuthRecord)> {
                    ensure_zk_ticket_auth_authorized(acp, &policy_id, &resource, object_id, actor)?;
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
        let (policy_id, resource) = self.zk_ticket_auth_target(object_id)?;
        let operation = DelegatedOperation::RetireZkTicketAuth(request);
        acp.with_delegation(
            self,
            context,
            submission,
            token,
            (operation.scope(), operation.digest().map_err(invalid)?),
            |acp, vera, actor| {
                let check = || -> Result<Vec<u8>> {
                    ensure_zk_ticket_auth_authorized(acp, &policy_id, &resource, object_id, actor)?;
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
