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
use crate::acp::error::AcpError;
use crate::acp::types::{AccessRequest, Actor, Object, Operation, Subject};
use crate::acp::{AcpModule, PermissionBudget, delegated_operation::DelegatedOperation};
use crate::kv_store::ModuleKvStore;
use crate::types::{BlockExecCtx, TxExecCtx};
use vera_identity::Did;

type Result<T> = std::result::Result<T, VeraError>;

fn invalid(error: impl std::fmt::Display) -> VeraError {
    VeraError::InvalidZkTicketAuth {
        reason: error.to_string(),
    }
}

/// Converts the `AcpError` a `with_delegation` closure's result was wrapped
/// in (see `set_zk_ticket_auth`/`retire_zk_ticket_auth`'s inner `map_err`)
/// back into the caller-facing error, preserving `Unauthorized` as its own
/// distinct kind instead of collapsing every failure into
/// `InvalidZkTicketAuth`. `Refuse for AcpError`/`Refuse for VeraError`
/// (`dispatch/refusal.rs`) already map `Unauthorized` and
/// `InvalidZkTicketAuth` to different `RefusalKind`s -- a denied actor and a
/// worker presenting a malformed delegation or request are different
/// failures, and a caller needs to tell them apart.
fn outcome(error: AcpError) -> VeraError {
    match error {
        AcpError::Unauthorized { reason } => VeraError::Unauthorized { reason },
        other => invalid(other),
    }
}

/// Persists the revision past a `retire_zk_ticket_auth` deletion of
/// `object_id`'s main record, one past the revision retirement actually
/// read (see that function: it stores `existing.revision + 1`, not
/// `existing.revision` itself) -- so the exact revision a signed request
/// could have been prepared against right before retirement can never
/// again satisfy any later request's compare-and-swap, including
/// retirement's own. Without that +1, a `set_zk_ticket_auth` signed and
/// held back (a still-valid delegation, an unused operation identity)
/// before retirement, expecting the very revision retirement reads, would
/// still match this tombstone afterward and silently reinstall the
/// retired authorization. A later `set_zk_ticket_auth` reinstalling the
/// same `object_id` for real reads this value as the revision to present,
/// continuing the counter past it rather than resetting to 1. Never
/// deleted; unlike `zk_ticket_auth_key`, not exposed for client reads --
/// it is an internal continuity marker, not part of the record's own
/// content.
fn zk_ticket_auth_tombstone_key(object_id: &str) -> Vec<u8> {
    format!("orbis/zk_ticket_auth/v1/tombstone/{object_id}").into_bytes()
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
///
/// `budget` meters only the `update_zk_ticket_auth` permission fallback:
/// `query_object_owner` is a direct, bounded-cost registration lookup, but
/// the fallback is a real policy-graph traversal, so a non-owner actor
/// could otherwise force arbitrarily expensive evaluation work for the
/// flat dispatch cost of a write. The caller (`dispatch/vera.rs`) sizes
/// `budget` from its own remaining gas and bills what it actually consumed.
fn ensure_zk_ticket_auth_authorized(
    acp: &AcpModule,
    policy_id: &str,
    resource: &str,
    object_id: &str,
    actor: &Did,
    budget: &PermissionBudget,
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
        .query_verify_access_request_with_budget(policy_id, &access, budget)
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

    /// `object_id`'s revision for a `set_zk_ticket_auth` compare-and-swap:
    /// the installed record's own revision if one exists, else one past
    /// the last revision a prior installation reached before being
    /// retired (see `zk_ticket_auth_tombstone_key` on why one past it, not
    /// that revision itself), else 0 for an `object_id` that has never had
    /// a side-record at all.
    fn last_known_revision(&self, object_id: &str) -> Result<u64> {
        if let Some(record) = self.zk_ticket_auth(object_id)? {
            return Ok(record.revision);
        }
        self.store
            .get(&zk_ticket_auth_tombstone_key(object_id))
            .map(|bytes| serde_json::from_slice::<u64>(&bytes).map_err(invalid))
            .transpose()
            .map(|revision| revision.unwrap_or(0))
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
    /// current to update it -- or, for an `object_id` that was previously
    /// retired, the value `last_known_revision` now reads for it (one past
    /// the revision it was retired at), never 0 again.
    pub fn set_zk_ticket_auth(
        &mut self,
        acp: &mut AcpModule,
        context: &BlockExecCtx,
        submission: &TxExecCtx,
        token: &str,
        request: &SetZkTicketAuthRequest,
        budget: &PermissionBudget,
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
                    ensure_zk_ticket_auth_authorized(
                        acp, &policy_id, &resource, object_id, actor, budget,
                    )?;
                    let current_revision = vera.last_known_revision(object_id)?;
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
                let (key, bytes, result) = write().map_err(|e| match e {
                    VeraError::Unauthorized { reason } => AcpError::Unauthorized { reason },
                    other => AcpError::State(other.to_string()),
                })?;
                vera.store.put(&key, bytes);
                Ok(result)
            },
        )
        .map_err(outcome)
    }

    /// Deletes the ZK ticket-authorization side-record for an existing key
    /// derivation or document, authorized the same way as
    /// [`VeraModule::set_zk_ticket_auth`]. Preserves its last revision
    /// past the deletion -- see `zk_ticket_auth_tombstone_key`.
    pub fn retire_zk_ticket_auth(
        &mut self,
        acp: &mut AcpModule,
        context: &BlockExecCtx,
        submission: &TxExecCtx,
        token: &str,
        request: &RetireZkTicketAuthRequest,
        budget: &PermissionBudget,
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
                let check = || -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
                    ensure_zk_ticket_auth_authorized(
                        acp, &policy_id, &resource, object_id, actor, budget,
                    )?;
                    let existing = vera
                        .zk_ticket_auth(object_id)?
                        .ok_or_else(|| invalid("zk ticket auth record not found"))?;
                    if request.expected_revision != existing.revision {
                        return Err(invalid(
                            "expected_revision does not match the current revision",
                        ));
                    }
                    // +1, not `existing.revision` itself: see
                    // `zk_ticket_auth_tombstone_key`'s doc comment for why a
                    // bare copy of the revision retirement just read would
                    // let a signed, held-back request from right before
                    // retirement reinstall the retired authorization.
                    let tombstone =
                        serde_json::to_vec(&(existing.revision + 1)).map_err(invalid)?;
                    Ok((
                        zk_ticket_auth_key(object_id),
                        zk_ticket_auth_tombstone_key(object_id),
                        tombstone,
                    ))
                };
                let (key, tombstone_key, tombstone) = check().map_err(|e| match e {
                    VeraError::Unauthorized { reason } => AcpError::Unauthorized { reason },
                    other => AcpError::State(other.to_string()),
                })?;
                vera.store.delete(&key);
                vera.store.put(&tombstone_key, tombstone);
                Ok(())
            },
        )
        .map_err(outcome)
    }
}
