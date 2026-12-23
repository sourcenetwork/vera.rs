//! ACP module — Zanzibar-style access control policies.

/// Solidity ABI interface for the ACP precompile.
// alloy-sol-types 1.7 generates 8-argument builder functions for multi-arg
// solidity methods, tripping clippy::too_many_arguments inside the macro.
#[cfg(feature = "abi")]
#[allow(clippy::too_many_arguments)]
pub mod abi;
#[cfg(feature = "runtime")]
mod amendment_history;
#[cfg(feature = "runtime")]
pub mod catalogue;
#[cfg(feature = "runtime")]
mod command_auxiliary;
#[cfg(feature = "runtime")]
mod command_budget;
#[cfg(feature = "runtime")]
mod command_context;
#[cfg(feature = "runtime")]
mod command_list;
/// Maximum commands in one delegated command list.
pub const MAX_POLICY_COMMAND_LIST: usize = 64;
#[cfg(feature = "runtime")]
mod command_stamp;
#[cfg(feature = "runtime")]
mod command_storage;
#[cfg(feature = "runtime")]
pub use command_budget::CommandBudget;
#[cfg(feature = "runtime")]
mod commitment_expiry;
#[cfg(feature = "runtime")]
mod commitment_lookup;
#[cfg(feature = "runtime")]
mod commitment_storage;
#[cfg(feature = "runtime")]
mod index_validation;
#[cfg(feature = "runtime")]
mod lifecycle;
#[cfg(feature = "runtime")]
mod management;
#[cfg(feature = "runtime")]
mod metadata;
#[cfg(feature = "runtime")]
mod object_archive;
#[cfg(feature = "runtime")]
mod object_cleanup;
#[cfg(feature = "runtime")]
mod object_pairs;
#[cfg(feature = "runtime")]
pub mod object_state;
#[cfg(feature = "runtime")]
pub mod pages;
#[cfg(feature = "runtime")]
mod policy_create;
/// The DID that owns policies seeded by `AcpModule::initialize_policies`
/// at a daemon's genesis.
pub const GENESIS_POLICY_CREATOR: &str = "did:key:zVeraGenesisSeed";
#[cfg(feature = "runtime")]
pub use policy_create::{PlacedPolicy, PolicySeed};
#[cfg(feature = "runtime")]
mod policy_create_budget;
#[cfg(feature = "runtime")]
pub use policy_create_budget::PolicyCreateBudget;
#[cfg(feature = "runtime")]
mod policy_edit;
#[cfg(feature = "runtime")]
mod policy_edit_budget;
#[cfg(feature = "runtime")]
pub use policy_edit_budget::PolicyEditBudget;
#[cfg(feature = "runtime")]
mod permission_budget;
#[cfg(feature = "runtime")]
mod policy_listing;
#[cfg(feature = "runtime")]
pub use permission_budget::PermissionBudget;
#[cfg(feature = "runtime")]
mod query_budget;
#[cfg(feature = "runtime")]
pub use query_budget::QueryBudget;
#[cfg(feature = "runtime")]
mod parent_registration;
#[cfg(feature = "runtime")]
mod registration;
#[cfg(feature = "runtime")]
mod registration_queries;
#[cfg(feature = "runtime")]
mod relation_cleanup;
#[cfg(feature = "runtime")]
mod relation_edits;
pub mod relation_generations;
#[cfg(feature = "runtime")]
mod relation_restoration;
#[cfg(feature = "runtime")]
pub mod relationship_index;
#[cfg(feature = "runtime")]
mod relationship_mutations;
#[cfg(feature = "runtime")]
mod relationship_queries;
#[cfg(feature = "runtime")]
mod relinquishment;
#[cfg(feature = "runtime")]
mod restoration;
#[cfg(feature = "runtime")]
mod retirement;
#[cfg(feature = "runtime")]
mod retirement_cleanup;
#[cfg(feature = "runtime")]
mod spelling;
#[cfg(feature = "runtime")]
pub use registration_queries::{MAX_REGISTRATION_LEAF_BYTES, MAX_REGISTRATION_OBJECTS};
#[cfg(feature = "runtime")]
pub mod decision;
#[cfg(feature = "runtime")]
mod decision_cleanup;
pub mod delegated_operation;
#[cfg(feature = "runtime")]
mod delegation;
/// ACP error types.
pub mod error;
#[cfg(all(test, feature = "runtime"))]
mod test_nonce;
#[cfg(all(test, feature = "runtime"))]
pub(crate) use test_nonce::fresh_nonce;
/// Permission evaluation over vera's records with acp's evaluator.
#[cfg(feature = "runtime")]
pub mod evaluation;
/// Key prefixes and builders for ACP KV storage.
#[cfg(feature = "runtime")]
pub mod keys;
#[cfg(feature = "runtime")]
pub mod operation;
#[cfg(feature = "runtime")]
mod operation_budget;
#[cfg(feature = "runtime")]
mod operation_lead;
/// The policy hash and the policy id derived from it.
pub mod policy_id;
#[cfg(feature = "runtime")]
pub use operation_lead::POLICY_OPERATION_LEAD_KEY;
pub use policy_id::predict_policy_id;
#[cfg(feature = "runtime")]
pub mod read_capture;
pub mod record_error;
#[cfg(feature = "runtime")]
pub mod record_store;
pub mod relationship_values;
/// ACP domain types.
pub mod types;

#[cfg(feature = "runtime")]
use imbl::OrdMap;
#[cfg(feature = "runtime")]
use std::sync::Arc;

#[cfg(feature = "runtime")]
use ::acp::domain::{ProcessedPolicy, Relationship};
#[cfg(feature = "runtime")]
use ::acp::policy::Compiled;
#[cfg(feature = "runtime")]
use command_stamp::CommandStamp;
use error::AcpError;
#[cfg(feature = "runtime")]
use sha2::{Digest, Sha256};
#[cfg(feature = "runtime")]
use vera_identity::Did;

#[cfg(feature = "runtime")]
use crate::kv_store::{InMemoryKvStore, ModuleKvStore};
#[cfg(feature = "runtime")]
use crate::types::{BlockExecCtx, Duration, Timestamp, TxExecCtx};
#[cfg(feature = "runtime")]
use types::{
    AccessDecision, AccessRequest, AcpParams, Actor, AmendmentEvent, DecisionParams,
    GenerateCommitmentResult, Object, ObjectSelector, PolicyCmd, PolicyCmdResult, PolicyHash,
    PolicyMarshalingType, PolicyNonce, PolicyRecord, PolicySpecification, RecordMetadata,
    RegistrationProof, RegistrationsCommitment, RelationGenerations, RelationPair,
    RelationSelector, RelationshipRecord, RelationshipSelector, SubjectSelector, SuppliedMetadata,
};

type Result<T> = std::result::Result<T, AcpError>;

/// A processed policy from YAML, under a test's chosen ID.
#[cfg(all(test, feature = "runtime"))]
pub(crate) fn test_policy(id: &str, yaml: &str) -> ProcessedPolicy {
    let mut policy = ::acp::policy::compile_text(yaml, None, None)
        .unwrap()
        .policy;
    policy.id = id.into();
    policy
}

/// Whether a compiled policy declares a relation or permission, for tests.
#[cfg(all(test, feature = "runtime"))]
pub(crate) trait Declares {
    fn declares(&self, resource: &str, relation: &str) -> bool;
}

#[cfg(all(test, feature = "runtime"))]
impl Declares for Compiled {
    fn declares(&self, resource: &str, relation: &str) -> bool {
        self.policy
            .resources
            .iter()
            .filter(|declared| declared.name.as_str() == resource)
            .any(|declared| {
                declared.owner.name.as_str() == relation
                    || declared
                        .relations
                        .iter()
                        .any(|r| r.name.as_str() == relation)
                    || declared
                        .permissions
                        .iter()
                        .any(|p| p.name.as_str() == relation)
            })
    }
}

/// Maximum encoded source bytes accepted by policy creation and replacement.
pub const MAX_POLICY_DEFINITION_BYTES: usize = 64 << 10;

/// Access Control Policy module.
///
/// Manages Zanzibar-style relation tuples, policy CRUD, object registration,
/// and access checks. Business logic lives here; precompile and native-tx
/// shims are thin wrappers that decode arguments and forward to these methods.
///
/// # KV store layout
///
/// ```text
/// "policy/objs/" + policy_id                           → PolicyRecord (serde_json)
/// "policy/retired/" + policy_id                         → RetiredPolicy (Borsh)
/// "policy/cleanup/queue/" + BE(sequence)                → policy_id
/// "policy/cleanup/counter"                             → u64 BE
/// "relationship/v5/" + policy_id + "/" + pair + storage_key → RelationshipRecord (serde_json)
/// "relation_state/" + policy_id + "/" + index_key       → pair counts, current directories, retired names
/// "relation_cleanup/queue/" + BE(sequence)             → RelationJob (serde_json)
/// "relinquished/" + policy_id + "/" + hex(resource) + "/" + hex(object_id) + "/" + hex(actor digest) → empty
/// "access_decision/" + decision_id                     → AccessDecision (Borsh)
/// "decision_cleanup/cursor"                           → last inspected decision key
/// "commitment/objs/" + BE(id)                          → RegistrationsCommitment (Borsh)
/// "commitment/counter/id"                              → u64 BE
/// "amendment_event/objs/" + BE(id)                     → AmendmentEvent (Borsh)
/// "amendment_event/counter/id"                         → u64 BE
/// "p_acp"                                              → AcpParams (Borsh)
/// ```
///
/// `policies` caches each live policy's compiled model, populated on
/// `create_policy` / `edit_policy`. Forks share immutable models and unchanged
/// map branches.
#[cfg(feature = "runtime")]
#[derive(Clone, Debug)]
pub struct AcpModule {
    store: InMemoryKvStore,
    policies: OrdMap<String, Arc<Compiled>>,
}

#[cfg(feature = "runtime")]
fn relation_state_error(error: record_error::RecordError) -> AcpError {
    AcpError::State(error.to_string())
}

#[cfg(feature = "runtime")]
impl Default for AcpModule {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "runtime")]
impl AcpModule {
    /// Create a new ACP module instance.
    pub fn new() -> Self {
        Self {
            store: InMemoryKvStore::default(),
            policies: OrdMap::new(),
        }
    }

    /// Read access to the underlying KV store (for serialization).
    pub const fn store(&self) -> &InMemoryKvStore {
        &self.store
    }

    /// Reconstruct from a deserialized store, rebuilding the zanzibar cache.
    pub fn from_store(store: InMemoryKvStore) -> Self {
        let mut policies = OrdMap::new();
        for (_, value) in store.prefix_iter(keys::POLICY_PREFIX) {
            if let Ok(record) = serde_json::from_slice::<PolicyRecord>(value)
                && let Ok(compiled) = evaluation::compile(&record)
            {
                policies.insert(record.policy.id.to_string(), Arc::new(compiled));
            }
        }
        Self { store, policies }
    }

    // ── Msg handlers ────────────────────────────────────────────────────

    /// Evaluate an access check and persist the decision.
    pub fn check_access(
        &mut self,
        creator: &Did,
        policy_id: &str,
        access_request: &AccessRequest,
        block: &BlockExecCtx,
        tx: &TxExecCtx,
    ) -> Result<AccessDecision> {
        self.check_access_with_budget(
            creator,
            policy_id,
            access_request,
            block,
            tx,
            &PermissionBudget::new(u64::MAX),
        )
    }

    /// Record a decision after reserving request, evaluation and encoded-write work.
    #[allow(clippy::too_many_arguments)]
    pub fn check_access_with_budget(
        &mut self,
        creator: &Did,
        policy_id: &str,
        access_request: &AccessRequest,
        block: &BlockExecCtx,
        tx: &TxExecCtx,
        budget: &PermissionBudget,
    ) -> Result<AccessDecision> {
        let result =
            self.check_access_metered(creator, policy_id, access_request, block, tx, budget);
        budget.finish(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn check_access_metered(
        &mut self,
        creator: &Did,
        policy_id: &str,
        access_request: &AccessRequest,
        block: &BlockExecCtx,
        tx: &TxExecCtx,
        budget: &PermissionBudget,
    ) -> Result<AccessDecision> {
        if tx.signer != creator.as_str()
            || block.timestamp.block_height == 0
            || block.timestamp.seconds == 0
        {
            return Err(AcpError::InvalidAccessRequest {
                reason: "invalid decision execution context".into(),
            });
        }
        budget.request(policy_id, creator.as_str(), access_request)?;
        let access_request = &*spelling::access_request(access_request);
        let creator = &crate::actor::canonical(creator);
        let expected = decision::DecisionRequest {
            deployment_id: block.deployment_id,
            policy_id: policy_id.into(),
            creator: creator.to_string(),
            creator_sequence: tx.sequence,
            request: access_request.clone(),
        };
        let decision_id = expected.id()?;
        self.evaluate_permission_request(policy_id, access_request, budget, true)?;

        let decision = AccessDecision {
            id: decision_id,
            policy_id: policy_id.to_string(),
            creator: creator.to_string(),
            creator_acc_sequence: tx.sequence,
            operations: access_request.operations.clone(),
            actor: access_request.actor.0.to_string(),
            params: DecisionParams {
                decision_expiration_delta: 100,
                ticket_expiration_delta: 100,
                proof_expiration_delta: 50,
            },
            creation_time: block.timestamp.clone(),
            issued_height: block.timestamp.block_height,
        };

        let key = keys::access_decision_key(&decision.id);
        let bytes = budget.records.encode_borsh(&key, &decision)?;
        self.store.put(&key, bytes);
        Ok(decision)
    }

    /// Execute context-free command logic. Runtime callers use `execute_policy_cmd`
    /// to retain authenticated submission metadata and registration priority.
    pub fn direct_policy_cmd(
        &mut self,
        creator: &Did,
        policy_id: &str,
        cmd: PolicyCmd,
    ) -> Result<PolicyCmdResult> {
        self.direct_policy_cmd_with_budget(creator, policy_id, cmd, &CommandBudget::new(u64::MAX))
    }

    /// Execute a command with shared input and management authorization accounting.
    pub fn direct_policy_cmd_with_budget(
        &mut self,
        creator: &Did,
        policy_id: &str,
        cmd: PolicyCmd,
        budget: &CommandBudget,
    ) -> Result<PolicyCmdResult> {
        let mut candidate = self.clone();
        let result = budget.finish(candidate.apply_policy_cmd(
            creator,
            policy_id,
            cmd,
            &CommandStamp::default(),
            budget,
        ))?;
        *self = candidate;
        Ok(result)
    }

    fn apply_policy_cmd(
        &mut self,
        creator: &Did,
        policy_id: &str,
        mut cmd: PolicyCmd,
        stamp: &CommandStamp,
        budget: &CommandBudget,
    ) -> Result<PolicyCmdResult> {
        budget.input(creator.as_str().len().saturating_add(policy_id.len()))?;
        budget.encoded_input(&cmd)?;
        self.charge_policy_read(policy_id, budget)?;
        let policy = &self.query_policy(policy_id)?;
        if crate::bulletin::is_sealed_reader_policy(policy)
            && matches!(
                &cmd,
                PolicyCmd::RegisterObject(_)
                    | PolicyCmd::RegisterObjectWithRelationships { .. }
                    | PolicyCmd::RegisterUnderParent { .. }
                    | PolicyCmd::CommitRegistrations { .. }
                    | PolicyCmd::RevealRegistration { .. }
            )
        {
            return Err(AcpError::Unauthorized {
                reason: "only Bulletin can register a sealed namespace".into(),
            });
        }
        spelling::command(&mut cmd);
        let creator = &crate::actor::canonical(creator);
        let object_id = match &cmd {
            PolicyCmd::SetRelationship(rel)
            | PolicyCmd::DeleteRelationship(rel)
            | PolicyCmd::SetRelationshipWithOperation {
                relationship: rel, ..
            }
            | PolicyCmd::DeleteRelationshipIfOwned {
                relationship: rel, ..
            } => Some(rel.object.id.as_str()),
            PolicyCmd::TransferObject { object: obj, .. }
            | PolicyCmd::RegisterObject(obj)
            | PolicyCmd::RegisterObjectWithRelationships { object: obj, .. }
            | PolicyCmd::RegisterUnderParent { object: obj, .. }
            | PolicyCmd::ArchiveObject(obj)
            | PolicyCmd::UnarchiveObject(obj) => Some(obj.id.as_str()),
            PolicyCmd::RevealRegistration { proof, .. } => Some(proof.object.id.as_str()),
            PolicyCmd::CommitRegistrations { .. } | PolicyCmd::FlagHijackAttempt { .. } => None,
        };
        if object_id == Some("") {
            return Err(AcpError::InvalidAccessRequest {
                reason: "object ID must not be empty".into(),
            });
        }
        match cmd {
            PolicyCmd::SetRelationship(rel) => {
                self.cmd_set_relationship(creator, policy, rel, stamp, budget)
            }
            PolicyCmd::SetRelationshipWithOperation {
                relationship,
                operation,
            } => {
                if operation == [0; 32] {
                    return Err(AcpError::InvalidAccessRequest {
                        reason: "empty grant operation ID".into(),
                    });
                }
                let mut tagged = stamp.clone();
                tagged.supplied = SuppliedMetadata::for_operation(operation);
                self.cmd_set_relationship(creator, policy, relationship, &tagged, budget)
            }
            PolicyCmd::DeleteRelationship(rel) => {
                self.cmd_delete_relationship(creator, policy, rel, None, budget)
            }
            PolicyCmd::DeleteRelationshipIfOwned {
                relationship,
                operation,
            } => {
                if operation == [0; 32] {
                    return Err(AcpError::InvalidAccessRequest {
                        reason: "empty grant operation ID".into(),
                    });
                }
                self.cmd_delete_relationship(creator, policy, relationship, Some(operation), budget)
            }
            PolicyCmd::TransferObject { object, new_owner } => self
                .transfer_object_with_budget(creator, policy_id, &object, &new_owner.0, budget)
                .map(|record| PolicyCmdResult::TransferObject { record }),
            PolicyCmd::RegisterObject(obj) => self
                .cmd_register_object(creator, policy, obj, Vec::new(), stamp, budget)
                .map(|(record, _)| PolicyCmdResult::RegisterObject { record }),
            PolicyCmd::RegisterObjectWithRelationships {
                object,
                relationships,
            } => self
                .cmd_register_object(creator, policy, object, relationships, stamp, budget)
                .map(
                    |(record, relationships)| PolicyCmdResult::RegisterObjectWithRelationships {
                        record,
                        relationships,
                    },
                ),
            PolicyCmd::RegisterUnderParent { object, parent } => {
                self.register_under_parent(creator, policy, object, parent, stamp, budget)
            }
            PolicyCmd::ArchiveObject(obj) => {
                self.cmd_archive_object(creator, policy_id, obj, budget)
            }
            PolicyCmd::UnarchiveObject(obj) => {
                self.cmd_unarchive_object(creator, policy_id, obj, budget)
            }
            PolicyCmd::CommitRegistrations { commitment } => {
                self.cmd_commit_registrations(creator, policy_id, commitment, stamp, budget)
            }
            PolicyCmd::RevealRegistration {
                registrations_commitment_id,
                proof,
            } => self.cmd_reveal_registration(
                creator,
                policy,
                registrations_commitment_id,
                proof,
                stamp,
                budget,
            ),
            PolicyCmd::FlagHijackAttempt { event_id } => {
                self.cmd_flag_hijack_attempt(creator, policy_id, event_id, budget)
            }
        }
    }

    // ── Query handlers ──────────────────────────────────────────────────

    /// Fetch a policy by ID.
    pub fn query_policy(&self, id: &str) -> Result<PolicyRecord> {
        self.get_policy_record(id)?
            .ok_or_else(|| AcpError::PolicyNotFound { id: id.to_string() })
    }

    /// Read and validate a policy after reserving its encoded key/value work.
    pub fn query_policy_with_budget(&self, id: &str, budget: &QueryBudget) -> Result<PolicyRecord> {
        let key = keys::policy_key(id);
        let value = self.store.get_ref(&key);
        budget.read(&key, value)?;
        value
            .map(|bytes| Self::decode_policy_record(id, bytes))
            .transpose()?
            .ok_or_else(|| AcpError::PolicyNotFound { id: id.to_string() })
    }

    /// Verify an access request without recording a decision.
    pub fn query_verify_access_request(
        &self,
        policy_id: &str,
        access_request: &AccessRequest,
    ) -> Result<bool> {
        self.query_verify_access_request_with_budget(
            policy_id,
            access_request,
            &PermissionBudget::new(u64::MAX),
        )
    }

    /// Evaluate permissions with one shared allowance across every requested operation.
    pub fn query_verify_access_request_with_budget(
        &self,
        policy_id: &str,
        access_request: &AccessRequest,
        budget: &PermissionBudget,
    ) -> Result<bool> {
        budget.request(policy_id, "", access_request)?;
        let result = self.evaluate_permission_request(policy_id, access_request, budget, false);
        budget.finish(result)
    }

    fn evaluate_permission_request(
        &self,
        policy_id: &str,
        request: &AccessRequest,
        budget: &PermissionBudget,
        decision: bool,
    ) -> Result<bool> {
        let capture = read_capture::ReadCapture::with_budget(
            self.store.clone(),
            read_capture::PERMISSION_READ_LIMITS,
            budget.clone(),
        );
        let evaluation = evaluation::evaluation(
            capture,
            policy_id,
            self.policies.get(policy_id),
            Some(budget.clone()),
        )
        .map_err(|error| budget.evaluation_error(error))?
        .ok_or_else(|| AcpError::PolicyNotFound {
            id: policy_id.into(),
        })?;
        for op in &request.operations {
            let granted = evaluation
                .check(&op.object, &op.permission, &request.actor.0)
                .map_err(|error| budget.evaluation_error(error))?;
            if !granted {
                if decision {
                    return Err(AcpError::Unauthorized {
                        reason: format!(
                            "actor {} denied {} on {}:{}",
                            request.actor.0, op.permission, op.object.resource, op.object.id
                        ),
                    });
                }
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Validate a policy definition without storing it: whether it is valid,
    /// why not, and the processed policy.
    pub fn query_validate_policy(
        &self,
        policy: &str,
        marshal_type: PolicyMarshalingType,
    ) -> Result<(bool, String, Option<ProcessedPolicy>)> {
        match Self::validate_policy_definition(policy, marshal_type) {
            Ok(compiled) => Ok((true, String::new(), Some(compiled.policy))),
            Err(error) => Ok((false, error.to_string(), None)),
        }
    }

    /// Compile a policy definition without reading or changing module state.
    pub fn validate_policy_definition(
        policy: &str,
        marshal_type: PolicyMarshalingType,
    ) -> Result<Compiled> {
        Self::compile_policy(policy, &marshal_type, None).map(|(compiled, _)| compiled)
    }

    /// Compiles a definition and returns it with its policy hash. The
    /// policy's id is acp's content hash until the caller names it.
    fn compile_policy(
        policy: &str,
        marshal_type: &PolicyMarshalingType,
        required: Option<PolicySpecification>,
    ) -> Result<(Compiled, PolicyHash)> {
        policy_id::compile_policy(policy, marshal_type, required)
    }

    fn check_definition(policy: &str, marshal_type: &PolicyMarshalingType) -> Result<()> {
        policy_id::check_definition(policy, marshal_type)
    }

    /// Fetch a previously recorded access decision by ID.
    pub fn query_access_decision(&self, id: &str) -> Result<Option<AccessDecision>> {
        self.get_access_decision(id)
    }

    /// Check if an object is registered and return its owner.
    pub fn query_object_owner(
        &self,
        policy_id: &str,
        object: &Object,
    ) -> Result<(bool, Option<RelationshipRecord>)> {
        if self.get_policy_record(policy_id)?.is_none() {
            return Ok((false, None));
        }
        let owner_rec = self.registration_owner_record(policy_id, object)?;

        match owner_rec {
            Some(rec) if !rec.archived => Ok((true, Some(rec))),
            _ => Ok((false, None)),
        }
    }

    /// Find registration commitments matching a commitment byte value.
    pub fn query_registrations_commitment_by_commitment(
        &self,
        commitment: &[u8],
    ) -> Result<Vec<RegistrationsCommitment>> {
        self.filter_commitments_by_commitment(commitment)
    }

    /// Generate a Merkle commitment and per-object proofs.
    pub fn query_generate_commitment(
        &self,
        policy_id: &str,
        objects: &[Object],
        actor: &types::Actor,
    ) -> Result<GenerateCommitmentResult> {
        let actor = &Actor(crate::actor::canonical(&actor.0));
        Self::validate_commitment_input(policy_id, objects, actor.0.as_str())?;

        if !self.policies.contains_key(policy_id) {
            return Err(AcpError::PolicyNotFound {
                id: policy_id.to_string(),
            });
        }

        for obj in objects {
            self.validate_registration_object(policy_id, obj)?;
            self.ensure_object_unregistered(policy_id, obj)?;
        }

        Self::generate_registration_commitment(policy_id, objects, actor)
    }

    /// List amendment events flagged as hijack attempts for a policy.
    pub fn query_hijack_attempts_by_policy(&self, policy_id: &str) -> Result<Vec<AmendmentEvent>> {
        if self.get_policy_record(policy_id)?.is_none() {
            return Ok(Vec::new());
        }
        self.list_hijack_events_by_policy(policy_id)
    }

    /// Return current module parameters.
    pub fn query_params(&self) -> Result<AcpParams> {
        self.get_params()
    }

    // ── Lifecycle hooks ─────────────────────────────────────────────────

    /// End-of-block hook: expire commitments and collect retired or expired records.
    pub fn end_blocker(
        &mut self,
        block_ctx: &BlockExecCtx,
    ) -> Result<Vec<RegistrationsCommitment>> {
        let mut candidate = self.clone();
        candidate.prune_operations(block_ctx.timestamp.seconds)?;
        candidate.prune_access_decisions(block_ctx)?;
        let expired = candidate.expire_commitments(&block_ctx.timestamp)?;
        let mut budget = retirement_cleanup::Budget::new();
        let collectors = [
            Self::collect_retired_policies,
            Self::collect_retired_relations,
            Self::collect_retired_objects,
        ];
        let first = (block_ctx.timestamp.block_height % 3) as usize;
        for offset in 0..collectors.len() {
            collectors[(first + offset) % collectors.len()](&mut candidate, &mut budget)?;
        }
        *self = candidate;
        Ok(expired)
    }

    // ── Storage access methods ──────────────────────────────────────────

    // ── Storage — Policy records ─────────────────────────────────────────

    fn get_policy_record(&self, id: &str) -> Result<Option<PolicyRecord>> {
        self.store
            .get_ref(&keys::policy_key(id))
            .map(|bytes| Self::decode_policy_record(id, bytes))
            .transpose()
    }

    fn decode_policy_record(id: &str, bytes: &[u8]) -> Result<PolicyRecord> {
        let record: PolicyRecord = serde_json::from_slice(bytes)
            .map_err(|error| AcpError::State(format!("invalid policy record: {error}")))?;
        if record.policy.id.as_str() != id {
            return Err(AcpError::State("policy record identity mismatch".into()));
        }
        record
            .relations
            .validate(&record.policy)
            .map_err(relation_state_error)?;
        Ok(record)
    }

    fn set_policy_record(&mut self, id: &str, record: &PolicyRecord) {
        let bytes = serde_json::to_vec(record).expect("serialize PolicyRecord");
        self.store.put(&keys::policy_key(id), bytes);
    }

    // ── Storage — Relationships ──────────────────────────────────────────

    #[cfg(test)]
    fn get_relationship(
        &self,
        policy_id: &str,
        relationship: &Relationship,
    ) -> Result<Option<RelationshipRecord>> {
        let Some(policy) = self.get_policy_record(policy_id)? else {
            return Ok(None);
        };
        self.relationship_in(&policy, relationship, None)
    }

    // Commands decode their policy once; each use still reserves the record read.
    fn charge_policy_read(&self, policy_id: &str, budget: &CommandBudget) -> Result<()> {
        let key = keys::policy_key(policy_id);
        budget
            .permissions
            .records
            .read(&key, self.store.get_ref(&key))
    }

    fn relationship_in(
        &self,
        policy: &PolicyRecord,
        relationship: &Relationship,
        budget: Option<&CommandBudget>,
    ) -> Result<Option<RelationshipRecord>> {
        let policy_id = policy.policy.id.as_str();
        if let Some(budget) = budget {
            self.charge_policy_read(policy_id, budget)?;
        }
        let Ok(pair) = policy.relations.pair(relationship) else {
            return Ok(None);
        };
        let incarnation =
            self.relationship_incarnation_with_budget(policy_id, relationship, budget)?;
        let key = keys::relationship_generation_key(
            policy_id,
            pair,
            &keys::relationship_storage_key(relationship, incarnation),
        );
        let bytes = self.store.get_ref(&key);
        if let Some(budget) = budget {
            budget.permissions.records.read(&key, bytes)?;
        }
        bytes
            .map(|bytes| {
                let record: RelationshipRecord = serde_json::from_slice(bytes)
                    .map_err(|e| AcpError::State(format!("invalid relationship record: {e}")))?;
                if record.policy_id != policy_id
                    || record.relationship != *relationship
                    || record.generations != pair
                    || record.incarnation != incarnation
                {
                    return Err(AcpError::State(
                        "relationship record identity mismatch".into(),
                    ));
                }
                Ok(record)
            })
            .transpose()
    }

    fn relationship_incarnation_with_budget(
        &self,
        policy: &str,
        relationship: &Relationship,
        budget: Option<&CommandBudget>,
    ) -> Result<u64> {
        if relationship.relation.as_str() == ::acp::domain::OWNER_RELATION {
            return Ok(0);
        }
        let (resource, object_id) = (
            relationship.object.resource.as_str(),
            relationship.object.id.as_str(),
        );
        object_state::validate_key(policy, resource, object_id).map_err(relation_state_error)?;
        let key = object_state::key(policy, resource, object_id);
        let value = self.store.get_ref(&key);
        if let Some(budget) = budget {
            budget.permissions.records.read(&key, value)?;
        }
        value
            .map_or(Ok(0), object_state::decode)
            .map_err(relation_state_error)
    }

    fn relationship_pair(
        &self,
        policy: &PolicyRecord,
        relationship: &Relationship,
        budget: &CommandBudget,
    ) -> Result<RelationPair> {
        self.charge_policy_read(policy.policy.id.as_str(), budget)?;
        policy
            .relations
            .pair(relationship)
            .map_err(relation_state_error)
    }

    #[cfg(test)]
    fn set_relationship(&mut self, record: &RelationshipRecord) -> Result<()> {
        relationship_mutations::put(&mut self.store, record).map_err(relation_state_error)
    }

    #[cfg(test)]
    fn has_relationship(&self, policy_id: &str, storage_key: &str) -> bool {
        self.store
            .has(&keys::relationship_key(policy_id, storage_key))
    }

    // ── Storage — Params ─────────────────────────────────────────────────

    fn get_params(&self) -> Result<AcpParams> {
        self.store.get_ref(keys::PARAMS_KEY).map_or_else(
            || Ok(AcpParams::default()),
            |bytes| {
                borsh::from_slice(bytes)
                    .map_err(|e| AcpError::State(format!("invalid ACP parameters: {e}")))
            },
        )
    }

    pub(crate) fn set_params(&mut self, params: &AcpParams) -> Result<()> {
        let bytes =
            borsh::to_vec(params).map_err(|e| AcpError::State(format!("serialize params: {e}")))?;
        self.store.put(keys::PARAMS_KEY, bytes);
        Ok(())
    }

    // ── Storage — Access decisions ───────────────────────────────────────

    fn get_access_decision(&self, id: &str) -> Result<Option<AccessDecision>> {
        self.store
            .get_ref(&keys::access_decision_key(id))
            .map(|bytes| {
                let decision = AccessDecision::decode_record(bytes)?;
                if decision.id != id {
                    return Err(AcpError::State("access decision identity mismatch".into()));
                }
                Ok(decision)
            })
            .transpose()
    }

    // ── Storage — Commitments ────────────────────────────────────────────

    #[cfg(test)]
    fn commitment_objs_prefix() -> Vec<u8> {
        [keys::COMMITMENT_PREFIX, keys::OBJS_SUBPREFIX].concat()
    }

    // ── Storage — Amendment events ───────────────────────────────────────

    fn amendment_event_objs_prefix() -> Vec<u8> {
        [keys::AMENDMENT_EVENT_PREFIX, keys::OBJS_SUBPREFIX].concat()
    }

    // ── PolicyCmd variant handlers ───────────────────────────────────────

    fn cmd_set_relationship(
        &mut self,
        creator: &Did,
        policy_record: &PolicyRecord,
        rel: Relationship,
        stamp: &CommandStamp,
        budget: &CommandBudget,
    ) -> Result<PolicyCmdResult> {
        let policy_id = policy_record.policy.id.as_str();
        let policy =
            self.policies
                .get(policy_id)
                .cloned()
                .ok_or_else(|| AcpError::PolicyNotFound {
                    id: policy_id.to_string(),
                })?;

        // Ownership is established at registration; an existing owner cannot mint
        // a second owner via set (matches defradb's owner-reservation guard).
        if rel.relation.as_str() == ::acp::domain::OWNER_RELATION {
            return Err(AcpError::Unauthorized {
                reason: "the owner relation cannot be set".into(),
            });
        }

        ::acp::policy::validate_relationship(&policy.policy, &policy.model, &rel).map_err(
            |error| AcpError::InvalidAccessRequest {
                reason: error.to_string(),
            },
        )?;
        relationship_values::check_actors(&rel)?;

        if !self.check_management_authority_with_budget(
            creator,
            policy_id,
            &relationship_values::object(&rel),
            rel.relation.as_str(),
            budget,
        )? {
            return Err(AcpError::Unauthorized {
                reason: format!(
                    "{} is not authorized to set relation '{}' on '{}/{}'",
                    creator, rel.relation, rel.object.resource, rel.object.id
                ),
            });
        }

        self.check_link(creator, policy_record, &policy, &rel, budget)?;
        self.insert_authorized_relationship(creator, policy_record, rel, stamp, budget)
    }

    fn insert_authorized_relationship(
        &mut self,
        creator: &Did,
        policy_record: &PolicyRecord,
        rel: Relationship,
        stamp: &CommandStamp,
        budget: &CommandBudget,
    ) -> Result<PolicyCmdResult> {
        let policy_id = policy_record.policy.id.as_str();
        if let Some(mut record) = self.relationship_in(policy_record, &rel, Some(budget))? {
            // A later independent grant adopts the tuple. A retry of a
            // tagged operation never takes ownership of an existing grant.
            if record.supplied_metadata.grant_operation().is_some()
                && stamp.supplied.grant_operation().is_none()
            {
                record.supplied_metadata = stamp.supplied.clone();
                record.metadata = stamp.metadata(creator);
                self.set_relationship_with_budget(&record, budget)?;
            }
            return Ok(PolicyCmdResult::SetRelationship {
                record_existed: true,
                record,
            });
        }

        let record = RelationshipRecord {
            incarnation: self.relationship_incarnation_with_budget(
                policy_id,
                &rel,
                Some(budget),
            )?,
            generations: self.relationship_pair(policy_record, &rel, budget)?,
            supplied_metadata: stamp.supplied.clone(),
            policy_id: policy_id.to_string(),
            relationship: rel,
            archived: false,
            metadata: stamp.metadata(creator),
        };

        self.set_relationship_with_budget(&record, budget)?;

        Ok(PolicyCmdResult::SetRelationship {
            record_existed: false,
            record,
        })
    }

    fn cmd_delete_relationship(
        &mut self,
        creator: &Did,
        policy: &PolicyRecord,
        rel: Relationship,
        operation: Option<[u8; 32]>,
        budget: &CommandBudget,
    ) -> Result<PolicyCmdResult> {
        let policy_id = policy.policy.id.as_str();
        // Ownership is established at registration and cannot be stripped via a
        // relationship delete (matches defradb).
        if rel.relation.as_str() == ::acp::domain::OWNER_RELATION {
            return Err(AcpError::Unauthorized {
                reason: "the owner relation cannot be deleted".into(),
            });
        }

        // Revocation requires the same management authority as granting, so an
        // arbitrary signer cannot revoke a grant or strip a cross-object edge.
        if !self.check_management_authority_with_budget(
            creator,
            policy_id,
            &relationship_values::object(&rel),
            rel.relation.as_str(),
            budget,
        )? {
            return Err(AcpError::Unauthorized {
                reason: format!(
                    "{} is not authorized to delete relation '{}' on '{}/{}'",
                    creator, rel.relation, rel.object.resource, rel.object.id
                ),
            });
        }

        let existing = self.relationship_in(policy, &rel, Some(budget))?;
        let existing = existing.filter(|record| {
            operation.is_none_or(|id| {
                record.metadata.owner_did == creator.as_str()
                    && record.supplied_metadata.grant_operation() == Some(id)
            })
        });
        let record_found = existing.is_some();
        if let Some(record) = existing {
            let key = keys::relationship_generation_key(
                policy_id,
                record.generations,
                &keys::relationship_storage_key(&record.relationship, record.incarnation),
            );
            self.remove_relationship_key_with_budget(&key, budget)?;
        }

        Ok(PolicyCmdResult::DeleteRelationship { record_found })
    }

    fn ensure_object_unregistered(&self, policy_id: &str, obj: &Object) -> Result<()> {
        self.ensure_object_unregistered_with_budget(policy_id, obj, None)
    }

    fn ensure_object_unregistered_with_budget(
        &self,
        policy_id: &str,
        obj: &Object,
        budget: Option<&CommandBudget>,
    ) -> Result<()> {
        // Archiving preserves ownership; only unarchive may reactivate it.
        let owner_prefix = keys::relation_prefix(&obj.resource, &obj.id, "owner", 0);
        let scan_prefix = keys::relationship_storage_prefix(policy_id, &owner_prefix);
        if let Some(budget) = budget {
            budget.permissions.records.read(&scan_prefix, None)?;
        }
        if let Some((key, value)) = self.store.prefix_iter(&scan_prefix).next() {
            if let Some(budget) = budget {
                budget.permissions.records.read(key, Some(value))?;
            }
            return Err(AcpError::ObjectAlreadyRegistered {
                resource: obj.resource.clone(),
                object_id: obj.id.clone(),
            });
        }
        Ok(())
    }

    fn validate_registration_object(&self, policy_id: &str, obj: &Object) -> Result<()> {
        let policy = self
            .policies
            .get(policy_id)
            .ok_or_else(|| AcpError::PolicyNotFound {
                id: policy_id.to_string(),
            })?;

        if obj.resource == ::acp::domain::ACTOR_RESOURCE {
            return Err(AcpError::Unauthorized {
                reason: "actor records cannot be registered as objects".into(),
            });
        }
        if !policy
            .policy
            .resources
            .iter()
            .any(|resource| resource.name.as_str() == obj.resource)
        {
            return Err(AcpError::InvalidAccessRequest {
                reason: format!("resource '{}' not defined in policy", obj.resource),
            });
        }

        Ok(())
    }

    fn cmd_unarchive_object(
        &mut self,
        creator: &Did,
        policy_id: &str,
        obj: Object,
        budget: &CommandBudget,
    ) -> Result<PolicyCmdResult> {
        if !self.policies.contains_key(policy_id) {
            return Err(AcpError::PolicyNotFound {
                id: policy_id.into(),
            });
        }
        let mut rec = self
            .registration_owner_record_with_budget(policy_id, &obj, Some(budget))?
            .ok_or_else(|| AcpError::ObjectNotRegistered {
                resource: obj.resource.clone(),
                object_id: obj.id.clone(),
            })?;

        if rec.metadata.owner_did != creator.to_string() {
            return Err(AcpError::Unauthorized {
                reason: format!(
                    "{} is not the previous owner of '{}/{}'",
                    creator, obj.resource, obj.id
                ),
            });
        }

        let was_archived = rec.archived;
        rec.archived = false;

        self.set_relationship_with_budget(&rec, budget)?;

        Ok(PolicyCmdResult::UnarchiveObject {
            record: rec,
            relationship_modified: was_archived,
        })
    }

    fn cmd_commit_registrations(
        &mut self,
        creator: &Did,
        policy_id: &str,
        commitment: Vec<u8>,
        stamp: &CommandStamp,
        budget: &CommandBudget,
    ) -> Result<PolicyCmdResult> {
        if !self.policies.contains_key(policy_id) {
            return Err(AcpError::PolicyNotFound {
                id: policy_id.to_string(),
            });
        }

        if commitment.len() != 32 {
            return Err(AcpError::InvalidProof {
                reason: format!(
                    "commitment must be exactly 32 bytes, got {}",
                    commitment.len()
                ),
            });
        }

        budget
            .permissions
            .records
            .read(keys::PARAMS_KEY, self.store.get_ref(keys::PARAMS_KEY))?;
        let params = self.get_params()?;

        let mut reg_commitment = RegistrationsCommitment {
            id: 0,
            policy_id: policy_id.to_string(),
            commitment,
            expired: false,
            validity: params.registrations_commitment_validity,
            metadata: stamp.metadata(creator),
        };

        self.create_commitment_with_budget(&mut reg_commitment, Some(budget))?;

        Ok(PolicyCmdResult::CommitRegistrations {
            registrations_commitment: reg_commitment,
        })
    }

    fn cmd_reveal_registration(
        &mut self,
        creator: &Did,
        policy: &PolicyRecord,
        commitment_id: u64,
        proof: RegistrationProof,
        stamp: &CommandStamp,
        budget: &CommandBudget,
    ) -> Result<PolicyCmdResult> {
        let policy_id = policy.policy.id.as_str();
        self.validate_registration_object(policy_id, &proof.object)?;
        let commitment = self
            .get_commitment_by_id_with_budget(commitment_id, Some(budget))?
            .ok_or(AcpError::CommitmentNotFound { id: commitment_id })?;

        if commitment.expired {
            return Err(AcpError::CommitmentExpired { id: commitment_id });
        }

        if commitment.policy_id != policy_id {
            return Err(AcpError::InvalidProof {
                reason: "registration commitment belongs to another policy".into(),
            });
        }

        let leaf_data = Self::registration_leaf(policy_id, &proof.object, creator.as_str())?;
        let valid_proof = Self::verify_merkle_proof(&commitment.commitment, &proof, &leaf_data);
        if !valid_proof {
            return Err(AcpError::InvalidProof {
                reason: "Merkle proof verification failed".into(),
            });
        }

        // An archived registration still holds the object against anything not older.
        let existing =
            self.registration_owner_record_with_budget(policy_id, &proof.object, Some(budget))?;
        let priority = commitment.metadata.creation_ts;
        if let Some(existing) = &existing {
            let older = priority.block_height < existing.metadata.creation_ts.block_height;
            if existing.metadata.owner_did == creator.as_str() || (existing.archived && !older) {
                return Err(AcpError::ObjectAlreadyRegistered {
                    resource: proof.object.resource,
                    object_id: proof.object.id,
                });
            }
            if !older {
                return Err(AcpError::InvalidProof {
                    reason: "commitment is not older than the existing registration; cannot amend"
                        .into(),
                });
            }
            if self.relinquished_with_budget(policy_id, &proof.object, creator.as_str(), budget)? {
                return Err(AcpError::Unauthorized {
                    reason:
                        "an owner the object was transferred from cannot claim it by commitment"
                            .into(),
                });
            }
        }

        let owner_rel = relationship_values::owner(&proof.object, creator)?;
        let record = RelationshipRecord {
            incarnation: 0,
            generations: self.relationship_pair(policy, &owner_rel, budget)?,
            supplied_metadata: stamp.supplied.clone(),
            policy_id: policy_id.to_string(),
            relationship: owner_rel,
            archived: false,
            metadata: stamp.metadata_at(creator, priority),
        };
        let Some(existing) = existing else {
            self.set_relationship_with_budget(&record, budget)?;
            return Ok(PolicyCmdResult::RevealRegistration {
                record,
                event: None,
            });
        };

        let previous_owner_did = Did::new(&existing.metadata.owner_did)
            .map_err(|_| AcpError::State("stored owner DID is invalid".into()))?;
        let mut event = AmendmentEvent {
            id: 0,
            policy_id: policy_id.to_string(),
            object: proof.object,
            new_owner: Actor(creator.clone()),
            previous_owner: Actor(previous_owner_did),
            commitment_id,
            hijack_flag: false,
            metadata: stamp.metadata(creator),
        };

        self.create_amendment_event_with_budget(&mut event, Some(budget))?;
        self.remove_relationship_key_with_budget(
            &keys::relationship_generation_key(
                policy_id,
                existing.generations,
                &keys::relationship_storage_key(&existing.relationship, existing.incarnation),
            ),
            budget,
        )?;
        self.set_relationship_with_budget(&record, budget)?;

        Ok(PolicyCmdResult::RevealRegistration {
            record,
            event: Some(event),
        })
    }

    fn cmd_flag_hijack_attempt(
        &mut self,
        creator: &Did,
        policy_id: &str,
        event_id: u64,
        budget: &CommandBudget,
    ) -> Result<PolicyCmdResult> {
        let mut event = self
            .get_amendment_event_by_id_with_budget(event_id, budget)?
            .ok_or(AcpError::State(format!(
                "amendment event {event_id} not found"
            )))?;

        if event.policy_id != policy_id {
            return Err(AcpError::Unauthorized {
                reason: "amendment event belongs to another policy".into(),
            });
        }

        if event.new_owner.0.to_string() != creator.to_string() {
            return Err(AcpError::Unauthorized {
                reason: "only the new owner can flag a hijack attempt".into(),
            });
        }

        event.hijack_flag = true;
        self.update_amendment_event_with_budget(&event, Some(budget))?;

        Ok(PolicyCmdResult::FlagHijackAttempt { event })
    }

    // ── Permission evaluation ────────────────────────────────────────────

    /// Evaluate one permission without metering, for registration fixtures.
    #[cfg(test)]
    fn check_permission(
        &self,
        policy_id: &str,
        object: &Object,
        permission: &str,
        actor: &Did,
    ) -> std::result::Result<bool, record_error::RecordError> {
        let capture = read_capture::ReadCapture::new(
            self.store.clone(),
            read_capture::PERMISSION_READ_LIMITS,
        );
        evaluation::evaluation(capture, policy_id, self.policies.get(policy_id), None)?
            .ok_or_else(|| record_error::RecordError::invalid("policy not found"))?
            .check(object, permission, actor)
    }

    // ── Relationship selector matching ───────────────────────────────────

    fn matches_selector(&self, rec: &RelationshipRecord, sel: &RelationshipSelector) -> bool {
        let rel = &rec.relationship;

        // Object selector.
        if let Some(obj_sel) = &sel.object_selector {
            let matches = match obj_sel {
                ObjectSelector::Exact(obj) => {
                    rel.object.resource.as_str() == obj.resource && rel.object.id.as_str() == obj.id
                }
                ObjectSelector::Wildcard => true,
                ObjectSelector::ResourcePredicate(resource) => {
                    rel.object.resource.as_str() == resource
                }
            };
            if !matches {
                return false;
            }
        }

        // Relation selector.
        if let Some(rel_sel) = &sel.relation_selector {
            let matches = match rel_sel {
                RelationSelector::Exact(name) => rel.relation.as_str() == name,
                RelationSelector::Wildcard => true,
            };
            if !matches {
                return false;
            }
        }

        // Subject selector.
        if let Some(subj_sel) = &sel.subject_selector {
            let matches = match subj_sel {
                SubjectSelector::Exact(expected) => &rel.subject == expected,
                SubjectSelector::Wildcard => true,
            };
            if !matches {
                return false;
            }
        }

        true
    }

    // ── RFC 6962 Merkle tree helpers ─────────────────────────────────────

    fn registration_leaf(policy: &str, object: &Object, actor: &str) -> Result<Vec<u8>> {
        let mut data = b"vera/registration-leaf/v1\0".to_vec();
        data.extend(
            borsh::to_vec(&(policy, &object.resource, &object.id, actor))
                .map_err(|error| AcpError::State(error.to_string()))?,
        );
        Ok(data)
    }

    fn compute_leaf_hash(data: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([0x00u8]);
        h.update(data);
        h.finalize().into()
    }

    fn compute_inner_hash(left: &[u8], right: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([0x01u8]);
        h.update(left);
        h.update(right);
        h.finalize().into()
    }

    /// Build all levels of a binary Merkle tree (leaf to root).
    fn build_merkle_levels(leaf_hashes: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
        let mut levels: Vec<Vec<[u8; 32]>> = vec![leaf_hashes.to_vec()];

        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::new();
            let mut i = 0;
            while i < prev.len() {
                if i + 1 < prev.len() {
                    next.push(Self::compute_inner_hash(&prev[i], &prev[i + 1]));
                    i += 2;
                } else {
                    // Odd node — promote directly.
                    next.push(prev[i]);
                    i += 1;
                }
            }
            levels.push(next);
        }

        levels
    }

    /// Generate a Merkle audit proof (sibling hashes from leaf to root).
    fn generate_merkle_proof(leaf_index: usize, levels: &[Vec<[u8; 32]>]) -> Vec<Vec<u8>> {
        let mut proof = Vec::new();
        let mut idx = leaf_index;

        for level in &levels[..levels.len().saturating_sub(1)] {
            let sibling_idx = if idx.is_multiple_of(2) {
                idx + 1
            } else {
                idx - 1
            };
            if sibling_idx < level.len() {
                proof.push(level[sibling_idx].to_vec());
            }
            idx >>= 1;
        }

        proof
    }

    /// Verify an RFC 6962 Merkle audit proof.
    fn verify_merkle_proof(root: &[u8], proof: &RegistrationProof, leaf_data: &[u8]) -> bool {
        if root.len() != 32
            || proof.leaf_count == 0
            || proof.leaf_index >= proof.leaf_count
            || proof.merkle_proof.len() > 64
            || proof.merkle_proof.iter().any(|sibling| sibling.len() != 32)
        {
            return false;
        }
        let mut current = Self::compute_leaf_hash(leaf_data);
        let mut index = proof.leaf_index;
        let mut width = proof.leaf_count;
        let mut siblings = proof.merkle_proof.iter();
        while width > 1 {
            if !index.is_multiple_of(2) {
                let Some(sibling) = siblings.next() else {
                    return false;
                };
                current = Self::compute_inner_hash(sibling, &current);
            } else if index + 1 < width {
                let Some(sibling) = siblings.next() else {
                    return false;
                };
                current = Self::compute_inner_hash(&current, sibling);
            }
            index /= 2;
            width = width.div_ceil(2);
        }
        siblings.next().is_none() && current.as_slice() == root
    }
}

#[cfg(all(test, feature = "runtime"))]
mod policy_edit_tests;
#[cfg(all(test, feature = "runtime"))]
mod policy_validation_tests;
#[cfg(all(test, feature = "runtime"))]
mod registration_priority_tests;
#[cfg(all(test, feature = "runtime"))]
mod registration_tests;

#[cfg(all(test, feature = "runtime"))]
mod tests {
    use super::*;
    use vera_identity::Did;

    fn alice() -> Did {
        Did::new("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK").unwrap()
    }

    fn bob() -> Did {
        Did::new("did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH").unwrap()
    }

    const SIMPLE_POLICY: &str = r#"
name: test-policy
description: A simple test policy
resources:
  - name: document
    relations:
      - name: reader
    permissions:
      - name: read
        expr: reader
"#;

    #[test]
    fn create_policy_roundtrip() {
        let mut module = AcpModule::new();
        let creator = alice();

        let record = module
            .create_policy(
                &creator,
                SIMPLE_POLICY,
                PolicyMarshalingType::ShortYaml,
                Default::default(),
            )
            .unwrap();

        assert!(!record.policy.id.as_str().is_empty());
        assert_eq!(record.policy.name, "test-policy");
        assert_eq!(record.metadata.owner_did, creator.to_string());

        let fetched = module.query_policy(record.policy.id.as_str()).unwrap();
        assert_eq!(fetched.policy.id.to_string(), record.policy.id.to_string());
    }

    #[test]
    fn query_policy_ids_returns_all() {
        let mut module = AcpModule::new();
        let creator = alice();

        let r1 = module
            .create_policy(
                &creator,
                SIMPLE_POLICY,
                PolicyMarshalingType::ShortYaml,
                Default::default(),
            )
            .unwrap();

        let second_policy = r#"
name: second-policy
resources:
  - name: file
    relations:
      - name: reader
    permissions:
      - name: view
        expr: reader
"#;
        let r2 = module
            .create_policy(
                &creator,
                second_policy,
                PolicyMarshalingType::ShortYaml,
                Default::default(),
            )
            .unwrap();

        let ids = module.query_policy_ids().unwrap();
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&r1.policy.id.to_string()));
        assert!(ids.contains(&r2.policy.id.to_string()));
    }

    #[test]
    fn policy_not_found_error() {
        let module = AcpModule::new();
        let err = module.query_policy("nonexistent").unwrap_err();
        assert!(matches!(err, AcpError::PolicyNotFound { .. }));
    }

    /// With its object identifier unescaped, the descendant's owner key would
    /// extend the parent's owner prefix: `parent/{incarnation}/{hex(owner)}/`
    /// followed by `{incarnation}/{hex(owner)}/{subject}`.
    #[test]
    fn relationship_keys_isolate_path_fields() {
        let mut module = AcpModule::new();
        let policy = module
            .create_policy(
                &alice(),
                SIMPLE_POLICY,
                PolicyMarshalingType::ShortYaml,
                Default::default(),
            )
            .unwrap()
            .policy
            .id
            .to_string();
        let document = |id: String| Object {
            resource: "document".into(),
            id,
        };
        let descendant = document(format!(
            "parent/{:016x}/{}",
            0,
            hex::encode(::acp::domain::OWNER_RELATION)
        ));
        let parent = document("parent".into());
        for (object, actor) in [(&descendant, bob()), (&parent, alice())] {
            module
                .direct_policy_cmd(&actor, &policy, PolicyCmd::RegisterObject(object.clone()))
                .unwrap();
        }
        for candidate in [
            module.clone(),
            AcpModule::from_store(InMemoryKvStore::deserialize(&module.store.serialize()).unwrap()),
        ] {
            for (object, actor) in [(&descendant, bob()), (&parent, alice())] {
                assert_eq!(
                    candidate
                        .registration_owner_record(&policy, object)
                        .unwrap()
                        .unwrap()
                        .relationship
                        .subject,
                    relationship_values::actor_subject(&actor).unwrap()
                );
            }
        }
    }

    #[test]
    fn set_relationship_and_filter() {
        let mut module = AcpModule::new();
        let creator = alice();
        let reader = bob();

        let record = module
            .create_policy(
                &creator,
                SIMPLE_POLICY,
                PolicyMarshalingType::ShortYaml,
                Default::default(),
            )
            .unwrap();
        let policy_id = record.policy.id.as_str();

        // Register object so creator has owner relation.
        let obj = Object {
            resource: "document".into(),
            id: "doc1".into(),
        };
        module
            .direct_policy_cmd(&creator, policy_id, PolicyCmd::RegisterObject(obj))
            .unwrap();

        // Set reader relation for bob.
        let rel = crate::acp::relationship_values::actor_relationship(
            "document", "doc1", "reader", &reader,
        )
        .unwrap();
        let result = module
            .direct_policy_cmd(&creator, policy_id, PolicyCmd::SetRelationship(rel))
            .unwrap();

        assert!(matches!(
            result,
            PolicyCmdResult::SetRelationship {
                record_existed: false,
                ..
            }
        ));

        // Filter by exact relation.
        let selector = RelationshipSelector {
            relation_selector: Some(RelationSelector::Exact("reader".into())),
            ..Default::default()
        };
        let rels = module
            .query_filter_relationships(policy_id, &selector)
            .unwrap();
        assert_eq!(rels.len(), 1);
        assert_eq!(rels[0].relationship.relation.as_str(), "reader");
    }

    #[test]
    fn register_object_and_query_owner() {
        let mut module = AcpModule::new();
        let creator = alice();

        let record = module
            .create_policy(
                &creator,
                SIMPLE_POLICY,
                PolicyMarshalingType::ShortYaml,
                Default::default(),
            )
            .unwrap();
        let policy_id = record.policy.id.as_str();

        let obj = Object {
            resource: "document".into(),
            id: "doc42".into(),
        };

        let result = module
            .direct_policy_cmd(&creator, policy_id, PolicyCmd::RegisterObject(obj.clone()))
            .unwrap();
        assert!(matches!(result, PolicyCmdResult::RegisterObject { .. }));

        let (found, owner) = module.query_object_owner(policy_id, &obj).unwrap();
        assert!(found);
        let owner_rec = owner.unwrap();
        assert_eq!(owner_rec.metadata.owner_did, creator.to_string());
        assert_eq!(owner_rec.relationship.relation.as_str(), "owner");
    }

    #[test]
    fn register_object_twice_fails() {
        let mut module = AcpModule::new();
        let creator = alice();

        let record = module
            .create_policy(
                &creator,
                SIMPLE_POLICY,
                PolicyMarshalingType::ShortYaml,
                Default::default(),
            )
            .unwrap();
        let policy_id = record.policy.id.as_str();

        let obj = Object {
            resource: "document".into(),
            id: "dup".into(),
        };
        module
            .direct_policy_cmd(&creator, policy_id, PolicyCmd::RegisterObject(obj.clone()))
            .unwrap();

        let err = module
            .direct_policy_cmd(&creator, policy_id, PolicyCmd::RegisterObject(obj))
            .unwrap_err();
        assert!(matches!(err, AcpError::ObjectAlreadyRegistered { .. }));
    }

    fn decision_block() -> BlockExecCtx {
        BlockExecCtx {
            deployment_id: 9001,
            timestamp: Timestamp {
                seconds: 1000,
                block_height: 5,
            },
            ..Default::default()
        }
    }

    fn decision_tx(creator: &Did) -> TxExecCtx {
        TxExecCtx {
            sequence: 7,
            tx_hash: vec![1; 32],
            signer: creator.to_string(),
        }
    }

    #[test]
    fn permission_materialization_errors_do_not_issue_decisions() {
        let mut module = AcpModule::new();
        let creator = alice();
        let policy = module
            .create_policy(
                &creator,
                SIMPLE_POLICY,
                PolicyMarshalingType::ShortYaml,
                Default::default(),
            )
            .unwrap();
        let relationship = crate::acp::relationship_values::actor_relationship(
            "document",
            "large",
            "reader",
            &creator.clone(),
        )
        .unwrap();
        let generations = policy.relations.pair(&relationship).unwrap();
        let key = keys::relationship_generation_key(
            policy.policy.id.as_str(),
            generations,
            &keys::relationship_storage_key(&relationship, 0),
        );
        module
            .set_relationship(&RelationshipRecord {
                incarnation: 0,
                generations,
                supplied_metadata: Default::default(),
                policy_id: policy.policy.id.to_string(),
                relationship,
                archived: false,
                metadata: policy.metadata.clone(),
            })
            .unwrap();
        let mut request = AccessRequest {
            operations: vec![types::Operation {
                object: Object {
                    resource: "document".into(),
                    id: "large".into(),
                },
                permission: "read".into(),
            }],
            actor: Actor(creator.clone()),
        };
        // No owner record can bypass the reader bucket. Establish that the
        // indexed current-generation grant is reachable before corrupting it.
        assert!(
            module
                .query_verify_access_request(policy.policy.id.as_str(), &request)
                .unwrap()
        );
        module.store.put(
            &key,
            vec![b' '; read_capture::PERMISSION_READ_LIMITS.bytes + 1],
        );
        let before = module.store.serialize();
        for result in [
            module
                .query_verify_access_request(policy.policy.id.as_str(), &request)
                .map(|_| ()),
            module
                .check_access(
                    &creator,
                    policy.policy.id.as_str(),
                    &request,
                    &decision_block(),
                    &decision_tx(&creator),
                )
                .map(|_| ()),
        ] {
            assert!(
                matches!(result, Err(AcpError::State(ref message)) if message.contains("read budget exceeded")),
                "{result:?}"
            );
        }
        // `reader` admits only actors, so another actor's denial needs only
        // point reads and never decodes the oversized grant.
        request.actor = Actor(bob());
        assert!(
            !module
                .query_verify_access_request(policy.policy.id.as_str(), &request)
                .unwrap()
        );
        assert_eq!(module.store.serialize(), before);
    }

    #[test]
    fn check_access_owner_granted() {
        let mut module = AcpModule::new();
        let creator = alice();

        let record = module
            .create_policy(
                &creator,
                SIMPLE_POLICY,
                PolicyMarshalingType::ShortYaml,
                Default::default(),
            )
            .unwrap();
        let policy_id = record.policy.id.as_str();

        let obj = Object {
            resource: "document".into(),
            id: "docA".into(),
        };
        module
            .direct_policy_cmd(&creator, policy_id, PolicyCmd::RegisterObject(obj.clone()))
            .unwrap();

        let access_request = AccessRequest {
            operations: vec![types::Operation {
                object: obj,
                permission: "read".into(),
            }],
            actor: Actor(creator.clone()),
        };

        let decision = module
            .check_access(
                &creator,
                policy_id,
                &access_request,
                &decision_block(),
                &decision_tx(&creator),
            )
            .unwrap();
        assert_eq!(decision.policy_id, *policy_id);
        assert_eq!(decision.actor, creator.to_string());
        assert_eq!(decision.creator_acc_sequence, 7);
        assert_eq!(decision.issued_height, 5);
        assert_eq!(decision.creation_time, decision_block().timestamp);
        let mut next = decision_tx(&creator);
        next.sequence += 1;
        let renewed = module
            .check_access(
                &creator,
                policy_id,
                &access_request,
                &decision_block(),
                &next,
            )
            .unwrap();
        assert_ne!(renewed.id, decision.id);
        assert_eq!(
            module.query_access_decision(&decision.id).unwrap(),
            Some(decision)
        );
        let before = module.store().clone();
        let empty = AccessRequest {
            actor: access_request.actor.clone(),
            operations: vec![],
        };
        assert!(
            module
                .check_access(&creator, policy_id, &empty, &decision_block(), &next)
                .is_err()
        );
        assert_eq!(module.store().prefix_scan(b""), before.prefix_scan(b""));
    }

    #[test]
    fn check_access_reader_granted() {
        let mut module = AcpModule::new();
        let creator = alice();
        let reader = bob();

        let record = module
            .create_policy(
                &creator,
                SIMPLE_POLICY,
                PolicyMarshalingType::ShortYaml,
                Default::default(),
            )
            .unwrap();
        let policy_id = record.policy.id.as_str();

        let obj = Object {
            resource: "document".into(),
            id: "docB".into(),
        };
        module
            .direct_policy_cmd(&creator, policy_id, PolicyCmd::RegisterObject(obj.clone()))
            .unwrap();

        // Grant reader relation to bob.
        let rel = crate::acp::relationship_values::actor_relationship(
            "document", "docB", "reader", &reader,
        )
        .unwrap();
        module
            .direct_policy_cmd(&creator, policy_id, PolicyCmd::SetRelationship(rel))
            .unwrap();

        let access_request = AccessRequest {
            operations: vec![types::Operation {
                object: obj,
                permission: "read".into(),
            }],
            actor: Actor(reader),
        };

        let result = module
            .query_verify_access_request(policy_id, &access_request)
            .unwrap();
        assert!(result);
    }

    #[test]
    fn check_access_denied_for_unknown_actor() {
        let mut module = AcpModule::new();
        let creator = alice();
        let stranger = bob();

        let record = module
            .create_policy(
                &creator,
                SIMPLE_POLICY,
                PolicyMarshalingType::ShortYaml,
                Default::default(),
            )
            .unwrap();
        let policy_id = record.policy.id.as_str();

        let obj = Object {
            resource: "document".into(),
            id: "docC".into(),
        };
        module
            .direct_policy_cmd(&creator, policy_id, PolicyCmd::RegisterObject(obj.clone()))
            .unwrap();

        let access_request = AccessRequest {
            operations: vec![types::Operation {
                object: obj,
                permission: "read".into(),
            }],
            actor: Actor(stranger),
        };

        let err = module
            .check_access(
                &creator,
                policy_id,
                &access_request,
                &decision_block(),
                &decision_tx(&creator),
            )
            .unwrap_err();
        assert!(matches!(err, AcpError::Unauthorized { .. }));
    }

    #[test]
    fn end_blocker_flags_expired_commitments() {
        let mut module = AcpModule::new();
        let creator = alice();

        // Create a policy to hold the commitment.
        let record = module
            .create_policy(
                &creator,
                SIMPLE_POLICY,
                PolicyMarshalingType::ShortYaml,
                Default::default(),
            )
            .unwrap();
        let policy_id = record.policy.id.as_str();

        // Commit with 10-second validity.
        let commitment_bytes = vec![0xABu8; 32];
        let mut commitment = RegistrationsCommitment {
            id: 0,
            policy_id: policy_id.to_string(),
            commitment: commitment_bytes,
            expired: false,
            validity: Duration::Seconds(10),
            metadata: RecordMetadata {
                creation_ts: Timestamp {
                    seconds: 100,
                    block_height: 5,
                },
                tx_hash: Vec::new(),
                tx_signer: String::new(),
                owner_did: creator.to_string(),
            },
        };
        module.create_commitment(&mut commitment).unwrap();

        // Block context: time = 200 (> 100 + 10).
        let block_ctx = BlockExecCtx {
            genesis_id: [0; 32],
            deployment_id: 9001,
            timestamp: Timestamp {
                seconds: 200,
                block_height: 20,
            },
        };

        let flagged = module.end_blocker(&block_ctx).unwrap();
        assert_eq!(flagged.len(), 1);
        assert!(flagged[0].expired);

        // Verify the stored commitment is now expired.
        let stored = module
            .query_registrations_commitment(commitment.id)
            .unwrap();
        assert!(stored.expired);
    }

    #[test]
    fn query_validate_policy_valid() {
        let module = AcpModule::new();
        let (valid, msg, policy) = module
            .query_validate_policy(SIMPLE_POLICY, PolicyMarshalingType::ShortYaml)
            .unwrap();
        assert!(valid, "expected valid, got: {msg}");
        assert!(msg.is_empty());
        assert_eq!(policy.unwrap().name, "test-policy");
    }

    #[test]
    fn query_validate_policy_invalid() {
        let module = AcpModule::new();
        let (valid, msg, _) = module
            .query_validate_policy("not: valid: yaml: policy", PolicyMarshalingType::ShortYaml)
            .unwrap();
        assert!(!valid);
        assert!(!msg.is_empty());
    }

    #[test]
    fn archive_and_unarchive_object() {
        let mut module = AcpModule::new();
        let creator = alice();

        let record = module
            .create_policy(
                &creator,
                SIMPLE_POLICY,
                PolicyMarshalingType::ShortYaml,
                Default::default(),
            )
            .unwrap();
        let policy_id = record.policy.id.as_str();

        let obj = Object {
            resource: "document".into(),
            id: "docD".into(),
        };
        module
            .direct_policy_cmd(&creator, policy_id, PolicyCmd::RegisterObject(obj.clone()))
            .unwrap();

        // Archive.
        let archive_result = module
            .direct_policy_cmd(&creator, policy_id, PolicyCmd::ArchiveObject(obj.clone()))
            .unwrap();
        assert!(matches!(
            archive_result,
            PolicyCmdResult::ArchiveObject { found: true, .. }
        ));

        // Owner query should return false (archived).
        let (found, _) = module.query_object_owner(policy_id, &obj).unwrap();
        assert!(!found);

        // Unarchive.
        let unarchive_result = module
            .direct_policy_cmd(&creator, policy_id, PolicyCmd::UnarchiveObject(obj.clone()))
            .unwrap();
        assert!(matches!(
            unarchive_result,
            PolicyCmdResult::UnarchiveObject {
                relationship_modified: true,
                ..
            }
        ));

        // Owner query should return true again.
        let (found, _) = module.query_object_owner(policy_id, &obj).unwrap();
        assert!(found);
    }

    #[test]
    fn merkle_tree_single_leaf() {
        let leaf = b"policy_idresourcedoc1did:key:alice";
        let leaf_hash = AcpModule::compute_leaf_hash(leaf);
        let levels = AcpModule::build_merkle_levels(&[leaf_hash]);
        assert_eq!(levels.len(), 1);
        assert_eq!(levels[0][0], leaf_hash);
    }

    #[test]
    fn merkle_tree_two_leaves() {
        let leaf1 = AcpModule::compute_leaf_hash(b"leaf1");
        let leaf2 = AcpModule::compute_leaf_hash(b"leaf2");
        let levels = AcpModule::build_merkle_levels(&[leaf1, leaf2]);
        assert_eq!(levels.len(), 2);
        let root = AcpModule::compute_inner_hash(&leaf1, &leaf2);
        assert_eq!(levels[1][0], root);
    }

    #[test]
    fn generate_commitment_roundtrip() {
        let mut module = AcpModule::new();
        let creator = alice();

        let record = module
            .create_policy(
                &creator,
                SIMPLE_POLICY,
                PolicyMarshalingType::ShortYaml,
                Default::default(),
            )
            .unwrap();
        let policy_id = record.policy.id.as_str();

        let objects = vec![
            Object {
                resource: "document".into(),
                id: "obj1".into(),
            },
            Object {
                resource: "document".into(),
                id: "obj2".into(),
            },
        ];

        let result = module
            .query_generate_commitment(policy_id, &objects, &Actor(creator.clone()))
            .unwrap();

        assert_eq!(result.commitment.len(), 32);
        assert_eq!(result.proofs.len(), 2);
        assert_eq!(result.proofs_json.len(), 2);

        // Verify proof for each object.
        for (i, obj) in objects.iter().enumerate() {
            let leaf_data = AcpModule::registration_leaf(policy_id, obj, creator.as_str()).unwrap();
            let valid =
                AcpModule::verify_merkle_proof(&result.commitment, &result.proofs[i], &leaf_data);
            assert!(valid, "proof {i} should be valid");
        }
    }

    const ACTOR_RESTRICTED_POLICY: &str = r#"
name: restricted-policy
resources:
  - name: group
    relations:
      - name: member
    permissions:
      - name: view
        expr: member
  - name: document
    relations:
      - name: reader
        types:
          - actor
    permissions:
      - name: read
        expr: reader
"#;

    fn doc(id: &str) -> Object {
        Object {
            resource: "document".into(),
            id: id.into(),
        }
    }

    #[test]
    fn floor_rejects_actor_set_referencing_undeclared_resource() {
        let mut module = AcpModule::new();
        let creator = alice();
        let record = module
            .create_policy(
                &creator,
                SIMPLE_POLICY,
                PolicyMarshalingType::ShortYaml,
                Default::default(),
            )
            .unwrap();
        let policy_id = record.policy.id.as_str();
        // `reader` admits actors only, and the actor set names `group#member`,
        // which SIMPLE_POLICY does not declare.
        let rel = crate::acp::relationship_values::relationship(
            "document",
            "docX",
            "reader",
            crate::acp::relationship_values::actor_set("group", "g1", "member"),
        );
        let err = module
            .direct_policy_cmd(&creator, policy_id, PolicyCmd::SetRelationship(rel))
            .unwrap_err();
        assert!(
            matches!(err, AcpError::InvalidAccessRequest { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn floor_rejects_subject_restriction_violation() {
        let mut module = AcpModule::new();
        let creator = alice();
        let record = module
            .create_policy(
                &creator,
                ACTOR_RESTRICTED_POLICY,
                PolicyMarshalingType::ShortYaml,
                Default::default(),
            )
            .unwrap();
        let policy_id = record.policy.id.as_str();
        // `document.reader` is restricted to actors; a userset violates it even
        // though `group#member` is declared.
        let rel = crate::acp::relationship_values::relationship(
            "document",
            "docX",
            "reader",
            crate::acp::relationship_values::actor_set("group", "g1", "member"),
        );
        let err = module
            .direct_policy_cmd(&creator, policy_id, PolicyCmd::SetRelationship(rel))
            .unwrap_err();
        assert!(
            matches!(err, AcpError::InvalidAccessRequest { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn undeclared_relations_are_rejected_without_mutation() {
        let mut module = AcpModule::new();
        let creator = alice();
        let policy = policy_with_grant(&mut module);
        let before = module.store.serialize();
        let relationship = crate::acp::relationship_values::actor_relationship(
            "document",
            "docX",
            "bogus",
            &bob(),
        )
        .unwrap();
        for command in [
            PolicyCmd::SetRelationship(relationship.clone()),
            PolicyCmd::DeleteRelationship(relationship),
        ] {
            assert!(matches!(
                module.direct_policy_cmd(&creator, &policy, command),
                Err(AcpError::InvalidAccessRequest { .. })
            ));
            assert_eq!(module.store.serialize(), before);
        }
    }

    #[test]
    fn floor_allows_entity_on_unrestricted_relation() {
        let mut module = AcpModule::new();
        let creator = alice();
        let record = module
            .create_policy(
                &creator,
                SIMPLE_POLICY,
                PolicyMarshalingType::ShortYaml,
                Default::default(),
            )
            .unwrap();
        let policy_id = record.policy.id.as_str();
        module
            .direct_policy_cmd(&creator, policy_id, PolicyCmd::RegisterObject(doc("docX")))
            .unwrap();
        let rel = crate::acp::relationship_values::actor_relationship(
            "document",
            "docX",
            "reader",
            &bob(),
        )
        .unwrap();
        module
            .direct_policy_cmd(&creator, policy_id, PolicyCmd::SetRelationship(rel))
            .expect("entity on an unrestricted relation passes the floor");
    }

    /// Set up `SIMPLE_POLICY` with `docX` registered (and owned) by `alice`, and
    /// a reader grant for `bob`. Returns the policy id.
    fn policy_with_grant(module: &mut AcpModule) -> String {
        let owner = alice();
        let record = module
            .create_policy(
                &owner,
                SIMPLE_POLICY,
                PolicyMarshalingType::ShortYaml,
                Default::default(),
            )
            .unwrap();
        let policy_id = record.policy.id.to_string();
        module
            .direct_policy_cmd(&owner, &policy_id, PolicyCmd::RegisterObject(doc("docX")))
            .unwrap();
        let grant = crate::acp::relationship_values::actor_relationship(
            "document",
            "docX",
            "reader",
            &bob(),
        )
        .unwrap();
        module
            .direct_policy_cmd(&owner, &policy_id, PolicyCmd::SetRelationship(grant))
            .unwrap();
        policy_id
    }

    #[test]
    fn delete_relationship_rejects_unauthorized_signer() {
        let mut module = AcpModule::new();
        let policy_id = policy_with_grant(&mut module);

        // bob is the grant's subject but neither the policy owner nor docX's
        // owner, so he cannot revoke it.
        let grant = crate::acp::relationship_values::actor_relationship(
            "document",
            "docX",
            "reader",
            &bob(),
        )
        .unwrap();
        let err = module
            .direct_policy_cmd(
                &bob(),
                &policy_id,
                PolicyCmd::DeleteRelationship(grant.clone()),
            )
            .unwrap_err();
        assert!(matches!(err, AcpError::Unauthorized { .. }), "got {err:?}");

        // The grant must still be present — the rejected delete is a no-op.
        assert!(
            module
                .get_relationship(&policy_id, &grant)
                .unwrap()
                .is_some(),
            "unauthorized delete must not remove the grant"
        );
    }

    #[test]
    fn delete_relationship_allows_authorized_owner() {
        let mut module = AcpModule::new();
        let policy_id = policy_with_grant(&mut module);

        // alice owns the policy and docX, so she can revoke the grant.
        let grant = crate::acp::relationship_values::actor_relationship(
            "document",
            "docX",
            "reader",
            &bob(),
        )
        .unwrap();
        let result = module
            .direct_policy_cmd(&alice(), &policy_id, PolicyCmd::DeleteRelationship(grant))
            .unwrap();
        assert!(matches!(
            result,
            PolicyCmdResult::DeleteRelationship { record_found: true }
        ));
    }

    #[test]
    fn delete_owner_relation_is_blocked() {
        let mut module = AcpModule::new();
        let policy_id = policy_with_grant(&mut module);

        // Even the authorized owner cannot strip the owner relation via delete.
        let owner_rel = crate::acp::relationship_values::actor_relationship(
            "document",
            "docX",
            "owner",
            &alice(),
        )
        .unwrap();
        let err = module
            .direct_policy_cmd(
                &alice(),
                &policy_id,
                PolicyCmd::DeleteRelationship(owner_rel),
            )
            .unwrap_err();
        assert!(matches!(err, AcpError::Unauthorized { .. }), "got {err:?}");
    }

    #[test]
    fn set_owner_relation_is_blocked() {
        let mut module = AcpModule::new();
        let policy_id = policy_with_grant(&mut module);

        // An existing owner cannot mint a second owner.
        let second_owner = crate::acp::relationship_values::actor_relationship(
            "document",
            "docX",
            "owner",
            &bob(),
        )
        .unwrap();
        let err = module
            .direct_policy_cmd(
                &alice(),
                &policy_id,
                PolicyCmd::SetRelationship(second_owner),
            )
            .unwrap_err();
        assert!(matches!(err, AcpError::Unauthorized { .. }), "got {err:?}");
    }
}
