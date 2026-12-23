//! Register an object, with the relationships derived from it, under its
//! resource's collection `create` (acp-rs ADR 0028).

use std::collections::BTreeSet;

use ::acp::policy::Compiled;

use super::evaluation::{CreateError, Evaluation};
use super::parent_registration::followed_relations;
use super::read_capture::ReadCapture;
use super::*;

impl AcpModule {
    /// Register an already verified Bulletin namespace under its sealed reader policy.
    pub(crate) fn register_sealed_namespace(
        &mut self,
        policy_id: &str,
        namespace: String,
        owner: &Did,
    ) -> Result<()> {
        let policy = self.query_policy(policy_id)?;
        if !crate::bulletin::is_sealed_reader_policy(&policy) {
            return Err(AcpError::State(
                "invalid sealed Bulletin policy owner".into(),
            ));
        }
        let object = Object {
            resource: "namespace".into(),
            id: namespace,
        };
        let mut candidate = self.clone();
        candidate.cmd_register_object(
            &crate::actor::canonical(owner),
            &policy,
            object,
            Vec::new(),
            &CommandStamp::default(),
            &CommandBudget::new(u64::MAX),
        )?;
        *self = candidate;
        Ok(())
    }

    /// Registers `obj` to `creator` with `derived`, after the collection
    /// `create` check. Returns the owner record and the derived records.
    ///
    /// The check runs for every registration: a resource without `create`
    /// (or with `create: "*"`) passes without evaluating, and a gated one
    /// needs the relationships it follows in `derived`, so a registration
    /// without them is refused. The derived relationships are written
    /// because the check passed, not under the relations' management rules.
    pub(super) fn cmd_register_object(
        &mut self,
        creator: &Did,
        policy: &PolicyRecord,
        obj: Object,
        derived: Vec<Relationship>,
        stamp: &CommandStamp,
        budget: &CommandBudget,
    ) -> Result<(RelationshipRecord, Vec<RelationshipRecord>)> {
        let policy_id = policy.policy.id.as_str();
        self.validate_registration_object(policy_id, &obj)?;
        self.ensure_object_unregistered_with_budget(policy_id, &obj, Some(budget))?;
        let mut distinct = BTreeSet::new();
        for relationship in &derived {
            relationship_values::check_actors(relationship)?;
            if !distinct.insert(relationship) {
                return Err(AcpError::InvalidAccessRequest {
                    reason: format!("derived relationship `{relationship}` is repeated"),
                });
            }
        }
        if !self.passes_create(creator, policy, &obj, &derived, budget)? {
            return Err(AcpError::CreateNotAuthorized {
                actor: creator.to_string(),
                resource: obj.resource,
                object_id: obj.id,
            });
        }

        let owner_rel = relationship_values::owner(&obj, creator)?;
        let record = RelationshipRecord {
            incarnation: 0,
            generations: self.relationship_pair(policy, &owner_rel, budget)?,
            supplied_metadata: stamp.supplied.clone(),
            policy_id: policy_id.to_string(),
            relationship: owner_rel,
            archived: false,
            metadata: stamp.metadata(creator),
        };
        self.set_relationship_with_budget(&record, budget)?;

        let mut records = Vec::with_capacity(derived.len());
        for relationship in derived {
            let record = RelationshipRecord {
                incarnation: self.relationship_incarnation_with_budget(
                    policy_id,
                    &relationship,
                    Some(budget),
                )?,
                generations: self.relationship_pair(policy, &relationship, budget)?,
                supplied_metadata: SuppliedMetadata::default(),
                policy_id: policy_id.to_string(),
                relationship,
                archived: false,
                metadata: stamp.metadata(creator),
            };
            self.set_relationship_with_budget(&record, budget)?;
            records.push(record);
        }
        Ok((record, records))
    }

    /// Refuses `link` unless `creator` could create an object carrying it.
    ///
    /// A link through a relation the collection `create` follows files the
    /// object under the one it names, so it is decided as the create of an
    /// object with that link and the links `link.object` holds in the other
    /// followed relations. The links it holds in the same relation do not
    /// count: a create under one parent says nothing about another. A
    /// resource without `create` (or with `create: "*"`) and any other
    /// relation pass without a read or a charge.
    pub(super) fn check_link(
        &self,
        creator: &Did,
        policy: &PolicyRecord,
        compiled: &Compiled,
        link: &Relationship,
        budget: &CommandBudget,
    ) -> Result<()> {
        let mut others = compiled
            .create_rule(&link.object.resource)
            .map(followed_relations)
            .unwrap_or_default();
        if !others.remove(&link.relation) {
            return Ok(());
        }
        let evaluation = self.create_evaluation(policy, budget)?;
        let mut carried = vec![link.clone()];
        for relation in others {
            carried.extend(
                evaluation
                    .admitted(&link.object, relation)
                    .map_err(|error| budget.permissions.evaluation_error(error))?,
            );
        }
        // A create is evaluated on an object nothing is stored on, and the
        // linked objects may name this one. No stored key holds an id this
        // long, so it stands for a new object. The carried links share it.
        let prospective = ::acp::domain::Object::new(
            link.object.resource.clone(),
            "0".repeat(crate::kv_store::NATIVE_MAX_KEY_BYTES),
        );
        for relationship in &mut carried {
            relationship.object = prospective.clone();
        }
        let prospective = (&prospective).into();
        if evaluated(&evaluation, creator, &prospective, &carried, budget)? {
            return Ok(());
        }
        Err(AcpError::Unauthorized {
            reason: format!(
                "{creator} may not link '{}/{}' through '{}': the create of its collection \
                 refuses it",
                link.object.resource, link.object.id, link.relation
            ),
        })
    }

    /// Whether `creator` passes `obj`'s collection `create` over the stored
    /// relationships plus `derived`, metered against `budget`.
    fn passes_create(
        &self,
        creator: &Did,
        policy: &PolicyRecord,
        obj: &Object,
        derived: &[Relationship],
        budget: &CommandBudget,
    ) -> Result<bool> {
        let evaluation = self.create_evaluation(policy, budget)?;
        evaluated(&evaluation, creator, obj, derived, budget)
    }

    /// One metered evaluation over the stored grants of `policy`.
    fn create_evaluation(
        &self,
        policy: &PolicyRecord,
        budget: &CommandBudget,
    ) -> Result<Evaluation<ReadCapture>> {
        let capture = ReadCapture::with_budget(
            self.store.clone(),
            read_capture::PERMISSION_READ_LIMITS,
            budget.permissions.clone(),
        );
        evaluation::evaluation_for_policy(
            capture,
            policy.clone(),
            self.policies.get(policy.policy.id.as_str()),
            Some(budget.permissions.clone()),
        )
        .map_err(|error| budget.permissions.evaluation_error(error))
    }
}

fn evaluated(
    evaluation: &Evaluation<ReadCapture>,
    creator: &Did,
    obj: &Object,
    derived: &[Relationship],
    budget: &CommandBudget,
) -> Result<bool> {
    let result = evaluation
        .check_create(obj, derived, creator)
        .map_err(|error| match error {
            CreateError::Derived(reason) => AcpError::InvalidAccessRequest { reason },
            CreateError::Record(error) => budget.permissions.evaluation_error(error),
        });
    budget.finish(result)
}

#[cfg(test)]
#[path = "registration_create_tests.rs"]
mod tests;
