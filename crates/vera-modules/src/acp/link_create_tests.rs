//! A later link through a relation the collection `create` follows is decided
//! as a create carrying it.

use super::*;
use crate::acp::registration_priority_tests::{commit, reveal};
use crate::acp::types::RegistrationProof;
use ::acp::domain::{ActorSet, Object as AcpObject};

const SHELVES: &str = "name: shelves
resources:
  - name: author
    relations:
      - name: publisher
      - name: banned
    permissions:
      - name: publish
        expr: publisher
  - name: shelf
    relations:
      - name: keeper
    permissions:
      - name: keep
        expr: keeper
  - name: both
    relations:
      - name: author
        types: [author]
      - name: shelf
        types: [shelf]
      - name: editor
        manages: [author, shelf]
      - name: note
        types: [author]
    collection:
      create: author->publish & shelf->keep
  - name: unless
    relations:
      - name: author
        types: [author]
      - name: shelf
        types: [shelf]
    collection:
      create: author->publish - shelf->keep
  - name: either
    relations:
      - name: author
        types: [author]
      - name: shelf
        types: [shelf]
    collection:
      create: author->publish + shelf->keep
  - name: open
    relations:
      - name: author
        types: [author]
  - name: anyone
    relations:
      - name: author
        types: [author]
    collection:
      create: '*'
";

fn create(module: &mut AcpModule, text: &str) -> String {
    module
        .create_policy(
            &did("librarian"),
            text,
            PolicyMarshalingType::ShortYaml,
            Default::default(),
        )
        .unwrap()
        .policy
        .id
        .to_string()
}

fn run(module: &mut AcpModule, policy: &str, actor: &str, cmd: PolicyCmd) -> PolicyCmdResult {
    module.direct_policy_cmd(&did(actor), policy, cmd).unwrap()
}

fn link(resource: &str, id: &str, relation: &str, target: &str) -> Relationship {
    let target_resource = match relation {
        "shelf" => "shelf",
        "parent" => "folder",
        _ => "author",
    };
    relationship(
        resource,
        id,
        relation,
        Subject::Object(AcpObject::new(target_resource, target)),
    )
}

fn set(link: Relationship) -> PolicyCmd {
    PolicyCmd::SetRelationship(link)
}

fn stored(module: &AcpModule, policy: &str, link: &Relationship) -> bool {
    module.get_relationship(policy, link).unwrap().is_some()
}

fn not_linked(module: &mut AcpModule, policy: &str, actor: &str, link: Relationship) -> String {
    match refused(module, policy, actor, set(link)) {
        AcpError::Unauthorized { reason } => reason,
        other => panic!("{other:?}"),
    }
}

/// [`library`], with book `b1` registered by eve under her own author.
fn eves_book() -> (AcpModule, String) {
    let (mut module, policy) = library();
    run(
        &mut module,
        &policy,
        "eve",
        PolicyCmd::RegisterObject(object("author", "eve")),
    );
    run(
        &mut module,
        &policy,
        "eve",
        register(object("book", "b1"), vec![authored_by("b1", "eve")]),
    );
    (module, policy)
}

/// Every author and shelf is owned by its namesake, mallory and alice.
fn shelves() -> (AcpModule, String) {
    let mut module = AcpModule::new();
    let policy = create(&mut module, SHELVES);
    for actor in ["mallory", "alice"] {
        for resource in ["author", "shelf"] {
            run(
                &mut module,
                &policy,
                actor,
                PolicyCmd::RegisterObject(object(resource, actor)),
            );
        }
    }
    (module, policy)
}

#[test]
fn a_later_link_needs_what_a_create_with_it_needs() {
    let (mut module, policy) = eves_book();
    not_linked(&mut module, &policy, "eve", authored_by("b1", "mike"));
    assert!(!can_read(&module, &policy, "mike", "b1"));
    run(
        &mut module,
        &policy,
        "mike",
        set(actor_relationship("author", "mike", "publisher", &did("eve")).unwrap()),
    );
    run(&mut module, &policy, "eve", set(authored_by("b1", "mike")));
    assert!(can_read(&module, &policy, "mike", "b1"));
}

#[test]
fn a_refused_link_reads_the_same_whether_its_target_exists() {
    let (mut module, policy) = eves_book();
    let registered = not_linked(&mut module, &policy, "eve", authored_by("b1", "mike"));
    let absent = not_linked(&mut module, &policy, "eve", authored_by("b1", "nobody"));
    assert_eq!(registered, absent);
    assert!(!registered.contains("mike"));
}

#[test]
fn a_link_already_held_is_decided_again() {
    let (mut module, policy) = eves_book();
    let publisher = actor_relationship("author", "mike", "publisher", &did("eve")).unwrap();
    run(&mut module, &policy, "mike", set(publisher.clone()));
    for existed in [false, true] {
        let PolicyCmdResult::SetRelationship { record_existed, .. } =
            run(&mut module, &policy, "eve", set(authored_by("b1", "mike")))
        else {
            panic!("not a set result");
        };
        assert_eq!(record_existed, existed);
    }
    run(
        &mut module,
        &policy,
        "mike",
        PolicyCmd::DeleteRelationship(publisher),
    );
    not_linked(&mut module, &policy, "eve", authored_by("b1", "mike"));
    assert!(
        stored(&module, &policy, &authored_by("b1", "mike")),
        "a refusal keeps the stored link"
    );
}

#[test]
fn an_actor_who_does_not_manage_the_object_may_not_link_it() {
    let (mut module, policy) = eves_book();
    let reason = not_linked(&mut module, &policy, "mike", authored_by("b1", "mike"));
    assert!(
        reason.contains("not authorized to set relation"),
        "{reason}"
    );
}

#[test]
fn a_link_may_be_deleted_and_the_next_one_is_decided() {
    let (mut module, policy) = eves_book();
    run(
        &mut module,
        &policy,
        "eve",
        PolicyCmd::DeleteRelationship(authored_by("b1", "eve")),
    );
    not_linked(&mut module, &policy, "eve", authored_by("b1", "mike"));
    run(&mut module, &policy, "eve", set(authored_by("b1", "eve")));
}

#[test]
fn a_followed_relation_admits_objects_only() {
    let (mut module, policy) = eves_book();
    let on_book = |subject| relationship("book", "b1", "author", subject);
    let actor_link = actor_relationship("book", "b1", "author", &did("eve")).unwrap();
    let userset = |relation: &str| {
        on_book(Subject::ActorSet(ActorSet {
            object: AcpObject::new("author", "eve"),
            relation: relation.into(),
        }))
    };
    for named in [
        actor_link,
        on_book(Subject::AllActors),
        userset("publisher"),
        userset("publish"),
        userset("owner"),
    ] {
        let error = refused(&mut module, &policy, "eve", set(named.clone()));
        assert!(
            matches!(error, AcpError::InvalidAccessRequest { .. }),
            "{named}: {error:?}"
        );
    }
}

#[test]
fn a_link_counts_the_links_held_in_the_other_followed_relations() {
    let (mut module, policy) = shelves();
    let mine = |resource: &str, relation: &str| link(resource, "x", relation, "mallory");
    run(
        &mut module,
        &policy,
        "mallory",
        register(
            object("both", "x"),
            vec![mine("both", "author"), mine("both", "shelf")],
        ),
    );
    for relation in ["author", "shelf"] {
        not_linked(
            &mut module,
            &policy,
            "mallory",
            link("both", "x", relation, "alice"),
        );
        // The other relation's own link answers the other side.
        run(&mut module, &policy, "mallory", set(mine("both", relation)));
    }
    run(
        &mut module,
        &policy,
        "mallory",
        PolicyCmd::DeleteRelationship(mine("both", "shelf")),
    );
    not_linked(&mut module, &policy, "mallory", mine("both", "author"));

    run(
        &mut module,
        &policy,
        "mallory",
        register(object("unless", "x"), vec![mine("unless", "author")]),
    );
    // A subtracted relation is followed too.
    not_linked(&mut module, &policy, "mallory", mine("unless", "shelf"));
    run(
        &mut module,
        &policy,
        "mallory",
        set(link("unless", "x", "shelf", "alice")),
    );

    run(
        &mut module,
        &policy,
        "mallory",
        register(object("either", "x"), vec![mine("either", "author")]),
    );
    // Held links of another relation answer as they do in a create.
    run(
        &mut module,
        &policy,
        "mallory",
        set(link("either", "x", "shelf", "alice")),
    );
}

#[test]
fn the_rule_is_asked_of_the_actor_who_links() {
    let (mut module, policy) = shelves();
    let mine = |relation: &str| link("both", "x", relation, "mallory");
    run(
        &mut module,
        &policy,
        "mallory",
        register(object("both", "x"), vec![mine("author"), mine("shelf")]),
    );
    run(
        &mut module,
        &policy,
        "mallory",
        set(actor_relationship("both", "x", "editor", &did("alice")).unwrap()),
    );
    // Alice manages the relation and publishes for her author, but does not
    // keep mallory's shelf.
    not_linked(
        &mut module,
        &policy,
        "alice",
        link("both", "x", "author", "alice"),
    );
    run(
        &mut module,
        &policy,
        "mallory",
        set(actor_relationship("shelf", "mallory", "keeper", &did("alice")).unwrap()),
    );
    run(
        &mut module,
        &policy,
        "alice",
        set(link("both", "x", "author", "alice")),
    );
}

#[test]
fn an_open_collection_and_an_unfollowed_relation_link_as_before() {
    let (mut module, policy) = shelves();
    run(
        &mut module,
        &policy,
        "mallory",
        register(
            object("both", "x"),
            vec![
                link("both", "x", "author", "mallory"),
                link("both", "x", "shelf", "mallory"),
            ],
        ),
    );
    for resource in ["open", "anyone"] {
        run(
            &mut module,
            &policy,
            "mallory",
            PolicyCmd::RegisterObject(object(resource, "x")),
        );
    }
    for (resource, relation) in [("open", "author"), ("anyone", "author"), ("both", "note")] {
        for target in ["alice", "nobody"] {
            run(
                &mut module,
                &policy,
                "mallory",
                set(link(resource, "x", relation, target)),
            );
        }
    }
}

#[test]
fn a_link_the_policy_no_longer_admits_does_not_count() {
    let (mut module, policy) = shelves();
    let mine = |relation: &str| link("either", "x", relation, "mallory");
    run(
        &mut module,
        &policy,
        "mallory",
        register(object("either", "x"), vec![mine("author")]),
    );
    let (before, either) = SHELVES.split_once("  - name: either\n").unwrap();
    let edited = format!(
        "{before}  - name: either\n{}",
        either
            .replacen("types: [author]", "types: [shelf]", 1)
            .replacen("author->publish", "author->keep", 1)
    );
    module
        .edit_policy(
            &did("librarian"),
            &policy,
            &edited,
            PolicyMarshalingType::ShortYaml,
        )
        .unwrap();
    not_linked(
        &mut module,
        &policy,
        "mallory",
        link("either", "x", "shelf", "alice"),
    );
    run(&mut module, &policy, "mallory", set(mine("shelf")));
}

#[test]
fn the_objects_own_grants_are_read_when_its_new_parent_names_them() {
    const FOLDERS: &str = "name: folders
resources:
  - name: folder
    relations:
      - name: parent
        types: [folder]
      - name: writer
      - name: blocked
      - name: barred
        types: [folder->blocked]
    permissions:
      - name: write
        expr: writer
      - name: bar
        expr: barred
    collection:
      create: parent->write - parent->barred
";
    let mut module = AcpModule::new();
    let policy = create(
        &mut module,
        &FOLDERS.replace(
            "    collection:\n      create: parent->write - parent->barred\n",
            "",
        ),
    );
    for (actor, id) in [("alice", "a"), ("mallory", "m")] {
        run(
            &mut module,
            &policy,
            actor,
            PolicyCmd::RegisterObject(object("folder", id)),
        );
    }
    module
        .edit_policy(
            &did("librarian"),
            &policy,
            FOLDERS,
            PolicyMarshalingType::ShortYaml,
        )
        .unwrap();
    run(
        &mut module,
        &policy,
        "alice",
        set(actor_relationship("folder", "a", "writer", &did("mallory")).unwrap()),
    );
    let into_a = |id: &str| link("folder", id, "parent", "a");
    run(&mut module, &policy, "mallory", set(into_a("m")));
    run(
        &mut module,
        &policy,
        "mallory",
        set(actor_relationship("folder", "m", "blocked", &did("mallory")).unwrap()),
    );
    run(
        &mut module,
        &policy,
        "alice",
        set(relationship(
            "folder",
            "a",
            "barred",
            Subject::ActorSet(ActorSet {
                object: AcpObject::new("folder", "m"),
                relation: "blocked".into(),
            }),
        )),
    );
    let error = refused(
        &mut module,
        &policy,
        "mallory",
        register(object("folder", "new"), vec![into_a("new")]),
    );
    assert!(matches!(error, AcpError::CreateNotAuthorized { .. }));
    not_linked(&mut module, &policy, "mallory", into_a("m"));
}

#[test]
fn an_object_that_changed_hands_or_returned_from_the_archive_is_decided_the_same() {
    let (mut module, policy) = eves_book();
    run(
        &mut module,
        &policy,
        "eve",
        PolicyCmd::ArchiveObject(object("book", "b1")),
    );
    run(
        &mut module,
        &policy,
        "eve",
        PolicyCmd::UnarchiveObject(object("book", "b1")),
    );
    assert!(
        !stored(&module, &policy, &authored_by("b1", "eve")),
        "unarchiving restores no link"
    );
    not_linked(&mut module, &policy, "eve", authored_by("b1", "mike"));
    run(
        &mut module,
        &policy,
        "eve",
        PolicyCmd::TransferObject {
            object: object("book", "b1"),
            new_owner: Actor(did("bob")),
        },
    );
    not_linked(&mut module, &policy, "bob", authored_by("b1", "eve"));
    run(&mut module, &policy, "bob", set(authored_by("b1", "mike")));
}

#[test]
fn an_object_registered_by_commitment_is_linked_under_the_same_rule() {
    let (mut module, policy) = eves_book();
    let revealed = object("book", "b2");
    let commitment: (u64, RegistrationProof) =
        commit(&mut module, &did("eve"), &policy, &revealed, 5);
    reveal(&mut module, &did("eve"), &policy, &commitment, 6).unwrap();
    not_linked(&mut module, &policy, "eve", authored_by("b2", "mike"));
    run(&mut module, &policy, "eve", set(authored_by("b2", "eve")));
}

#[test]
fn the_decision_is_metered_and_repeats_exactly() {
    let (module, policy) = eves_book();
    let measure = |cmd: PolicyCmd| {
        let mut candidate = module.clone();
        let budget = CommandBudget::new(u64::MAX);
        let result = candidate.direct_policy_cmd_with_budget(&did("eve"), &policy, cmd, &budget);
        (result.is_ok(), budget.consumed())
    };
    let own = || set(authored_by("b1", "eve"));
    let (admitted, cost) = measure(own());
    assert!(admitted);
    assert_eq!(measure(own()), (admitted, cost));
    let restored =
        AcpModule::from_store(InMemoryKvStore::deserialize(&module.store.serialize()).unwrap());
    let budget = CommandBudget::new(u64::MAX);
    restored
        .clone()
        .direct_policy_cmd_with_budget(&did("eve"), &policy, own(), &budget)
        .unwrap();
    assert_eq!(budget.consumed(), cost, "a restored node charges the same");
    for limit in [cost - 1, cost / 2] {
        let mut candidate = module.clone();
        assert!(matches!(
            candidate.direct_policy_cmd_with_budget(
                &did("eve"),
                &policy,
                own(),
                &CommandBudget::new(limit)
            ),
            Err(AcpError::CommandBudgetExceeded)
        ));
        assert_eq!(candidate.store.serialize(), module.store.serialize());
    }
}

/// Costs of commands the rule does not concern; receipts commit to them.
#[test]
fn a_command_the_rule_does_not_concern_costs_what_it_did() {
    let (module, policy) = eves_book();
    let measure = |cmd: PolicyCmd| {
        let budget = CommandBudget::new(u64::MAX);
        module
            .clone()
            .direct_policy_cmd_with_budget(&did("eve"), &policy, cmd, &budget)
            .unwrap();
        budget.consumed()
    };
    let reader = actor_relationship("book", "b1", "reader", &did("carol")).unwrap();
    assert_eq!(
        (
            measure(set(reader)),
            measure(PolicyCmd::DeleteRelationship(authored_by("b1", "eve")))
        ),
        (4563, 4205)
    );
}

#[test]
fn the_links_held_in_other_followed_relations_are_metered_and_bounded() {
    let (mut module, policy) = shelves();
    let mine = || link("either", "x", "author", "mallory");
    run(
        &mut module,
        &policy,
        "mallory",
        register(object("either", "x"), vec![mine()]),
    );
    let measure = |module: &AcpModule| {
        let mut candidate = module.clone();
        let budget = CommandBudget::new(u64::MAX);
        let result =
            candidate.direct_policy_cmd_with_budget(&did("mallory"), &policy, set(mine()), &budget);
        assert!(result.is_ok() || candidate.store.serialize() == module.store.serialize());
        (result, budget.consumed())
    };
    let mut cost = measure(&module).1;
    let hold = |module: &mut AcpModule, held: std::ops::Range<usize>| {
        for number in held {
            let target = format!("{number}{}", "s".repeat(8 << 10));
            run(
                module,
                &policy,
                "mallory",
                set(link("either", "x", "shelf", &target)),
            );
        }
    };
    for number in 0..3 {
        hold(&mut module, number..number + 1);
        let (result, next) = measure(&module);
        result.unwrap();
        assert!(next > cost, "{next} after {cost}");
        cost = next;
    }
    hold(&mut module, 3..128);
    let refused = measure(&module).0.unwrap_err();
    assert!(matches!(refused, AcpError::State(_)), "{refused:?}");
}
