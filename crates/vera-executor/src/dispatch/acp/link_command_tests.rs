//! Every command that can add a link decides it as a create.

use super::*;
use vera_modules::acp::relationship_values::{object_subject, relationship};
use vera_modules::acp::types::PolicyCommandRequest;

const LIBRARY: &str = "name: library\nresources:\n  - name: author\n  - name: book\n    relations:\n      - name: author\n        types: [author]\n    collection:\n      create: author->owner\n";
const GAS: u64 = 10_000_000;

fn object(resource: &str, id: &str) -> Object {
    Object {
        resource: resource.into(),
        id: id.into(),
    }
}

fn link(author: &str) -> PolicyCmd {
    PolicyCmd::SetRelationship(relationship(
        "book",
        "b1",
        "author",
        object_subject("author", author),
    ))
}

/// The signer owns `author:own` and `author:next` and registered `book:b1`
/// under the first; another actor owns `author:other`.
fn library() -> Fixture {
    let mut fixture = Fixture::new();
    let signer = Did::new(issuer()).unwrap();
    let other = Did::new("did:key:other").unwrap();
    fixture.policy = fixture
        .acp
        .create_policy(
            &signer,
            LIBRARY,
            PolicyMarshalingType::ShortYaml,
            Default::default(),
        )
        .unwrap()
        .policy
        .id
        .to_string();
    for (owner, command) in [
        (&other, PolicyCmd::RegisterObject(object("author", "other"))),
        (&signer, PolicyCmd::RegisterObject(object("author", "own"))),
        (&signer, PolicyCmd::RegisterObject(object("author", "next"))),
        (
            &signer,
            PolicyCmd::RegisterUnderParent {
                object: object("book", "b1"),
                parent: object("author", "own"),
            },
        ),
    ] {
        fixture
            .acp
            .direct_policy_cmd(owner, &fixture.policy, command)
            .unwrap();
    }
    fixture
}

/// The calls that link `book:b1` to `author`, by name.
fn calls(fixture: &Fixture, author: &str) -> Vec<(&'static str, Vec<u8>)> {
    let policy: B256 = fixture.policy.parse().unwrap();
    let direct = IAcp::setRelationshipSubjectCall {
        policyId: policy,
        resource: "book".into(),
        objectId: "b1".into(),
        relation: "author".into(),
        subjectKind: 2,
        subjectResource: "author".into(),
        subjectObjectId: author.into(),
        subjectRelation: String::new(),
    }
    .abi_encode();
    let list = vec![(fixture.policy.clone(), link(author))];
    vec![
        ("setRelationshipSubject", direct.clone()),
        (
            "batchCalls",
            IAcp::batchCallsCall {
                calls: vec![direct.into()],
            }
            .abi_encode(),
        ),
        (
            "executePolicyCommand",
            IAcp::executePolicyCommandCall {
                policyId: policy,
                request: serde_json::to_vec(&PolicyCommandRequest {
                    command: link(author),
                    metadata: Default::default(),
                })
                .unwrap()
                .into(),
            }
            .abi_encode(),
        ),
        (
            "executePolicyCommand with an operation",
            IAcp::executePolicyCommandCall {
                policyId: policy,
                request: serde_json::to_vec(&PolicyCommandRequest {
                    command: PolicyCmd::SetRelationshipWithOperation {
                        relationship: relationship(
                            "book",
                            "b1",
                            "author",
                            object_subject("author", author),
                        ),
                        operation: [9; 32],
                    },
                    metadata: Default::default(),
                })
                .unwrap()
                .into(),
            }
            .abi_encode(),
        ),
        (
            "bearerPolicyCmd",
            IAcp::bearerPolicyCmdCall {
                bearerToken: fixture.token_for(&DelegatedOperation::PolicyCommand(
                    &fixture.policy,
                    &link(author),
                )),
                policyId: policy,
                cmd: serde_json::to_vec(&link(author)).unwrap().into(),
            }
            .abi_encode(),
        ),
        (
            "bearerPolicyCmds",
            Fixture::call(fixture.token(&list), &serde_json::to_vec(&list).unwrap()),
        ),
    ]
}

#[test]
fn every_linking_call_is_decided_as_a_create() {
    let mut fixture = library();
    let before = fixture.state();
    for (name, call) in calls(&fixture, "other") {
        let refused = fixture.dispatch(&call, GAS);
        assert!(refused.output.status.is_revert(), "{name}");
        assert_eq!(refused.refusal, Some(RefusalKind::Unauthorized), "{name}");
        assert!(refused.logs.is_empty(), "{name}");
        assert_eq!(fixture.state(), before, "{name}");
    }
    for (name, call) in calls(&fixture, "next") {
        let mut fixture = library();
        let set = fixture.dispatch(&call, GAS);
        assert!(set.output.status.is_success(), "{name}");
        assert_ne!(fixture.state(), before, "{name}");
    }
}

#[test]
fn a_refused_link_undoes_the_list_it_is_in() {
    let mut fixture = library();
    let before = fixture.state();
    let list = vec![
        (fixture.policy.clone(), link("next")),
        (fixture.policy.clone(), link("other")),
    ];
    let call = Fixture::call(fixture.token(&list), &serde_json::to_vec(&list).unwrap());
    let refused = fixture.dispatch(&call, GAS);
    assert!(refused.output.status.is_revert());
    assert_eq!(fixture.state(), before);
}

#[test]
fn a_link_counts_a_grant_made_earlier_in_the_same_list() {
    let mut fixture = library();
    let list = vec![
        (
            fixture.policy.clone(),
            PolicyCmd::RegisterObject(object("author", "new")),
        ),
        (fixture.policy.clone(), link("new")),
    ];
    let call = Fixture::call(fixture.token(&list), &serde_json::to_vec(&list).unwrap());
    assert!(fixture.dispatch(&call, GAS).output.status.is_success());
}
