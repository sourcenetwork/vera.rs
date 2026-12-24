//! Bulletin pages verify under the caller's finality trust, as single records do.

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use alloy_primitives::{B256, Bytes};
use axum::{Json, Router, routing::post};
use commonware_glue::stateful::db::DatabaseSet as _;
use commonware_runtime::{Runner as _, Supervisor as _, buffer::paged::CacheRef, tokio};
use commonware_utils::{NZU16, NZUsize};
use serde_json::{Value, json};
use vera_backend::native::{self, NativeStateSet};
use vera_client::{
    ClientError, VeraClient,
    bulletin::{Collaborator, Namespace, Post},
};
use vera_domain::{
    Block, ConsensusPublicKey, FinalityTrust, LightBlock, LightBlockError, ModuleId,
    testing::TestDeployment,
};
use vera_modules::bulletin::keys;
use vera_permission::{PrefixPageRequest, PrefixPageResponse};

const HEIGHT: u64 = 8;

/// A finality policy other than a bare consensus key that counts its checks.
struct Counted {
    key: ConsensusPublicKey,
    checks: AtomicUsize,
}

impl FinalityTrust for Counted {
    fn finalized_block_signed(
        &self,
        light: &LightBlock,
    ) -> Result<(Block, Option<vera_domain::HomeSigner>), LightBlockError> {
        self.finalized_block(light).map(|block| (block, None))
    }

    fn finalized_block(&self, light: &LightBlock) -> Result<Block, LightBlockError> {
        self.checks.fetch_add(1, Ordering::Relaxed);
        self.key.finalized_block(light)
    }
}

/// A policy that trusts no revision, whatever key certified it.
struct Refusing;

impl FinalityTrust for Refusing {
    fn finalized_block_signed(
        &self,
        light: &LightBlock,
    ) -> Result<(Block, Option<vera_domain::HomeSigner>), LightBlockError> {
        self.finalized_block(light).map(|block| (block, None))
    }

    fn finalized_block(&self, _: &LightBlock) -> Result<Block, LightBlockError> {
        Err(LightBlockError::UntrustedFinalityEpoch(0))
    }
}

#[test]
fn bulletin_pages_verify_under_the_callers_finality_trust() {
    let directory = tempfile::tempdir().unwrap();
    tokio::Runner::new(tokio::Config::new().with_storage_directory(directory.path())).start(
        |context| async move {
            let deployment = TestDeployment::new(31);
            let namespace = keys::namespace_id("team");
            let payload = b"hello".to_vec();
            let stored = Post {
                id: keys::generate_post_id(&namespace, &payload),
                namespace: namespace.clone(),
                creator_did: "did:key:writer".into(),
                payload,
                proof: Vec::new(),
            };
            let record = Namespace {
                id: namespace.clone(),
                creator: "did:key:writer".into(),
                owner_did: "did:key:writer".into(),
                created_at: Default::default(),
            };
            let collaborator = Collaborator {
                did: "did:key:reader".into(),
                namespace: namespace.clone(),
            };
            let mut changes = vec![
                (
                    keys::namespace_key(&namespace),
                    Some(borsh::to_vec(&record).unwrap()),
                ),
                (
                    keys::post_key(&namespace, &stored.id),
                    Some(borsh::to_vec(&stored).unwrap()),
                ),
                (
                    keys::collaborator_key(&namespace, &collaborator.did),
                    Some(borsh::to_vec(&collaborator).unwrap()),
                ),
            ];
            changes.sort_by(|a, b| a.0.cmp(&b.0));
            let set = NativeStateSet::init(
                context.child("bulletin"),
                native::state_config("bulletin", CacheRef::new(NZU16!(4084), NZUsize!(64))),
                None,
            )
            .await;
            let readers = set.readers();
            let _set = set
                .apply(
                    native::prepare(
                        native::NativeStateSet::new_batches(&readers).await.unwrap(),
                        [vec![], changes, vec![], vec![]],
                    )
                    .await
                    .unwrap(),
                )
                .await;
            let states = futures::try_join!(
                readers.0.read(),
                readers.1.read(),
                readers.2.read(),
                readers.3.read()
            )
            .unwrap();
            let root = vera_modules::module_state::combine_module_roots(&[
                states.0.root().0,
                states.1.root().0,
                states.2.root().0,
                states.3.root().0,
            ]);
            let revision = deployment.light_block(&deployment.block(HEIGHT, B256::ZERO, 0, root));
            let mut pages = BTreeMap::new();
            for prefix in [
                keys::NAMESPACE_PREFIX.to_vec(),
                keys::post_prefix(&namespace),
                keys::collaborator_prefix(&namespace),
            ] {
                let prefix = Bytes::from(prefix);
                let request = PrefixPageRequest {
                    module: ModuleId::Bulletin,
                    start: prefix.clone(),
                    prefix: prefix.clone(),
                    limit: 8,
                };
                let page = native::prefix_page_at(
                    [&states.0, &states.1, &states.2, &states.3],
                    root,
                    &request,
                )
                .await
                .unwrap();
                let response = PrefixPageResponse {
                    revision: revision.clone(),
                    page,
                };
                pages.insert(prefix, serde_json::to_value(response).unwrap());
            }
            let pages = Arc::new(pages);
            let rpc = Router::new().route(
                "/",
                post(move |Json(request): Json<Value>| {
                    let pages = Arc::clone(&pages);
                    async move {
                        assert_eq!(request["method"], "vera_getCurrentPrefixPageProof");
                        let selection: PrefixPageRequest =
                            serde_json::from_value(request["params"][0].clone()).unwrap();
                        let result = pages[&selection.prefix].clone();
                        Json(json!({"jsonrpc": "2.0", "id": request["id"], "result": result}))
                    }
                }),
            );
            let listener = ::tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let server = ::tokio::spawn(async move { axum::serve(listener, rpc).await.unwrap() });
            let client = VeraClient::new(endpoint);

            let trust = Counted {
                key: deployment.key(),
                checks: AtomicUsize::new(0),
            };
            let posts = client
                .list_bulletin_posts_with_trust("team", None, 8, HEIGHT, &trust)
                .await
                .unwrap();
            assert_eq!(posts.records, [stored]);
            assert_eq!(posts.revision, HEIGHT);
            let namespaces = client
                .list_bulletin_namespaces_with_trust(None, 8, HEIGHT, &trust)
                .await
                .unwrap();
            assert_eq!(namespaces.records, [record]);
            let collaborators = client
                .list_bulletin_collaborators_with_trust("team", None, 8, HEIGHT, &trust)
                .await
                .unwrap();
            assert_eq!(collaborators.records, [collaborator]);
            assert_eq!(trust.checks.load(Ordering::Relaxed), 3);

            assert!(matches!(
                client
                    .list_bulletin_posts_with_trust("team", None, 8, HEIGHT, &Refusing)
                    .await,
                Err(ClientError::Permission(_))
            ));
            assert!(
                client
                    .list_bulletin_namespaces_with_trust(None, 8, HEIGHT, &Refusing)
                    .await
                    .is_err()
            );
            assert!(
                client
                    .list_bulletin_collaborators_with_trust("team", None, 8, HEIGHT, &Refusing)
                    .await
                    .is_err()
            );

            let key = deployment.key();
            let classical = client
                .list_bulletin_posts_with_trust("team", None, 8, HEIGHT, &key)
                .await
                .unwrap();
            assert_eq!(classical.records, posts.records);
            let remembered = client
                .list_bulletin_posts("team", None, 8, HEIGHT, &key)
                .await
                .unwrap();
            assert_eq!(remembered.records, posts.records);
            assert!(
                client
                    .list_bulletin_posts("team", None, 8, HEIGHT, &TestDeployment::new(32).key())
                    .await
                    .is_err()
            );
            server.abort();
        },
    );
}
